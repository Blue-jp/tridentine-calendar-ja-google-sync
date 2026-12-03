from __future__ import annotations

import builtins
import io
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Never

import pytest

from tridentine_calendar_google_sync import cli
from tridentine_calendar_google_sync.google_snapshot import (
    GoogleSnapshotInputError,
    load_google_snapshot,
    parse_google_snapshot_bytes,
)
from tridentine_calendar_google_sync.models import AcceptedSourceProfile
from tridentine_calendar_google_sync.source_ics import inspect_source

WINDOWS = pytest.mark.skipif(os.name != "nt", reason="requires native Windows path semantics")
INVALID = "invalid_google_snapshot_path"
NONLOCAL = "nonlocal_google_snapshot"
MESSAGES = {
    INVALID: "Google snapshot path is invalid",
    NONLOCAL: "Google snapshot must be a local filesystem path",
}


@contextmanager
def _forbid_snapshot_io() -> Iterator[None]:
    calls = 0

    def unexpected(*_args: object, **_kwargs: object) -> Never:
        nonlocal calls
        calls += 1
        raise AssertionError("snapshot validation attempted filesystem access")

    with pytest.MonkeyPatch.context() as patch:
        for method in ("is_symlink", "is_file", "lstat", "stat", "open"):
            patch.setattr(Path, method, unexpected)
        for method in ("lstat", "stat", "fstat", "open"):
            patch.setattr(os, method, unexpected)
        patch.setattr(io, "open", unexpected)
        patch.setattr(builtins, "open", unexpected)
        try:
            yield
        finally:
            assert calls == 0


@pytest.mark.parametrize("as_path", [False, pytest.param(True, marks=WINDOWS)], ids=("str", "path"))
@pytest.mark.parametrize(
    ("text", "raw_code", "path_code"),
    [
        pytest.param(r"\\fixture.invalid\share\sample.json", INVALID, INVALID, id="unc-backslash"),
        pytest.param("//fixture.invalid/share/sample.json", NONLOCAL, INVALID, id="unc-slash"),
        pytest.param(
            r"\/fixture.invalid/share/sample.json", INVALID, INVALID, marks=WINDOWS, id="mixed-back"
        ),
        pytest.param(
            r"/\fixture.invalid\share\sample.json", INVALID, INVALID, marks=WINDOWS, id="mixed-fwd"
        ),
        pytest.param("hTtP://fixture.invalid/sample.json", NONLOCAL, NONLOCAL, id="http"),
        pytest.param("HtTpS://fixture.invalid/sample.json", NONLOCAL, NONLOCAL, id="https"),
        pytest.param("FiLe:///fixture/sample.json", NONLOCAL, NONLOCAL, id="file"),
        pytest.param("fixture\0sample.json", INVALID, INVALID, id="nul"),
    ],
)
def test_snapshot_rejects_before_io(
    text: str, raw_code: str, path_code: str, as_path: bool
) -> None:
    candidate = Path(text) if as_path else text
    expected = path_code if as_path else raw_code
    with pytest.raises(GoogleSnapshotInputError) as caught, _forbid_snapshot_io():
        load_google_snapshot(candidate)
    assert caught.value.code == expected
    assert caught.value.public_message == str(caught.value) == MESSAGES[expected]


def test_raw_snapshot_path_with_internal_double_slash_is_rejected_before_io() -> None:
    with pytest.raises(GoogleSnapshotInputError) as caught, _forbid_snapshot_io():
        load_google_snapshot("fixture//sample.json")
    assert caught.value.code == NONLOCAL
    assert caught.value.public_message == str(caught.value) == MESSAGES[NONLOCAL]


@WINDOWS
def test_diff_snapshot_cli_rejects_mixed_share_before_io(
    valid_source: Path,
    synthetic_profile_factory: Callable[..., AcceptedSourceProfile],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    profile = synthetic_profile_factory(valid_source)
    inspected = inspect_source(valid_source, profile)
    parser = cli.build_parser()
    monkeypatch.setattr(cli, "build_parser", lambda: parser)
    monkeypatch.setattr(cli, "load_profile", lambda *_args: profile)
    monkeypatch.setattr(cli, "inspect_source", lambda *_args: inspected)
    with _forbid_snapshot_io():
        status = cli.main(
            [
                "diff-snapshot",
                "--profile",
                profile.profile_id,
                "--source",
                str(valid_source),
                "--snapshot",
                r"/\fixture.invalid\share\sample.json",
            ]
        )
    captured = capsys.readouterr()
    assert status == cli.EXIT_INVALID_SNAPSHOT
    assert captured.out == ""
    assert captured.err == f"error: {MESSAGES[INVALID]}\n"


@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
@pytest.mark.parametrize("absolute", (False, True), ids=("relative", "absolute"))
def test_local_snapshot_matches_parsed_bytes(
    google_snapshots_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    absolute: bool,
    as_path: bool,
) -> None:
    raw = (google_snapshots_dir / "exact_match.json").read_bytes()
    expected = parse_google_snapshot_bytes(raw)
    local = tmp_path / "snapshot.json"
    local.write_bytes(raw)
    monkeypatch.chdir(tmp_path)
    candidate = local if absolute else Path(local.name)
    if absolute and os.name == "nt":
        assert (
            candidate.is_absolute() and len(candidate.drive) == 2 and candidate.drive.endswith(":")
        )
    loaded = load_google_snapshot(candidate if as_path else str(candidate))
    assert loaded == expected
    assert loaded.content_hash == expected.content_hash


@pytest.mark.skipif(os.name != "posix", reason="colon is a valid POSIX filename character")
@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
def test_posix_scheme_like_directory_is_local(
    google_snapshots_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, as_path: bool
) -> None:
    raw = (google_snapshots_dir / "exact_match.json").read_bytes()
    expected = parse_google_snapshot_bytes(raw)
    monkeypatch.chdir(tmp_path)
    directory = Path("http:")
    directory.mkdir()
    local = directory / "part:notes.json"
    local.write_bytes(raw)
    loaded = load_google_snapshot(local if as_path else str(local))
    assert loaded == expected
    assert loaded.content_hash == expected.content_hash
