from __future__ import annotations

import builtins
import hashlib
import io
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Never

import pytest

from tridentine_calendar_google_sync import cli
from tridentine_calendar_google_sync.models import AcceptedSourceProfile
from tridentine_calendar_google_sync.source_ics import (
    SourceInputError,
    inspect_source,
    load_source_bytes,
)

ProfileFactory = Callable[..., AcceptedSourceProfile]
WINDOWS = pytest.mark.skipif(os.name != "nt", reason="requires native Windows path semantics")


@contextmanager
def _forbid_source_io() -> Iterator[None]:
    calls = 0

    def unexpected(*_args: object, **_kwargs: object) -> Never:
        nonlocal calls
        calls += 1
        raise AssertionError("source validation attempted filesystem access")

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
    ("text", "code"),
    [
        pytest.param(
            r"\\fixture.invalid\share\sample.ics", "nonlocal_source", id="unc-backslashes"
        ),
        pytest.param("//fixture.invalid/share/sample.ics", "nonlocal_source", id="unc-slashes"),
        pytest.param(
            r"/\fixture.invalid\share\sample.ics", "nonlocal_source", marks=WINDOWS, id="mixed-fwd"
        ),
        pytest.param(
            r"\/fixture.invalid/share/sample.ics", "nonlocal_source", marks=WINDOWS, id="mixed-back"
        ),
        pytest.param("hTtP://fixture.invalid/sample.ics", "nonlocal_source", id="http"),
        pytest.param("HtTpS://fixture.invalid/sample.ics", "nonlocal_source", id="https"),
        pytest.param("FiLe:///fixture/sample.ics", "nonlocal_source", id="file"),
        pytest.param("fixture\0sample.ics", "invalid_source_path", id="nul"),
    ],
)
def test_public_source_readers_reject_before_io(
    text: str,
    code: str,
    as_path: bool,
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
) -> None:
    profile = synthetic_profile_factory(valid_source)
    source = Path(text) if as_path else text
    with pytest.raises(SourceInputError) as load_error, _forbid_source_io():
        load_source_bytes(source)
    with pytest.raises(SourceInputError) as inspect_error, _forbid_source_io():
        inspect_source(source, profile)

    for error in (load_error.value, inspect_error.value):
        assert error.code == code
        assert str(error) == (
            "source path is invalid"
            if code == "invalid_source_path"
            else "source must be a local filesystem path"
        )


@WINDOWS
def test_validate_source_cli_rejects_share_before_io(
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    profile = synthetic_profile_factory(valid_source)
    parser = cli.build_parser()
    monkeypatch.setattr(cli, "build_parser", lambda: parser)
    monkeypatch.setattr(cli, "load_profile", lambda *_args: profile)
    with _forbid_source_io():
        status = cli.main(
            [
                "validate-source",
                "--profile",
                profile.profile_id,
                "--source",
                r"/\fixture.invalid\share\sample.ics",
            ]
        )
    captured = capsys.readouterr()
    assert status == cli.EXIT_CLI_ERROR
    assert captured.out == ""
    assert captured.err == "error: source must be a local filesystem path\n"


@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
@pytest.mark.parametrize("absolute", (False, True), ids=("relative", "absolute"))
def test_local_source_bytes_and_digest(
    valid_source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    absolute: bool,
    as_path: bool,
) -> None:
    raw = valid_source.read_bytes()
    expected_digest = hashlib.sha256(raw).hexdigest()
    source = tmp_path / "local.ics"
    source.write_bytes(raw)
    monkeypatch.chdir(tmp_path)
    supplied = source if absolute else Path(source.name)
    if absolute and os.name == "nt":
        assert supplied.is_absolute() and len(supplied.drive) == 2 and supplied.drive.endswith(":")
    loaded = load_source_bytes(supplied if as_path else str(supplied), expected_digest)
    assert loaded.raw_bytes == raw
    assert loaded.size == len(raw)
    assert loaded.sha256 == expected_digest
    assert loaded.sha256_matches_expected is True


@pytest.mark.skipif(os.name != "posix", reason="colon is a valid POSIX filename character")
@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
def test_posix_path_with_scheme_like_directory_is_local(
    valid_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, as_path: bool
) -> None:
    raw = valid_source.read_bytes()
    monkeypatch.chdir(tmp_path)
    directory = Path("http:")
    directory.mkdir()
    source = directory / "part:notes.ics"
    source.write_bytes(raw)
    assert load_source_bytes(source if as_path else str(source)).raw_bytes == raw
