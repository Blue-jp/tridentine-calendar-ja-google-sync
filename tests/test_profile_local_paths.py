from __future__ import annotations

import builtins
import io
import os
import tomllib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Never
from unittest.mock import Mock

import pytest
from conftest import write_profile_directory

from tridentine_calendar_google_sync import cli
from tridentine_calendar_google_sync.models import AcceptedSourceProfile
from tridentine_calendar_google_sync.profiles import (
    ProfileError,
    load_accepted_production_profile,
    load_profile,
)

WINDOWS = pytest.mark.skipif(os.name != "nt", reason="requires native Windows path semantics")
ProfileFactory = Callable[..., AcceptedSourceProfile]


@contextmanager
def _forbid_profile_io() -> Iterator[None]:
    calls = 0

    def unexpected(*_args: object, **_kwargs: object) -> Never:
        nonlocal calls
        calls += 1
        raise AssertionError("profile validation attempted filesystem access or TOML parsing")

    with pytest.MonkeyPatch.context() as patch:
        for method in ("is_symlink", "is_file", "lstat", "stat", "open", "read_bytes"):
            patch.setattr(Path, method, unexpected)
        for method in ("lstat", "stat", "fstat", "open"):
            patch.setattr(os, method, unexpected)
        patch.setattr(io, "open", unexpected)
        patch.setattr(builtins, "open", unexpected)
        patch.setattr(tomllib, "loads", unexpected)
        try:
            yield
        finally:
            assert calls == 0


@pytest.mark.parametrize("as_path", [False, pytest.param(True, marks=WINDOWS)], ids=("str", "path"))
@pytest.mark.parametrize(
    ("text", "code"),
    [
        pytest.param(
            r"\\fixture.invalid\share\profiles", "nonlocal_profile_path", id="unc-backslash"
        ),
        pytest.param("//fixture.invalid/share/profiles", "nonlocal_profile_path", id="unc-slash"),
        pytest.param(
            r"\/fixture.invalid/share/profiles",
            "nonlocal_profile_path",
            marks=WINDOWS,
            id="mixed-back",
        ),
        pytest.param(
            r"/\fixture.invalid\share\profiles",
            "nonlocal_profile_path",
            marks=WINDOWS,
            id="mixed-fwd",
        ),
        pytest.param("hTtP://fixture.invalid/profiles", "nonlocal_profile_path", id="http"),
        pytest.param("HtTpS://fixture.invalid/profiles", "nonlocal_profile_path", id="https"),
        pytest.param("FiLe:///fixture/profiles", "nonlocal_profile_path", id="file"),
        pytest.param("fixture\0profiles", "invalid_profile_path", id="nul"),
    ],
)
def test_explicit_profile_directory_is_rejected_before_io(
    text: str, code: str, as_path: bool
) -> None:
    directory = Path(text) if as_path else text
    with pytest.raises(ProfileError) as caught, _forbid_profile_io():
        load_profile("synthetic-test-profile", profiles_dir=directory)
    assert caught.value.code == code
    assert (
        str(caught.value)
        == caught.value.public_message
        == (
            "profile directory is invalid"
            if code == "invalid_profile_path"
            else "profile directory must be a local path"
        )
    )


def test_nonlocal_text_takes_precedence_over_embedded_nul() -> None:
    with pytest.raises(ProfileError) as caught, _forbid_profile_io():
        load_profile("synthetic-test-profile", profiles_dir="//fixture.invalid/share/\0profiles")
    assert caught.value.code == "nonlocal_profile_path"
    assert caught.value.public_message == "profile directory must be a local path"


@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
def test_invalid_profile_id_precedes_directory_validation(as_path: bool) -> None:
    directory = "//fixture.invalid/share/profiles"
    with pytest.raises(ProfileError) as caught, _forbid_profile_io():
        load_profile("invalid/id", profiles_dir=Path(directory) if as_path else directory)
    assert caught.value.code == "invalid_profile_id"
    assert caught.value.public_message == "profile identifier is invalid"


@WINDOWS
def test_validate_source_cli_rejects_mixed_profile_share_before_reading_source(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    parser = cli.build_parser()
    source_reader = Mock(side_effect=AssertionError("ICS inspection must not start"))
    monkeypatch.setattr(cli, "build_parser", lambda: parser)
    monkeypatch.setattr(cli, "inspect_source", source_reader)
    with _forbid_profile_io():
        result = cli.main(
            [
                "validate-source",
                "--profile",
                "synthetic-test-profile",
                "--profiles-dir",
                r"/\fixture.invalid\share\profiles",
                "--source",
                "synthetic.ics",
            ]
        )
    source_reader.assert_not_called()
    captured = capsys.readouterr()
    assert result == cli.EXIT_CLI_ERROR
    assert captured.out == ""
    assert captured.err == "error: profile directory must be a local path\n"


@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
@pytest.mark.parametrize("absolute", (False, True), ids=("relative", "absolute"))
def test_local_profile_directory_returns_expected_model(
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    absolute: bool,
    as_path: bool,
) -> None:
    expected = synthetic_profile_factory(valid_source)
    local = write_profile_directory(expected, tmp_path / "profiles")
    monkeypatch.chdir(tmp_path)
    directory = local if absolute else Path(local.name)
    if absolute and os.name == "nt":
        assert (
            directory.is_absolute() and len(directory.drive) == 2 and directory.drive.endswith(":")
        )
    assert load_profile(expected.profile_id, directory if as_path else str(directory)) == expected


@pytest.mark.skipif(os.name != "posix", reason="colon is a valid POSIX directory name character")
@pytest.mark.parametrize("as_path", (False, True), ids=("str", "path"))
def test_posix_scheme_like_profile_directory_is_local(
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    as_path: bool,
) -> None:
    expected = synthetic_profile_factory(valid_source)
    monkeypatch.chdir(tmp_path)
    directory = write_profile_directory(expected, Path("http:") / "part:profiles")
    assert load_profile(expected.profile_id, directory if as_path else str(directory)) == expected


def test_omitted_and_none_profiles_dir_load_default_profile() -> None:
    expected = load_accepted_production_profile("accepted-20260814")
    assert load_profile(expected.profile_id) == expected
    assert load_profile(expected.profile_id, profiles_dir=None) == expected
