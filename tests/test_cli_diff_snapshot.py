from __future__ import annotations

import builtins
import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Never

import pytest
from conftest import write_profile_directory

from tridentine_calendar_google_sync import cli
from tridentine_calendar_google_sync.cli import main
from tridentine_calendar_google_sync.models import AcceptedSourceProfile
from tridentine_calendar_google_sync.source_ics import SourceInputError

ProfileFactory = Callable[..., AcceptedSourceProfile]


def _args(
    source: str | Path,
    profiles_dir: Path,
    snapshot: str | Path,
    *,
    output_format: str = "json",
) -> list[str]:
    return [
        "diff-snapshot",
        "--source",
        str(source),
        "--profile",
        "synthetic-test-profile",
        "--profiles-dir",
        str(profiles_dir),
        "--snapshot",
        str(snapshot),
        "--format",
        output_format,
        "--redact-content",
    ]


def test_exact_cli_diff_returns_zero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> None:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )

    result = main(_args(valid_source, profiles_dir, google_snapshots_dir / "exact_match.json"))
    captured = capsys.readouterr()

    assert result == 0
    report = json.loads(captured.out)
    assert report["counts"]["unchanged"] == 1
    assert report["fatal"] is False
    assert captured.err == ""


@pytest.mark.parametrize(
    ("fixture_name", "classification"),
    [
        ("summary_changed.json", "update"),
        ("missing_google_event.json", "add"),
        ("extra_unmanaged_event.json", "unmanaged_google_event"),
    ],
)
def test_normal_cli_differences_return_one(
    fixture_name: str,
    classification: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> None:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )

    result = main(_args(valid_source, profiles_dir, google_snapshots_dir / fixture_name))
    captured = capsys.readouterr()

    assert result == 1
    report = json.loads(captured.out)
    assert report["counts"][classification] >= 1
    assert report["fatal"] is False
    assert captured.err == ""


def test_duplicate_google_identity_returns_fatal_guard_exit(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> None:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )

    result = main(
        _args(valid_source, profiles_dir, google_snapshots_dir / "duplicate_icaluid.json")
    )
    captured = capsys.readouterr()

    assert result == 5
    report = json.loads(captured.out)
    assert report["counts"]["duplicate_google_icaluid"] == 1
    assert report["fatal"] is True
    assert report["proposed_operations"] == []


def test_invalid_source_returns_invalid_source_exit(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fixtures_dir: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> None:
    source = fixtures_dir / "missing_uid.ics"
    profile = synthetic_profile_factory(
        source,
        {"first_date": "2026-07-01", "last_date": "2026-07-01"},
    )
    profiles_dir = write_profile_directory(profile, tmp_path / "profiles")

    result = main(_args(source, profiles_dir, google_snapshots_dir / "missing_google_event.json"))
    captured = capsys.readouterr()

    assert result == 3
    report = json.loads(captured.out)
    assert report["counts"]["invalid_source"] == 1
    assert str(source.resolve()) not in captured.out + captured.err


def test_malformed_snapshot_returns_snapshot_exit_without_content_or_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> None:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )
    snapshot = google_snapshots_dir / "malformed_snapshot.json"

    result = main(_args(valid_source, profiles_dir, snapshot))
    captured = capsys.readouterr()

    assert result == 4
    combined = captured.out + captured.err
    assert "valid sanitized snapshot" in combined
    assert str(snapshot.resolve()) not in combined
    assert "target_fingerprint" not in combined
    assert "Traceback" not in combined


@pytest.mark.parametrize(
    "snapshot_value",
    ["https://example.invalid/snapshot.json", "file:///synthetic/snapshot.json"],
)
def test_cli_rejects_nonlocal_snapshot_without_echoing_value(
    snapshot_value: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
) -> None:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )

    result = main(_args(valid_source, profiles_dir, snapshot_value))
    captured = capsys.readouterr()

    assert result == 4
    combined = captured.out + captured.err
    assert snapshot_value not in combined
    assert "Traceback" not in combined


def test_cli_diff_report_is_redacted_and_writes_no_implicit_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> None:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )
    output_directory = tmp_path / "output"
    output_directory.mkdir()
    monkeypatch.chdir(output_directory)

    result = main(_args(valid_source, profiles_dir, google_snapshots_dir / "summary_changed.json"))
    captured = capsys.readouterr()

    assert result == 1
    combined = captured.out + captured.err
    for sensitive in (
        "fixture-valid-001@example.invalid",
        "evtfixture001",
        "Synthetic all-day observance",
        "Changed synthetic summary",
        str(valid_source.resolve()),
    ):
        assert sensitive not in combined
    assert list(output_directory.iterdir()) == []


@pytest.fixture
def exact_diff_args(
    tmp_path: Path,
    valid_source: Path,
    synthetic_profile_factory: ProfileFactory,
    google_snapshots_dir: Path,
) -> list[str]:
    profiles_dir = write_profile_directory(
        synthetic_profile_factory(valid_source), tmp_path / "profiles"
    )
    return _args(valid_source, profiles_dir, google_snapshots_dir / "exact_match.json")


@pytest.mark.parametrize("absolute", (False, True), ids=("relative", "absolute"))
def test_cli_diff_writes_only_explicit_output(
    exact_diff_args: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    absolute: bool,
) -> None:
    output_dir = tmp_path / "reports"
    output_dir.mkdir()
    monkeypatch.chdir(output_dir)
    output = output_dir / "diff-report.json"
    if absolute and os.name == "nt":
        assert output.is_absolute() and len(output.drive) == 2 and output.drive.endswith(":")
    assert main(exact_diff_args) == 0
    stdout_report = capsys.readouterr()
    assert stdout_report.err == ""
    assert json.loads(stdout_report.out)["counts"]["unchanged"] == 1
    result = main([*exact_diff_args, "--output", str(output) if absolute else output.name])
    captured = capsys.readouterr()

    assert result == 0
    assert captured.out == captured.err == ""
    assert list(output_dir.iterdir()) == [output]
    assert output.read_bytes() == stdout_report.out.encode("utf-8")


WINDOWS = pytest.mark.skipif(os.name != "nt", reason="requires native Windows path semantics")


@pytest.mark.parametrize(
    ("output", "code"),
    [
        pytest.param(r"\\fixture.invalid\share\report.json", "nonlocal_output", id="unc-backslash"),
        pytest.param("//fixture.invalid/share/report.json", "nonlocal_output", id="unc-slash"),
        pytest.param(
            r"\/fixture.invalid/share/report.json",
            "nonlocal_output",
            marks=WINDOWS,
            id="mixed-back",
        ),
        pytest.param(
            r"/\fixture.invalid\share\report.json", "nonlocal_output", marks=WINDOWS, id="mixed-fwd"
        ),
        pytest.param("hTTp://fixture.invalid/report.json", "nonlocal_output", id="http"),
        pytest.param("HtTpS://fixture.invalid/report.json", "nonlocal_output", id="https"),
        pytest.param("FiLe:///fixture/report.json", "nonlocal_output", id="file"),
        pytest.param(
            r"hTTp:\fixture\report.json", "nonlocal_output", marks=WINDOWS, id="normalized-http"
        ),
        pytest.param(
            "HtTpS:/fixture/report.json", "nonlocal_output", marks=WINDOWS, id="normalized-https"
        ),
        pytest.param(
            r".\FiLe:\fixture\report.json", "nonlocal_output", marks=WINDOWS, id="normalized-file"
        ),
        pytest.param(
            "//fixture.invalid/share/\0report.json", "nonlocal_output", id="nonlocal-before-nul"
        ),
        pytest.param("fixture\0report.json", "invalid_output_path", id="nul"),
    ],
)
def test_cli_diff_rejects_output_before_any_destination_io(
    exact_diff_args: list[str], capsys: pytest.CaptureFixture[str], output: str, code: str
) -> None:
    attempts = dict(metadata=0, open=0, create=0, write=0)
    errors: list[str] = []
    writer = cli._write_report

    def forbidden(operation: str) -> Callable[..., Never]:
        def fail(*_args: object, **_kwargs: object) -> Never:
            attempts[operation] += 1
            raise AssertionError("I/O attempted on a rejected report destination")

        return fail

    def checked_writer(destination: str, rendered: str) -> None:
        # Real local inputs have been loaded and compared; only destination I/O is guarded.
        report = json.loads(rendered)
        assert report["counts"]["unchanged"] == 1 and report["fatal"] is False
        assert destination == output
        with pytest.MonkeyPatch.context() as patch:
            for owner, methods, operation in (
                (Path, ("is_symlink", "is_file", "exists", "stat", "lstat"), "metadata"),
                (os, ("stat", "lstat", "fstat"), "metadata"),
                (Path, ("open",), "open"),
                (os, ("open",), "open"),
                (io, ("open",), "open"),
                (builtins, ("open",), "open"),
                (Path, ("touch", "mkdir"), "create"),
                (os, ("mkdir",), "create"),
                (Path, ("write_text", "write_bytes"), "write"),
                (os, ("write",), "write"),
            ):
                for method in methods:
                    patch.setattr(owner, method, forbidden(operation))
            try:
                writer(destination, rendered)
            except SourceInputError as exc:
                errors.append(exc.code)
                raise

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(cli, "_write_report", checked_writer)
        result = main([*exact_diff_args, "--output", output])
    captured = capsys.readouterr()
    assert attempts == {"metadata": 0, "open": 0, "create": 0, "write": 0}
    assert result == cli.EXIT_CLI_ERROR and errors == [code]
    message = (
        "output path is invalid"
        if code == "invalid_output_path"
        else "output must be a local filesystem path"
    )
    assert captured.out == ""
    assert captured.err == f"error: {message}\n"


def test_cli_diff_refuses_to_overwrite_existing_report(
    exact_diff_args: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "report.json"
    output.write_bytes(b"existing synthetic report")
    result = main([*exact_diff_args, "--output", str(output)])
    captured = capsys.readouterr()
    assert result == cli.EXIT_CLI_ERROR and captured.out == ""
    assert captured.err == "error: output file already exists\n"
    assert output.read_bytes() == b"existing synthetic report"


def test_cli_diff_refuses_output_identified_as_symlink(
    exact_diff_args: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "report.json"
    is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda path: path == output or is_symlink(path))
    result = main([*exact_diff_args, "--output", str(output)])
    captured = capsys.readouterr()
    assert result == cli.EXIT_CLI_ERROR and captured.out == ""
    assert captured.err == "error: symbolic-link output files are not accepted\n"
    assert not output.exists()


@pytest.mark.skipif(os.name != "posix", reason="colon is a valid POSIX filename character")
def test_cli_diff_writes_relative_posix_colon_output(
    exact_diff_args: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    directory = Path("http:")
    directory.mkdir()
    output = directory / "part:report.json"
    result = main([*exact_diff_args, "--output", str(output)])
    captured = capsys.readouterr()
    assert result == 0 and captured.out == captured.err == ""
    assert list(directory.iterdir()) == [output]
    assert json.loads(output.read_text(encoding="utf-8"))["counts"]["unchanged"] == 1
