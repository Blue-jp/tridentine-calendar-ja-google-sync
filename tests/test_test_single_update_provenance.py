from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from conftest import write_profile_directory
from phase5a1_helpers import prewrite_page
from phase5d0_helpers import (
    SingleUpdateBundle,
    single_update_snapshot_document,
    write_test_target_config,
)
from test_test_single_update_transport_phase5d0 import _prepared
from test_test_write_transport_phase5a import _Client

from tridentine_calendar_google_sync import cli
from tridentine_calendar_google_sync.baseline_engine import calculate_baseline_content_hash
from tridentine_calendar_google_sync.baseline_io import write_baseline
from tridentine_calendar_google_sync.baseline_models import TrustedBaseline
from tridentine_calendar_google_sync.google_sanitize import render_sanitized_snapshot
from tridentine_calendar_google_sync.test_calendar_prewrite_io import (
    TestCalendarPrewriteIOError as SnapshotIOError,
)
from tridentine_calendar_google_sync.test_calendar_prewrite_io import (
    write_test_calendar_prewrite_snapshot,
)
from tridentine_calendar_google_sync.test_single_update_approval import (
    test_single_update_approval_challenge as approval_challenge,
)
from tridentine_calendar_google_sync.test_single_update_plan import (
    calculate_test_single_update_plan_hash,
)
from tridentine_calendar_google_sync.test_single_update_plan_io import write_test_single_update_plan
from tridentine_calendar_google_sync.test_single_update_plan_models import (
    TestSingleUpdatePlan as Plan,
)
from tridentine_calendar_google_sync.test_single_update_run_spec import (
    TestSingleUpdateRunSpecError as RunSpecError,
)
from tridentine_calendar_google_sync.test_single_update_run_spec import (
    calculate_test_single_update_operation_hash,
    calculate_test_single_update_run_spec_hash,
)
from tridentine_calendar_google_sync.test_single_update_run_spec_io import (
    write_test_single_update_run_spec,
)
from tridentine_calendar_google_sync.test_single_update_run_spec_models import (
    TestSingleUpdateRunSpec as RunSpec,
)
from tridentine_calendar_google_sync.test_write_spec_dispatch import (
    TestWriteSpecDispatchError as DispatchError,
)
from tridentine_calendar_google_sync.test_write_transport import run_test_calendar_write

pytestmark = pytest.mark.google_test_write


def _saved_args(
    bundle: SingleUpdateBundle,
    plan: Plan,
    spec: RunSpec,
    baseline: TrustedBaseline,
    phrase: str,
    directory: Path,
) -> dict[str, str]:
    return {
        "--profile": bundle.updated_profile.profile_id,
        "--profiles-dir": str(
            write_profile_directory(bundle.updated_profile, directory / "profiles")
        ),
        "--source": str(bundle.updated_path),
        "--target-config": str(write_test_target_config(bundle.target, directory / "target.toml")),
        "--plan": str(write_test_single_update_plan(plan, directory / "plan.json")),
        "--run-spec": str(write_test_single_update_run_spec(spec, directory / "spec.json")),
        "--trusted-baseline": str(write_baseline(baseline, directory / "baseline.json")),
        "--prewrite-snapshot": str(
            write_test_calendar_prewrite_snapshot(
                bundle.prewrite_snapshot, directory / "prewrite.json"
            )
        ),
        "--confirmation": phrase,
        "--token-file": str(directory / "unused-write.json"),
        "--production-read-token-file": str(directory / "unused-read.json"),
        "--journal-output": str(directory / "journal.json"),
        "--report-output": str(directory / "report.json"),
        "--format": "json",
    }


def _run_cli(args: dict[str, str]) -> int:
    return cli.main(
        ["run-test-calendar-write", "--online", *(part for pair in args.items() for part in pair)]
    )


def test_single_update_cli_patches_only_the_updated_source_description(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle, spec, phrase = _prepared(tmp_path)
    (old,) = bundle.prewrite_snapshot.snapshot.events
    (updated,) = bundle.updated_source.events
    assert bundle.baseline.source_sha256 == bundle.current_source.raw_sha256
    assert bundle.baseline.source_sha256 != bundle.updated_source.raw_sha256
    assert old.description != updated.description and old.ical_uid == updated.uid
    assert old.etag and old.etag != "*"
    before = dict(
        single_update_snapshot_document(bundle.target.expected_target_fingerprint)["events"][0]
    )
    before.pop("allDay")
    after = {**before, "description": updated.description, "etag": "changed-response-etag"}
    client = _Client(
        list_queue=[prewrite_page([before], summary=bundle.target.expected_summary)],
        get_queue=[before, after],
        patch_queue=[after],
    )
    monkeypatch.setattr(cli, "load_google_optional_bindings", Mock())
    monkeypatch.setattr(cli, "load_test_write_credentials", Mock())
    monkeypatch.setattr(cli, "build_test_calendar_write_client", Mock(return_value=client))
    args = _saved_args(bundle, bundle.plan, spec, bundle.baseline, phrase, tmp_path)
    assert _run_cli(args) == cli.EXIT_VALID
    assert [name for name, _ in client.calls] == ["list", "get", "patch", "get"]
    assert client.calls[2][1] == {
        "event_id": old.event_id,
        "etag": old.etag,
        "body": {"description": updated.description},
    }
    report = json.loads(Path(args["--report-output"]).read_bytes())
    assert report["success"] and report["read_back_verified"]
    assert report["api_call_count"] == 4
    assert report["mutation_attempt_count"] == 1 and report["mutation_retry_count"] == 0


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("description", "test_single_update_evidence_mismatch"),
        ("event-id", "test_single_update_evidence_mismatch"),
        ("unreproducible-plan", "test_single_update_plan_recomputation_mismatch"),
        ("single_update_profile", "test_single_update_inputs_required"),
        ("single_update_source", "test_single_update_inputs_required"),
        ("prewrite_snapshot", "test_single_update_inputs_required"),
        ("single_update_plan", "test_single_update_artifacts_required"),
        ("trusted_baseline", "test_single_update_artifacts_required"),
        ("normal-instead", "test_single_update_snapshot_required"),
        ("wrong-format", "test_single_update_snapshot_required"),
        ("nested-hash", "invalid_test_prewrite_snapshot"),
        ("unowned", "test_single_update_run_spec_binding_mismatch"),
        ("baseline-snapshot", "trusted_baseline_snapshot_mismatch"),
    ],
)
def test_single_update_rejects_before_credentials_and_client(
    case: str,
    code: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bundle, spec, phrase = _prepared(tmp_path)
    plan, baseline = bundle.plan, bundle.baseline
    if case in {"description", "event-id"}:
        op = spec.operation
        if case == "description":
            state = op.desired_state.model_copy(
                update={"description": "Alternate synthetic description"}
            )
            op = op.model_copy(update={"desired_state": state})
        else:
            op = op.model_copy(update={"google_event_id": "alternate-test-event"})
        op = op.model_copy(
            update={"operation_content_hash": calculate_test_single_update_operation_hash(op)}
        )
        spec = spec.model_copy(update={"operation": op})
    elif case == "unreproducible-plan":
        plan = plan.model_copy(update={"diff_hash": "0" * 64})
    elif case in {"unowned", "baseline-snapshot"}:
        changes = (
            {"managed_uids": ("other-owner@example.invalid",)}
            if case == "unowned"
            else {"snapshot_content_hash": "0" * 64}
        )
        baseline = baseline.model_copy(update=changes)
        baseline = baseline.model_copy(
            update={"baseline_content_hash": calculate_baseline_content_hash(baseline)}
        )
        plan = plan.model_copy(update={"baseline_hash": baseline.baseline_content_hash})
        spec = spec.model_copy(update={"trusted_baseline_hash": baseline.baseline_content_hash})
    plan = plan.model_copy(
        update={"plan_content_hash": calculate_test_single_update_plan_hash(plan)}
    )
    spec = spec.model_copy(update={"single_update_plan_hash": plan.plan_content_hash})
    spec = spec.model_copy(
        update={"run_spec_content_hash": calculate_test_single_update_run_spec_hash(spec)}
    )
    hashes = dict(
        current_snapshot_hash=bundle.prewrite_snapshot.snapshot_content_hash,
        current_plan_hash=plan.plan_content_hash,
        current_baseline_hash=baseline.baseline_content_hash,
    )
    if case not in {"unowned", "baseline-snapshot"}:
        # The altered private operations have valid hashes and matching approval phrases.
        phrase = approval_challenge(spec, plan, baseline, **hashes)

    evidence: dict[str, Any] = {
        "single_update_plan": plan,
        "trusted_baseline": baseline,
        "single_update_profile": bundle.updated_profile,
        "single_update_source": bundle.updated_source,
        "prewrite_snapshot": bundle.prewrite_snapshot,
    }
    args = _saved_args(bundle, plan, spec, baseline, phrase, tmp_path)
    flags = {
        "single_update_plan": "--plan",
        "trusted_baseline": "--trusted-baseline",
        "single_update_profile": "--profile",
        "single_update_source": "--source",
        "prewrite_snapshot": "--prewrite-snapshot",
    }
    if case in flags:
        del evidence[case]
        del args[flags[case]]
    elif case in {"normal-instead", "wrong-format"}:
        ordinary = bundle.prewrite_snapshot.snapshot
        path = tmp_path / "ordinary.json"
        path.write_bytes(render_sanitized_snapshot(ordinary))
        if case == "normal-instead":
            del args["--prewrite-snapshot"]
            del evidence["prewrite_snapshot"]
            args["--google-snapshot"] = str(path)
            evidence["normal_snapshot"] = ordinary
        else:
            args["--prewrite-snapshot"] = str(path)
            evidence["prewrite_snapshot"] = ordinary
    elif case == "nested-hash":
        wrapper = bundle.prewrite_snapshot
        nested = wrapper.snapshot.model_copy(update={"collection_metadata_hash": "0" * 64})
        assert nested.collection_metadata_hash != wrapper.snapshot.collection_metadata_hash
        evidence["prewrite_snapshot"] = wrapper.model_copy(update={"snapshot": nested})
        path = Path(args["--prewrite-snapshot"])
        document = json.loads(path.read_bytes())
        document["snapshot"]["collection_metadata_hash"] = nested.collection_metadata_hash
        path.write_bytes(json.dumps(document).encode("utf-8"))

    client = Mock(spec=_Client)
    with pytest.raises((RunSpecError, DispatchError, SnapshotIOError)) as stopped:
        run_test_calendar_write(spec, bundle.target, client, phrase, **evidence, **hashes)
    assert stopped.value.code == code
    assert not client.mock_calls

    bindings, credentials, constructor = Mock(), Mock(), Mock(return_value=client)
    monkeypatch.setattr(cli, "load_google_optional_bindings", bindings)
    monkeypatch.setattr(cli, "load_test_write_credentials", credentials)
    monkeypatch.setattr(cli, "build_test_calendar_write_client", constructor)
    result = _run_cli(args)
    error = capsys.readouterr().err
    if case == "single_update_plan":
        assert result == cli.EXIT_CLI_ERROR and "--plan" in error
    elif case == "trusted_baseline":
        assert result == cli.EXIT_FATAL_GUARD and "requires its trusted Test baseline" in error
    elif case in {"wrong-format", "nested-hash"}:
        assert result == cli.EXIT_INVALID_SNAPSHOT and "Test prewrite snapshot is invalid" in error
    else:
        assert result == cli.EXIT_FATAL_GUARD and stopped.value.public_message in error
    bindings.assert_not_called()
    credentials.assert_not_called()
    constructor.assert_not_called()
    assert not client.mock_calls
    assert not Path(args["--journal-output"]).exists()
    assert not Path(args["--report-output"]).exists()
