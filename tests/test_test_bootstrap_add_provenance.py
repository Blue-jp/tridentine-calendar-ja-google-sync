from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from conftest import write_profile_directory
from phase5a1_helpers import prewrite_page
from phase5a_helpers import SYNTHETIC_ETAG, SYNTHETIC_EVENT_ID
from phase5c0_helpers import BootstrapBundle, build_prewrite_snapshot, write_test_target_config
from test_test_bootstrap_add_transport_phase5c0 import _inputs
from test_test_write_transport_phase5a import _Client

from tridentine_calendar_google_sync import cli
from tridentine_calendar_google_sync.baseline_models import TrustedBaseline
from tridentine_calendar_google_sync.google_sanitize import render_sanitized_snapshot
from tridentine_calendar_google_sync.test_bootstrap_approval import (
    test_bootstrap_add_approval_challenge as approval_challenge,
)
from tridentine_calendar_google_sync.test_bootstrap_plan import (
    TestBootstrapPlanError as PlanError,
)
from tridentine_calendar_google_sync.test_bootstrap_plan import (
    calculate_test_bootstrap_add_plan_hash,
)
from tridentine_calendar_google_sync.test_bootstrap_plan_io import write_test_bootstrap_add_plan
from tridentine_calendar_google_sync.test_bootstrap_plan_models import TestBootstrapAddPlan as Plan
from tridentine_calendar_google_sync.test_bootstrap_run_spec import (
    TestBootstrapRunSpecError as RunSpecError,
)
from tridentine_calendar_google_sync.test_bootstrap_run_spec import (
    calculate_test_bootstrap_add_operation_hash,
    calculate_test_bootstrap_add_run_spec_hash,
)
from tridentine_calendar_google_sync.test_bootstrap_run_spec_io import (
    write_test_bootstrap_add_run_spec,
)
from tridentine_calendar_google_sync.test_bootstrap_run_spec_models import (
    TestBootstrapAddRunSpec as RunSpec,
)
from tridentine_calendar_google_sync.test_calendar_prewrite_io import (
    TestCalendarPrewriteIOError as SnapshotIOError,
)
from tridentine_calendar_google_sync.test_calendar_prewrite_io import (
    write_test_calendar_prewrite_snapshot,
)
from tridentine_calendar_google_sync.test_write_spec_dispatch import (
    TestWriteSpecDispatchError as DispatchError,
)
from tridentine_calendar_google_sync.test_write_transport import run_test_calendar_write

pytestmark = pytest.mark.google_test_write


def _saved_args(
    bundle: BootstrapBundle, plan: Plan, spec: RunSpec, phrase: str, root: Path
) -> dict[str, str]:
    return {
        "--source": str(bundle.source_path),
        "--profile": bundle.profile.profile_id,
        "--profiles-dir": str(write_profile_directory(bundle.profile, root / "profiles")),
        "--prewrite-snapshot": str(
            write_test_calendar_prewrite_snapshot(bundle.prewrite_snapshot, root / "snapshot.json")
        ),
        "--plan": str(write_test_bootstrap_add_plan(plan, root / "plan.json")),
        "--run-spec": str(write_test_bootstrap_add_run_spec(spec, root / "spec.json")),
        "--confirmation": phrase,
        "--target-config": str(write_test_target_config(bundle.target, root / "target.toml")),
        "--token-file": str(root / "unused-write.json"),
        "--production-read-token-file": str(root / "unused-read.json"),
        "--journal-output": str(root / "journal.json"),
        "--report-output": str(root / "report.json"),
        "--format": "json",
    }


def _cli(args: dict[str, str]) -> int:
    return cli.main(
        ["run-test-calendar-write", "--online", *(part for pair in args.items() for part in pair)]
    )


def test_bootstrap_cli_imports_the_source_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle, spec, phrase = _inputs(tmp_path)
    (event,) = bundle.source.events
    expected = {
        "iCalUID": event.uid,
        "summary": event.summary,
        "description": event.description,
        "start": {"date": event.start_date.isoformat()},
        "end": {"date": event.effective_end_date.isoformat()},
        "eventType": "default",
    }
    response = {**expected, "id": SYNTHETIC_EVENT_ID, "etag": SYNTHETIC_ETAG, "status": "confirmed"}
    client = _Client(list_queue=[prewrite_page()], import_queue=[response], get_queue=[response])
    monkeypatch.setattr(cli, "load_google_optional_bindings", Mock())
    monkeypatch.setattr(cli, "load_test_write_credentials", Mock())
    monkeypatch.setattr(cli, "build_test_calendar_write_client", Mock(return_value=client))
    assert _cli(_saved_args(bundle, bundle.plan, spec, phrase, tmp_path)) == cli.EXIT_VALID

    assert [name for name, _ in client.calls] == ["list", "import", "get"]
    assert client.calls[1][1] == {"body": expected}
    assert client.calls[2][1] == {"event_id": SYNTHETIC_EVENT_ID}
    report = json.loads((tmp_path / "report.json").read_bytes())
    assert report["success"] and report["read_back_verified"]
    assert report["api_call_count"] == 3 and report["mutation_attempt_count"] == 1
    assert report["mutation_retry_count"] == 0


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("ical_uid", "test_bootstrap_evidence_mismatch"),
        ("summary", "test_bootstrap_evidence_mismatch"),
        ("description", "test_bootstrap_evidence_mismatch"),
        ("start_date", "test_bootstrap_evidence_mismatch"),
        ("end_date", "test_bootstrap_evidence_mismatch"),
        ("unreproducible-plan", "test_bootstrap_plan_recomputation_mismatch"),
        ("bootstrap_profile", "test_bootstrap_inputs_required"),
        ("bootstrap_source", "test_bootstrap_inputs_required"),
        ("prewrite_snapshot", "test_bootstrap_inputs_required"),
        ("normal-instead", "test_bootstrap_snapshot_required"),
        ("wrong-format", "test_bootstrap_snapshot_required"),
        ("stale-nested-hash", "invalid_test_prewrite_snapshot"),
        ("nonempty", "bootstrap_snapshot_not_empty_or_safe"),
        ("baseline", "test_bootstrap_plan_required"),
    ],
)
def test_bootstrap_rejects_before_client_use(
    case: str,
    code: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bundle, spec, _ = _inputs(tmp_path)
    plan = bundle.plan
    state = spec.operation.desired_state
    changes = {
        "ical_uid": "other-synthetic@example.invalid",
        "summary": "Another synthetic test",
        "description": "Another synthetic description",
        "start_date": state.start_date - timedelta(days=1),
        "end_date": state.end_date + timedelta(days=1),
    }
    if case in changes:
        operation = spec.operation.model_copy(
            update={"desired_state": state.model_copy(update={case: changes[case]})}
        )
        operation = operation.model_copy(
            update={
                "operation_content_hash": calculate_test_bootstrap_add_operation_hash(operation)
            }
        )
        spec = spec.model_copy(update={"operation": operation})
    elif case == "unreproducible-plan":
        plan = plan.model_copy(update={"diff_hash": "0" * 64})
        plan = plan.model_copy(
            update={"plan_content_hash": calculate_test_bootstrap_add_plan_hash(plan)}
        )
        spec = spec.model_copy(update={"bootstrap_plan_hash": plan.plan_content_hash})

    spec = spec.model_copy(
        update={"run_spec_content_hash": calculate_test_bootstrap_add_run_spec_hash(spec)}
    )
    # The candidate meets Bootstrap policy and can generate a matching challenge.
    phrase = approval_challenge(
        spec,
        plan,
        current_snapshot_hash=spec.current_snapshot_hash,
        current_plan_hash=plan.plan_content_hash,
    )
    args = _saved_args(bundle, plan, spec, phrase, tmp_path)
    evidence: dict[str, Any] = {
        "bootstrap_profile": bundle.profile,
        "bootstrap_source": bundle.source,
        "prewrite_snapshot": bundle.prewrite_snapshot,
    }
    missing = {
        "bootstrap_profile": "--profile",
        "bootstrap_source": "--source",
        "prewrite_snapshot": "--prewrite-snapshot",
    }
    if case in missing:
        del evidence[case]
        del args[missing[case]]
    elif case in {"normal-instead", "wrong-format"}:
        ordinary = bundle.prewrite_snapshot.snapshot
        path = tmp_path / "ordinary.json"
        path.write_bytes(render_sanitized_snapshot(ordinary))
        if case == "normal-instead":
            del evidence["prewrite_snapshot"]
            evidence["normal_snapshot"] = ordinary
            del args["--prewrite-snapshot"]
            args["--google-snapshot"] = str(path)
        else:
            evidence["prewrite_snapshot"] = ordinary
            args["--prewrite-snapshot"] = str(path)
    elif case == "stale-nested-hash":
        wrapper = bundle.prewrite_snapshot
        nested = wrapper.snapshot.model_copy(update={"collection_metadata_hash": "0" * 64})
        assert nested.collection_metadata_hash != wrapper.snapshot.collection_metadata_hash
        evidence["prewrite_snapshot"] = wrapper.model_copy(update={"snapshot": nested})
        path = Path(args["--prewrite-snapshot"])
        document = json.loads(path.read_bytes())
        document["snapshot"]["collection_metadata_hash"] = nested.collection_metadata_hash
        path.write_bytes(json.dumps(document).encode("utf-8"))
    elif case == "nonempty":
        _, nonempty = build_prewrite_snapshot(nonempty=True)
        evidence["prewrite_snapshot"] = nonempty
        args["--prewrite-snapshot"] = str(
            write_test_calendar_prewrite_snapshot(nonempty, tmp_path / "nonempty.json")
        )
    elif case == "baseline":
        evidence["trusted_baseline"] = Mock(spec=TrustedBaseline)
        args["--trusted-baseline"] = str(tmp_path / "must-not-read-baseline.json")

    client = Mock(spec=_Client)
    with pytest.raises((RunSpecError, PlanError, DispatchError, SnapshotIOError)) as stopped:
        run_test_calendar_write(
            spec,
            bundle.target,
            client,
            phrase,
            current_snapshot_hash=spec.current_snapshot_hash,
            current_plan_hash=plan.plan_content_hash,
            bootstrap_plan=plan,
            **evidence,
        )
    assert stopped.value.code == code
    assert not client.mock_calls

    bindings, credentials, constructor = Mock(), Mock(), Mock(return_value=client)
    monkeypatch.setattr(cli, "load_google_optional_bindings", bindings)
    monkeypatch.setattr(cli, "load_test_write_credentials", credentials)
    monkeypatch.setattr(cli, "build_test_calendar_write_client", constructor)
    result = _cli(args)
    error = capsys.readouterr().err
    if case in {"wrong-format", "stale-nested-hash"}:
        assert result == cli.EXIT_INVALID_SNAPSHOT
        assert "Test prewrite snapshot is invalid" in error
    elif case == "baseline":
        assert result == cli.EXIT_FATAL_GUARD
        assert "Bootstrap Add Run Spec cannot use a trusted baseline" in error
    else:
        assert result == cli.EXIT_FATAL_GUARD
        assert stopped.value.public_message in error
    bindings.assert_not_called()
    credentials.assert_not_called()
    constructor.assert_not_called()
    assert not client.mock_calls
    assert not (tmp_path / "journal.json").exists()
    assert not (tmp_path / "report.json").exists()
