from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest
from phase5a1_helpers import prewrite_page
from phase5c0_helpers import BootstrapBundle, build_bootstrap_bundle
from test_test_write_transport_phase5a import (
    _assert_recovery_result,
    _Client,
    _raw_event,
    _retryable,
)

from tridentine_calendar_google_sync.test_bootstrap_approval import (
    test_bootstrap_add_approval_challenge as approval_challenge,
)
from tridentine_calendar_google_sync.test_bootstrap_run_spec import (
    build_test_bootstrap_add_run_spec,
)
from tridentine_calendar_google_sync.test_bootstrap_run_spec_models import (
    TestBootstrapAddRunSpec as BootstrapRunSpec,
)
from tridentine_calendar_google_sync.test_write_target import (
    TestWriteTargetPolicyError as TargetPolicyError,
)
from tridentine_calendar_google_sync.test_write_transport import (
    TestWriteExecutionState as ExecutionState,
)
from tridentine_calendar_google_sync.test_write_transport import (
    run_test_calendar_write,
    verify_test_write_execution_result,
)

pytestmark = pytest.mark.google_test_write


def _inputs(tmp_path: Path):
    bundle = build_bootstrap_bundle(tmp_path)
    run_spec = build_test_bootstrap_add_run_spec(
        bundle.profile,
        bundle.source,
        bundle.prewrite_snapshot,
        bundle.plan,
        bundle.target,
    )
    challenge = approval_challenge(
        run_spec,
        bundle.plan,
        current_snapshot_hash=run_spec.current_snapshot_hash,
        current_plan_hash=bundle.plan.plan_content_hash,
        current_baseline_hash=None,
    )
    return bundle, run_spec, challenge


def _run(bundle: BootstrapBundle, run_spec: BootstrapRunSpec, client: _Client, challenge: str):
    return run_test_calendar_write(
        run_spec,
        bundle.target,
        client,
        challenge,
        current_snapshot_hash=run_spec.current_snapshot_hash,
        current_plan_hash=bundle.plan.plan_content_hash,
        current_baseline_hash=None,
        bootstrap_plan=bundle.plan,
        bootstrap_profile=bundle.profile,
        bootstrap_source=bundle.source,
        prewrite_snapshot=bundle.prewrite_snapshot,
        sleep=lambda _delay: None,
        jitter=lambda _maximum: 0.0,
    )


def _expected_import_body(bundle: BootstrapBundle) -> dict[str, object]:
    (event,) = bundle.source.events
    assert event.start_date is not None and event.effective_end_date is not None
    return {
        "iCalUID": event.uid,
        "summary": event.summary,
        "description": event.description,
        "start": {"date": event.start_date.isoformat()},
        "end": {"date": event.effective_end_date.isoformat()},
        "eventType": "default",
    }


def _desired_raw(bundle: BootstrapBundle, *, etag: str = "fixture-bootstrap-etag-created"):
    return {
        **_expected_import_body(bundle),
        "id": "evtfixturebootstrapcreated001",
        "etag": etag,
        "status": "confirmed",
    }


def test_bootstrap_add_uses_list_import_get_once_and_never_patch(tmp_path: Path) -> None:
    bundle, run_spec, challenge = _inputs(tmp_path)
    desired = _desired_raw(bundle)
    client = _Client(
        list_queue=[prewrite_page()],
        import_queue=[desired],
        get_queue=[desired],
    )

    result = _run(bundle, run_spec, client, challenge)

    assert result.state is ExecutionState.SUCCEEDED
    assert result.success is True
    assert result.read_back_verified is True
    assert result.mutation_attempt_count == 1
    assert result.mutation_retry_count == 0
    assert [name for name, _values in client.calls] == ["list", "import", "get"]
    assert [name for name, _values in client.calls].count("patch") == 0
    assert client.calls[1][1] == {"body": _expected_import_body(bundle)}
    assert client.calls[2][1] == {"event_id": desired["id"]}
    verify_test_write_execution_result(result)


def test_nonempty_fresh_snapshot_stops_before_import_or_patch(tmp_path: Path) -> None:
    bundle, run_spec, challenge = _inputs(tmp_path)
    existing = _desired_raw(bundle, etag="fixture-existing-etag")
    client = _Client(list_queue=[prewrite_page([existing])])

    result = _run(bundle, run_spec, client, challenge)

    assert result.success is False
    assert result.stopped is True
    assert result.mutation_attempt_count == 0
    assert result.safe_findings == ("test_write_snapshot_hash_mismatch",)
    assert [name for name, _values in client.calls] == ["list"]


def test_production_target_stops_before_list_import_get_or_patch(tmp_path: Path) -> None:
    bundle, run_spec, challenge = _inputs(tmp_path)
    production_target = bundle.target.model_copy(update={"target_environment": "production"})
    client = _Client()

    with pytest.raises(TargetPolicyError):
        run_test_calendar_write(
            run_spec,
            production_target,
            client,
            challenge,
            current_snapshot_hash=run_spec.current_snapshot_hash,
            current_plan_hash=bundle.plan.plan_content_hash,
            current_baseline_hash=None,
            bootstrap_plan=bundle.plan,
            bootstrap_profile=bundle.profile,
            bootstrap_source=bundle.source,
            prewrite_snapshot=bundle.prewrite_snapshot,
        )
    assert client.calls == []


def test_uncertain_import_recovers_by_uid_lookup_without_second_mutation(
    tmp_path: Path,
) -> None:
    bundle, run_spec, challenge = _inputs(tmp_path)
    desired = _desired_raw(bundle)
    client = _Client(
        list_queue=[prewrite_page(), prewrite_page([desired])],
        import_queue=[_retryable("events.import")],
    )

    result = _run(bundle, run_spec, client, challenge)

    assert result.success is True
    assert result.recovered_after_uncertain is True
    assert result.mutation_attempt_count == 1
    assert result.mutation_retry_count == 0
    assert [name for name, _values in client.calls] == ["list", "import", "list"]


@pytest.mark.parametrize(
    "matches",
    ([], ["mismatch"], ["duplicate", "duplicate"]),
)
def test_uncertain_import_nonexact_lookup_stops_without_second_import(
    tmp_path: Path,
    matches: list[str],
) -> None:
    bundle, run_spec, challenge = _inputs(tmp_path)
    desired_state = run_spec.operation.desired_state
    events: list[Mapping[str, object]] = []
    for index, value in enumerate(matches):
        event = _raw_event(
            desired_state,
            event_id=f"evtfixturebootstrapuncertain{index}",
            etag=f"fixture-bootstrap-etag-{index}",
        )
        if value == "mismatch":
            event["summary"] = "Mismatch"
        events.append(event)
    client = _Client(
        list_queue=[prewrite_page(), prewrite_page(events)],
        import_queue=[_retryable("events.import")],
    )

    result = _run(bundle, run_spec, client, challenge)

    assert result.state is ExecutionState.UNCERTAIN
    _assert_recovery_result(
        tmp_path, result, api_calls=3, recovered=False, duplicate=len(matches) > 1
    )
    assert result.success is False
    assert result.stopped is True
    assert result.mutation_retry_count == 0
    assert [name for name, _values in client.calls].count("import") == 1
    assert [name for name, _values in client.calls].count("patch") == 0
