from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from conftest import REPOSITORY_ROOT
from phase5a1_helpers import prewrite_page
from test_test_write_journal_phase5a import _duplicate_v1_journal
from test_test_write_journal_phase5a import _run_spec as journal_run_spec
from test_test_write_run_spec_phase5a import _add_run_spec
from test_test_write_transport_phase5a import _budget_inputs, _Client, _prepare, _raw_event, _run

from tridentine_calendar_google_sync.google_errors import SafeGoogleError
from tridentine_calendar_google_sync.sensitive_paths import atomic_write_private_text
from tridentine_calendar_google_sync.test_write_journal import (
    TestWriteJournalEntryStatus as EntryStatus,
)
from tridentine_calendar_google_sync.test_write_journal import (
    TestWriteJournalError as JournalError,
)
from tridentine_calendar_google_sync.test_write_journal import (
    TestWriteJournalPhase as JournalPhase,
)
from tridentine_calendar_google_sync.test_write_journal import (
    TestWriteJournalState as JournalState,
)
from tridentine_calendar_google_sync.test_write_journal import (
    append_test_write_journal_entry,
    calculate_test_write_journal_hash,
    initialize_test_write_journal,
    load_test_write_journal,
    parse_test_write_journal_bytes,
    render_test_write_journal_json,
    verify_test_write_journal,
    write_test_write_journal,
)
from tridentine_calendar_google_sync.test_write_journal import (
    test_write_journal_data as journal_data,
)
from tridentine_calendar_google_sync.test_write_report import (
    build_test_write_json_report,
    render_test_write_json_report,
    render_test_write_text_report,
    verify_test_write_json_report,
)
from tridentine_calendar_google_sync.test_write_run_spec import (
    TestWriteRunSpecError as RunSpecError,
)
from tridentine_calendar_google_sync.test_write_run_spec_io import (
    TestWriteRunSpecIOError as RunSpecIOError,
)
from tridentine_calendar_google_sync.test_write_run_spec_io import (
    load_test_write_run_spec,
    parse_test_write_run_spec_bytes,
    render_test_write_run_spec_json,
    write_test_write_run_spec,
)
from tridentine_calendar_google_sync.test_write_transport import (
    TestWriteExecutionResult as ExecutionResult,
)
from tridentine_calendar_google_sync.test_write_transport import (
    TestWriteExecutionState as ExecutionState,
)
from tridentine_calendar_google_sync.test_write_transport import (
    TestWriteTransportError as TransportError,
)
from tridentine_calendar_google_sync.test_write_transport import (
    calculate_test_write_execution_result_hash,
    run_test_calendar_write,
    verify_test_write_execution_result,
)

pytestmark = pytest.mark.google_test_write


def _schema(name: str) -> dict[str, object]:
    return json.loads((REPOSITORY_ROOT / "schemas" / name).read_text(encoding="utf-8"))


def test_run_spec_json_is_deterministic_strict_and_schema_valid(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = _add_run_spec(tmp_path, synthetic_profile_factory, monkeypatch)
    rendered = render_test_write_run_spec_json(spec)

    assert render_test_write_run_spec_json(spec) == rendered
    parsed = parse_test_write_run_spec_bytes(rendered.encode("utf-8"))
    assert parsed == spec
    jsonschema.validate(json.loads(rendered), _schema("test-write-run-spec-v1.schema.json"))


def test_run_spec_parser_rejects_unknown_duplicate_and_tampered_content(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = _add_run_spec(tmp_path, synthetic_profile_factory, monkeypatch)
    document = json.loads(render_test_write_run_spec_json(spec))

    unknown = dict(document)
    unknown["calendar_id"] = "fixture-forbidden"
    with pytest.raises(RunSpecIOError):
        parse_test_write_run_spec_bytes(json.dumps(unknown).encode("utf-8"))

    tampered = dict(document)
    tampered["plan_hash"] = "f" * 64
    with pytest.raises(RunSpecError):
        parse_test_write_run_spec_bytes(
            (json.dumps(tampered, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        )

    duplicate = render_test_write_run_spec_json(spec).replace(
        '"schema_version": "1.0",',
        '"schema_version": "1.0",\n  "schema_version": "1.0",',
        1,
    )
    with pytest.raises(RunSpecIOError):
        parse_test_write_run_spec_bytes(duplicate.encode("utf-8"))


def test_run_spec_write_is_repository_external_atomic_and_no_overwrite(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = _add_run_spec(tmp_path, synthetic_profile_factory, monkeypatch)
    output = tmp_path / "fixture.test-write-run-spec.json"

    write_test_write_run_spec(spec, output)
    assert load_test_write_run_spec(output) == spec
    with pytest.raises(RunSpecIOError):
        write_test_write_run_spec(spec, output)
    with pytest.raises(RunSpecIOError):
        write_test_write_run_spec(spec, REPOSITORY_ROOT / "forbidden.test-write-run-spec.json")


def test_journal_json_round_trip_hash_chain_and_schema(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = journal_run_spec(tmp_path, synthetic_profile_factory, monkeypatch)
    journal = initialize_test_write_journal(spec)
    journal = append_test_write_journal_entry(
        journal,
        phase=JournalPhase.PREFLIGHT,
        status=EntryStatus.SUCCEEDED,
        api_call_count=1,
        read_retry_count=0,
        mutation_attempt_count=0,
    )
    rendered = render_test_write_journal_json(journal)

    assert render_test_write_journal_json(journal) == rendered
    parsed = parse_test_write_journal_bytes(rendered.encode("utf-8"))
    assert parsed == journal
    verify_test_write_journal(parsed)
    jsonschema.validate(journal_data(journal), _schema("test-write-journal-v1.schema.json"))


def test_journal_parser_and_writer_reject_tamper_unknown_and_overwrite(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal = initialize_test_write_journal(
        journal_run_spec(tmp_path, synthetic_profile_factory, monkeypatch)
    )
    document = journal_data(journal)
    document["calendar_id"] = "fixture-forbidden"
    with pytest.raises(JournalError):
        parse_test_write_journal_bytes(json.dumps(document).encode("utf-8"))

    output = tmp_path / "fixture.test-write-journal.json"
    write_test_write_journal(journal, output)
    with pytest.raises(JournalError):
        write_test_write_journal(journal, output)


def test_rehashed_empty_completed_journal_is_rejected_by_parser_and_schema(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial = initialize_test_write_journal(
        journal_run_spec(tmp_path, synthetic_profile_factory, monkeypatch)
    )
    provisional = initial.model_copy(
        update={"state": JournalState.COMPLETED, "journal_content_hash": "0" * 64}
    )
    forged = provisional.model_copy(
        update={"journal_content_hash": calculate_test_write_journal_hash(provisional)}
    )
    document = forged.model_dump(mode="json")

    with pytest.raises(JournalError):
        parse_test_write_journal_bytes(json.dumps(document).encode("utf-8"))
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(document, _schema("test-write-journal-v1.schema.json"))


def test_rehashed_succeeded_result_rejects_zero_mutation_or_mismatched_terminal_journal(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec, bundle, target, challenge = _prepare(
        tmp_path, synthetic_profile_factory, monkeypatch, update=True
    )
    current = _raw_event(
        spec.operation.current_state,
        event_id=spec.operation.google_event_id,
        etag=spec.operation.expected_etag,
    )
    desired = _raw_event(
        spec.operation.desired_state,
        event_id=spec.operation.google_event_id,
        etag="fixture-etag-lifecycle-regression",
    )
    legitimate = _run(
        spec,
        bundle,
        target,
        _Client(get_queue=[current, desired], patch_queue=[desired]),
        challenge,
    )

    initial = initialize_test_write_journal(spec)
    empty_provisional = initial.model_copy(
        update={"state": JournalState.COMPLETED, "journal_content_hash": "0" * 64}
    )
    empty_completed = empty_provisional.model_copy(
        update={"journal_content_hash": calculate_test_write_journal_hash(empty_provisional)}
    )
    zero_provisional = legitimate.model_copy(
        update={
            "journal": empty_completed,
            "api_call_count": 0,
            "read_retry_count": 0,
            "mutation_attempt_count": 0,
            "result_content_hash": "0" * 64,
        }
    )
    zero_mutation = zero_provisional.model_copy(
        update={"result_content_hash": calculate_test_write_execution_result_hash(zero_provisional)}
    )
    with pytest.raises((TransportError, JournalError)):
        verify_test_write_execution_result(zero_mutation)

    failed_journal = append_test_write_journal_entry(
        initial,
        phase=JournalPhase.PREFLIGHT,
        status=EntryStatus.FAILED,
        api_call_count=1,
        read_retry_count=0,
        mutation_attempt_count=0,
        safe_error_code="test_write_snapshot_hash_mismatch",
        terminal_state=JournalState.FAILED,
    )
    mismatch_provisional = legitimate.model_copy(
        update={
            "journal": failed_journal,
            "api_call_count": 1,
            "read_retry_count": 0,
            "mutation_attempt_count": 0,
            "result_content_hash": "0" * 64,
        }
    )
    mismatched_terminal = mismatch_provisional.model_copy(
        update={
            "result_content_hash": calculate_test_write_execution_result_hash(mismatch_provisional)
        }
    )
    with pytest.raises(TransportError):
        verify_test_write_execution_result(mismatched_terminal)


def test_public_text_and_json_reports_are_deterministic_schema_valid_and_redacted(
    tmp_path: Any,
    synthetic_profile_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec, bundle, target, challenge = _prepare(
        tmp_path, synthetic_profile_factory, monkeypatch, update=True
    )
    current = _raw_event(
        spec.operation.current_state,
        event_id=spec.operation.google_event_id,
        etag=spec.operation.expected_etag,
    )
    desired = _raw_event(
        spec.operation.desired_state,
        event_id=spec.operation.google_event_id,
        etag="fixture-etag-report-new",
    )
    result = _run(
        spec,
        bundle,
        target,
        _Client(get_queue=[current, desired], patch_queue=[desired]),
        challenge,
    )

    text_report = render_test_write_text_report(result)
    json_report = render_test_write_json_report(result)
    report = build_test_write_json_report(result)
    assert render_test_write_text_report(result) == text_report
    assert render_test_write_json_report(result) == json_report
    jsonschema.validate(report, _schema("test-write-report-v1.schema.json"))
    for rendered in (text_report, json_report):
        for value in (
            spec.operation.desired_state.ical_uid,
            spec.operation.google_event_id,
            spec.operation.expected_etag,
            spec.operation.desired_state.summary,
            spec.operation.desired_state.description,
            spec.target_fingerprint,
        ):
            assert value not in rendered
        for forbidden in ("calendar_id", "authorization", "access_token", "refresh_token"):
            assert forbidden not in rendered.casefold()


def test_report_verification_binds_versions_and_semantics_even_when_rehashed(
    tmp_path: Any, synthetic_profile_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, bundle, target, challenge = _prepare(
        tmp_path, synthetic_profile_factory, monkeypatch, update=False
    )
    desired = _raw_event(spec.operation.desired_state)
    normal = _run(
        spec, bundle, target, _Client(import_queue=[desired], get_queue=[desired]), challenge
    )
    stopped = _run(spec, bundle, target, _Client(import_queue=[{}]), challenge)
    v1 = build_test_write_json_report(normal)
    v2 = build_test_write_json_report(stopped)
    verify_test_write_json_report(v1, normal.journal)
    verify_test_write_json_report(v2, stopped.journal)
    duplicate = _duplicate_result()
    for document, wrong_journal in (
        (v1, stopped.journal),
        (v2, normal.journal),
        (v2, duplicate.journal),
        (build_test_write_json_report(duplicate), stopped.journal),
    ):
        with pytest.raises(TransportError):
            verify_test_write_json_report(document, wrong_journal)

    for changes in (
        {"schema_version": "1.0", "result_type": "test-calendar-write-result-v1"},
        {"journal": normal.journal},
        {"success": True},
        {"stopped": False},
        {"read_back_verified": True},
        {"recovered_after_uncertain": True},
        {"mutation_attempt_count": 0},
        {"safe_findings": ("test_write_guard_failed",)},
    ):
        forged = stopped.model_copy(update=changes)
        forged = forged.model_copy(
            update={"result_content_hash": calculate_test_write_execution_result_hash(forged)}
        )
        with pytest.raises(TransportError):
            build_test_write_json_report(forged)

    # A valid hash of the report alone cannot establish which result and journal it describes.
    for changes in (
        {"schema_version": "1.0"},
        {"schema_version": "3.0"},
        {"report_type": "test-calendar-write-report-v1"},
        {"read_back_verified": True},
        {"safe_findings": ["test_write_guard_failed"]},
        {"journal_hash": v1["journal_hash"]},
        {"result_hash": v1["result_hash"]},
    ):
        fields = {**v2, **changes}
        fields.pop("report_content_hash")
        canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(
            b"tridentine-calendar-google-sync:test-write-report:v2\x00" + canonical
        )
        with pytest.raises(TransportError):
            verify_test_write_json_report(
                {**fields, "report_content_hash": digest.hexdigest()}, stopped.journal
            )


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"read_back_verified": True}, id="claims-verified"),
        pytest.param({"safe_findings": ("etag_conflict",)}, id="wrong-stop-reason"),
    ],
)
def test_rehashed_v1_claims_must_match_saved_read_back_412_journal(
    tmp_path: Path, changes: dict[str, object]
) -> None:
    spec, target, bindings, challenge, items, desired = _budget_inputs(tmp_path, update=True)
    failure = SafeGoogleError(
        status=412, reason="etag_conflict", retryable=False, attempt=1, operation="events.get"
    )
    client = _Client(
        list_queue=[prewrite_page(items, summary=target.expected_summary)],
        get_queue=[*items, failure],
        patch_queue=[desired],
    )
    result = run_test_calendar_write(spec, target, client, challenge, **bindings)
    assert [name for name, _ in client.calls] == ["list", "get", "patch", "get"]
    path = tmp_path / "journal.json"
    write_test_write_journal(result.journal, path)
    journal = load_test_write_journal(path)
    assert journal.schema_version == "1.0"
    assert [(entry.phase, entry.status) for entry in journal.entries] == [
        (JournalPhase.PREFLIGHT, EntryStatus.SUCCEEDED),
        (JournalPhase.MUTATION, EntryStatus.SUCCEEDED),
        (JournalPhase.READ_BACK, EntryStatus.FAILED),
    ]
    assert journal.entries[-1].safe_error_code == "test_write_guard_failed"
    assert result.read_back_verified is False
    assert result.safe_findings == ("test_write_guard_failed",)
    verify_test_write_execution_result(result)
    report = build_test_write_json_report(result)
    verify_test_write_json_report(report, journal)

    forged = result.model_copy(update=changes)
    digest = calculate_test_write_execution_result_hash(forged)
    forged = forged.model_copy(update={"result_content_hash": digest})
    fields = {
        **report,
        "result_hash": digest,
        "read_back_verified": forged.read_back_verified,
        "safe_findings": list(forged.safe_findings),
    }
    fields.pop("report_content_hash")
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    fields["report_content_hash"] = hashlib.sha256(
        b"tridentine-calendar-google-sync:test-write-report:v1\x00" + canonical
    ).hexdigest()

    with pytest.raises(TransportError) as result_error:
        verify_test_write_execution_result(forged)
    assert result_error.value.code == "test_write_result_journal_binding_mismatch"
    with pytest.raises(TransportError) as report_error:
        verify_test_write_json_report(fields, journal)
    assert report_error.value.code == "test_write_report_invalid"


def test_target_schema_is_closed_and_accepts_only_synthetic_private_document() -> None:
    from phase5a_helpers import make_test_target_config

    config = make_test_target_config()
    document = {
        **config.model_dump(mode="json"),
        "calendar_id": config.calendar_id,
        "expected_target_fingerprint": config.expected_target_fingerprint,
        "expected_summary": config.expected_summary,
    }
    schema = _schema("test-write-target-v1.schema.json")
    jsonschema.validate(document, schema)
    document["unexpected"] = "rejected"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(document, schema)


def _duplicate_result(*, legacy=False):
    journal = _duplicate_v1_journal(legacy=legacy)
    result = ExecutionResult(
        schema_version="1.0",
        result_type="test-calendar-write-result-v1",
        live_test_write=True,
        test_only=True,
        production_locked=True,
        target_safe_ref=journal.target_safe_ref,
        run_spec_ref=journal.run_spec_ref,
        source_ref=journal.source_ref,
        operation=journal.operation,
        state=ExecutionState(journal.state.value),
        success=False,
        stopped=True,
        read_back_verified=False,
        recovered_after_uncertain=False,
        api_call_count=journal.api_call_count,
        read_retry_count=journal.read_retry_count,
        mutation_attempt_count=1,
        mutation_retry_count=0,
        safe_findings=("duplicate_identity",),
        journal=journal,
        result_content_hash="0" * 64,
    )
    return result.model_copy(
        update={"result_content_hash": calculate_test_write_execution_result_hash(result)}
    )


def test_duplicate_v1_evidence_round_trip_preserves_old_and_new_outcomes(tmp_path):
    pairs = []
    for legacy, state in ((True, "failed"), (False, "uncertain")):
        result = _duplicate_result(legacy=legacy)
        path = tmp_path / f"{state}.journal.json"
        write_test_write_journal(result.journal, path)
        journal = load_test_write_journal(path)
        assert journal == result.journal and journal.state.value == state
        assert journal.entries[-1].status.value == state
        assert journal.entries[-1].safe_error_code == "duplicate_identity"
        assert path.read_text("utf-8") == render_test_write_journal_json(journal)
        jsonschema.validate(journal_data(journal), _schema("test-write-journal-v1.schema.json"))
        path = tmp_path / f"{state}.report.json"
        atomic_write_private_text(path, render_test_write_json_report(result), overwrite=False)
        report = json.loads(path.read_bytes())
        jsonschema.validate(report, _schema("test-write-report-v1.schema.json"))
        verify_test_write_json_report(report, journal)
        assert report["state"] == state and report["safe_findings"] == ["duplicate_identity"]
        assert report["success"] is report["read_back_verified"] is False
        assert report["recovered_after_uncertain"] is False and report["stopped"] is True
        assert (report["mutation_attempt_count"], report["mutation_retry_count"]) == (1, 0)
        text = render_test_write_text_report(result)
        assert f"state: {state}\n" in text and "safe findings: duplicate_identity\n" in text
        pairs.append((journal, report))

    (old, old_report), (new, new_report) = pairs
    other_run = _duplicate_v1_journal(run_ref="R-555555555555")
    for report, journal in ((old_report, new), (new_report, old), (new_report, other_run)):
        with pytest.raises(TransportError):
            verify_test_write_json_report(report, journal)


def _rehash_v1_report(fields):
    data = {k: v for k, v in fields.items() if k != "report_content_hash"}
    canonical = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    data["report_content_hash"] = hashlib.sha256(
        b"tridentine-calendar-google-sync:test-write-report:v1\x00" + canonical
    ).hexdigest()
    return data


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("success", True),
        ("success", 0),
        ("stopped", False),
        ("stopped", 1),
        ("read_back_verified", True),
        ("recovered_after_uncertain", True),
        ("mutation_attempt_count", True),
        ("mutation_retry_count", False),
        ("mutation_retry_count", 1),
        ("api_call_count", 5),
        ("read_retry_count", 0),
        ("test_only", False),
        ("production_locked", 1),
        ("live_test_write", False),
        ("safe_findings", ("write_outcome_uncertain",)),
        ("safe_findings", ("write_outcome_uncertain", "duplicate_identity")),
        ("state", ExecutionState.FAILED),
    ],
)
def test_duplicate_uncertain_rejects_rehashed_result_and_report(field, value):
    result = _duplicate_result()
    forged = result.model_copy(update={field: value})
    digest = calculate_test_write_execution_result_hash(forged)
    forged = forged.model_copy(update={"result_content_hash": digest})
    with pytest.raises(TransportError) as rejected:
        verify_test_write_execution_result(forged)
    assert rejected.value.code != "test_write_result_hash_mismatch"
    assert rejected.value.__context__ is rejected.value.__cause__ is None
    with pytest.raises(TransportError):
        build_test_write_json_report(forged)

    report = build_test_write_json_report(result)
    assert _rehash_v1_report(report) == report
    fields = {**report, field: value, "result_hash": digest}
    tampered = json.loads(json.dumps(_rehash_v1_report(fields)))
    with pytest.raises(TransportError):
        verify_test_write_json_report(tampered, result.journal)


def test_duplicate_uncertain_report_rejects_missing_default_fields():
    result = _duplicate_result()
    report = build_test_write_json_report(result)
    for field in ("test_only", "production_locked", "live_test_write", "mutation_retry_count"):
        fields = dict(report)
        del fields[field]
        with pytest.raises(TransportError):
            verify_test_write_json_report(_rehash_v1_report(fields), result.journal)
