"""Offline SDK response processing for Test Calendar mutations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from phase5a1_helpers import make_prewrite_target_config, prewrite_page
from test_cli_phase5c0 import _run_stopped_write_cli
from test_google_test_write_client_phase5a import _Events, _import_body
from test_google_test_write_client_phase5a import synthetic_mutation_http as synthetic_mutation_http
from test_test_write_transport_phase5a import _assert_recovery_result, _budget_inputs

from tridentine_calendar_google_sync.google_errors import SafeGoogleError
from tridentine_calendar_google_sync.google_test_write_client import GoogleTestCalendarWriteClient
from tridentine_calendar_google_sync.test_write_transport import (
    TestWriteExecutionState as State,
)
from tridentine_calendar_google_sync.test_write_transport import run_test_calendar_write

pytestmark = [pytest.mark.google_test_write, pytest.mark.usefixtures("synthetic_mutation_http")]

_MARKER = "SYNTHETIC_DECODE_PRIVATE"
_BAD = _MARKER.encode() + b"\xff"
_METHODS = {"list": "GET", "get": "GET", "import": "POST", "patch": "PATCH"}


def _json(value: object) -> tuple[int, bytes]:
    return 200, json.dumps(value).encode()


def _assert_private(text: str) -> None:
    assert _MARKER not in text
    assert "UnicodeDecodeError" not in text
    assert "invalid start byte" not in text


class _HttpService(_Events):
    """Build real per-call SDK requests. Only the HTTP transport is synthetic."""

    def __init__(self, *replies: tuple[int, bytes] | BaseException) -> None:
        super().__init__()
        self.replies = iter(replies)
        self.executions: list[tuple[str, int]] = []
        self.transports: list[str] = []
        self.statuses: list[int] = []
        self.decodes: list[str] = []
        self.originals: list[tuple[Any, Any]] = []
        self.callback_error: BaseException | None = None

    def events(self) -> _HttpService:
        return self

    def request(self, uri: str, method: str, **kwargs: object) -> tuple[Any, bytes]:
        from httplib2 import Response

        self.transports.append(method)
        reply = next(self.replies)
        if isinstance(reply, BaseException):
            raise reply
        status, data = reply
        return Response({"status": str(status)}), data

    def _request(self, method: str, parameters: dict[str, object]) -> Any:
        from googleapiclient.http import HttpRequest
        from googleapiclient.model import JsonModel

        self.calls.append((method, parameters))
        process = JsonModel().response
        request = HttpRequest(self, process, "https://synthetic.invalid/", method=_METHODS[method])
        self.originals.append((request, process))
        execute = request.execute

        def observed(*, num_retries: int, http=None) -> object:
            assert http is (self if method in {"import", "patch"} else None)
            self.executions.append((method, num_retries))
            try:
                return execute(http=http, num_retries=num_retries)
            except UnicodeDecodeError as exc:
                trace = exc.__traceback__
                while trace is not None:
                    if trace.tb_frame.f_code is JsonModel.deserialize.__code__:
                        self.decodes.append(method)
                    trace = trace.tb_next
                raise

        def on_response(response: Any) -> None:
            self.statuses.append(response.status)
            if method in {"import", "patch"} and self.callback_error is not None:
                raise self.callback_error

        request.add_response_callback(on_response)
        request.execute = observed
        return request

    def check_calls(self, *calls: str) -> None:
        assert [name for name, _ in self.calls] == list(calls)
        assert self.executions == [(name, 0) for name in calls]
        assert self.transports == [_METHODS[name] for name in calls]
        assert all(request.postproc is original for request, original in self.originals)


def _run(inputs, service: _HttpService):
    spec, target, bindings, challenge, *_ = inputs
    return run_test_calendar_write(
        spec,
        target,
        GoogleTestCalendarWriteClient(service, target_config=target),
        challenge,
        **bindings,
    )


@pytest.mark.parametrize(
    ("operation", "outcome"),
    [
        ("import", "verified"),
        ("import", "insufficient"),
        ("import", "duplicate"),
        ("patch", "verified"),
        ("patch", "insufficient"),
        ("import", "read_failure"),
        ("patch", "read_failure"),
    ],
)
def test_sdk_decode_reconciliation(tmp_path: Path, operation: str, outcome: str) -> None:
    update = operation == "patch"
    inputs = _budget_inputs(tmp_path, update=update)
    spec, target, _, _, items, desired = inputs
    desired["etag"] = "synthetic-new-etag"
    assert desired["etag"] != spec.operation.expected_etag
    if outcome == "insufficient":
        del desired["etag" if update else "id"]
    matches = [desired]
    if outcome == "duplicate":
        matches.append({**desired, "id": "other-synthetic"})
    recovery = _json(desired if update else prewrite_page(matches, summary=target.expected_summary))
    if outcome == "read_failure":
        recovery = (200, _BAD)
    status = 200 if update else 201
    service = _HttpService(
        _json(prewrite_page(items, summary=target.expected_summary)),
        *map(_json, items),
        (status, _BAD),
        recovery,
    )
    result = _run(inputs, service)
    lookup = "get" if update else "list"
    assert service.decodes[:1] == [operation]
    assert result.journal.entries[1].status.value == "uncertain", (
        result.state.value,
        result.safe_findings,
        len(service.transports),
    )
    assert service.decodes == [operation] + ([lookup] if outcome == "read_failure" else [])
    assert (
        result.state
        is {
            "verified": State.SUCCEEDED,
            "duplicate": State.UNCERTAIN,
            "insufficient": State.UNCERTAIN,
            "read_failure": State.UNCERTAIN,
        }[outcome]
    ), (result.state.value, result.safe_findings)
    if update:
        service.check_calls("list", "get", "patch", "get")
        assert service.originals[2][0].headers["If-Match"] == spec.operation.expected_etag
        assert service.calls[-1][1]["eventId"] == spec.operation.google_event_id
    else:
        service.check_calls("list", "import", "list")
        assert service.calls[-1][1]["iCalUID"] == spec.operation.desired_state.ical_uid
    assert service.statuses[-2:] == [status, 200]
    _assert_recovery_result(
        tmp_path,
        result,
        api_calls=len(service.transports),
        recovered=outcome == "verified",
        duplicate=outcome == "duplicate",
    )
    _assert_private(repr(result) + repr(result.journal))
    for name in ("journal.json", "report.json"):
        _assert_private((tmp_path / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("where", ["before-response", "callback", "no-success", "other-processor"])
def test_unrelated_decode_is_not_reconciled(tmp_path: Path, where: str) -> None:
    inputs = _budget_inputs(tmp_path, update=False)
    error = UnicodeDecodeError("utf-8", _BAD, 0, 1, _MARKER)
    status = 199 if where == "no-success" else 200
    service = _HttpService(
        _json(prewrite_page()), error if where == "before-response" else (status, _BAD)
    )
    if where == "callback":
        service.callback_error = error
    if where == "other-processor":
        build = service._request

        def different_processor(name, params):
            request = build(name, params)
            if name == "import":
                request.postproc = lambda resp, data: data.decode("utf-8")
                service.originals[-1] = (request, request.postproc)
            return request

        service._request = different_processor
    result = _run(inputs, service)
    service.check_calls("list", "import")
    assert service.statuses == ([200] if where == "before-response" else [200, status])
    assert result.state is State.FAILED and result.safe_findings == ("unknown",)
    assert result.mutation_attempt_count == 1 and result.mutation_retry_count == 0
    _assert_private(repr(result))


@pytest.mark.parametrize(
    ("status", "reason"),
    [(400, "bad_request"), (401, "unauthorized"), (403, "forbidden"), (412, "etag_conflict")],
)
def test_http_rejection_after_callback_keeps_classification(tmp_path, status, reason):
    inputs = _budget_inputs(tmp_path, update=True)
    items = inputs[-2]
    service = _HttpService(
        _json(prewrite_page(items, summary=inputs[1].expected_summary)),
        _json(items[0]),
        (status, _BAD),
    )
    result = _run(inputs, service)
    service.check_calls("list", "get", "patch")
    assert service.statuses == [200, 200, status] and not service.decodes
    assert result.state is (State.ETAG_CONFLICT if status == 412 else State.FAILED)
    assert result.safe_findings == (reason,)
    assert result.mutation_attempt_count == 1 and result.mutation_retry_count == 0
    _assert_private(repr(result))


@pytest.mark.parametrize("update", [False, True], ids=["list", "get"])
def test_preflight_decode_never_starts_mutation(tmp_path: Path, update: bool) -> None:
    inputs = _budget_inputs(tmp_path, update=update)
    service = _HttpService(
        *([_json(prewrite_page(inputs[-2], summary=inputs[1].expected_summary))] if update else []),
        (200, _BAD),
    )
    result = _run(inputs, service)
    service.check_calls(*(["list", "get"] if update else ["list"]))
    assert service.decodes == ["get" if update else "list"]
    assert result.state is State.FAILED and result.safe_findings == ("unknown",)
    assert result.journal.entries[-1].phase.value == "preflight"
    assert result.mutation_attempt_count == result.mutation_retry_count == 0


@pytest.mark.parametrize("kind", ["valid", "bad-json", "no-content", "missing-id"])
def test_sdk_returned_response_contracts(tmp_path: Path, kind: str) -> None:
    inputs = _budget_inputs(tmp_path, update=False)
    desired = inputs[-1]
    change = {
        "valid": _json(desired),
        "bad-json": (200, _MARKER.encode()),
        "no-content": (204, _BAD),
        "missing-id": _json({}),
    }[kind]
    service = _HttpService(
        _json(prewrite_page()),
        change,
        _json(prewrite_page([desired]) if kind == "bad-json" else desired),
    )
    result = _run(inputs, service)
    assert not service.decodes
    assert result.mutation_attempt_count == 1 and result.mutation_retry_count == 0
    if kind in {"missing-id", "no-content"}:
        service.check_calls("list", "import")
        assert result.schema_version == "2.0" and result.state is State.FAILED
        assert result.safe_findings == ("test_write_read_back_identity_missing",)
    else:
        service.check_calls("list", "import", "list" if kind == "bad-json" else "get")
        assert result.state is State.SUCCEEDED and result.read_back_verified
        assert result.recovered_after_uncertain is (kind == "bad-json")
    _assert_private(repr(result))


@pytest.mark.parametrize("replay", [False, True], ids=["other-decode", "previous-decode"])
def test_decode_outside_json_deserialization_keeps_existing_failure(
    tmp_path: Path, replay: bool
) -> None:
    from googleapiclient.model import JsonModel

    # A previously raised exception can have the same bytes and an SDK origin.
    with pytest.raises(UnicodeDecodeError) as prior:
        JsonModel().deserialize(_BAD)

    def fail_log(response, data):
        if replay:
            raise prior.value
        data.decode("utf-8")

    inputs = _budget_inputs(tmp_path, update=False)
    service = _HttpService(_json(prewrite_page()), (200, _BAD))
    build = service._request

    def with_failing_log(name, params):
        request = build(name, params)
        if name == "import":
            # Same status, same bytes and encoding, different origin inside response().
            request.postproc.__self__._log_response = fail_log
        return request

    service._request = with_failing_log
    result = _run(inputs, service)
    service.check_calls("list", "import")
    assert service.statuses == [200, 200]
    assert result.state is State.FAILED and result.safe_findings == ("unknown",)
    assert not result.recovered_after_uncertain
    _assert_private(repr(result))


@pytest.mark.parametrize("failure", [TimeoutError, ConnectionError])
def test_lost_transport_still_uses_existing_recovery(tmp_path: Path, failure) -> None:
    inputs = _budget_inputs(tmp_path, update=False)
    service = _HttpService(
        _json(prewrite_page()),
        failure(),
        _json(prewrite_page([inputs[-1]])),
    )
    result = _run(inputs, service)
    service.check_calls("list", "import", "list")
    assert service.statuses == [200, 200] and not service.decodes
    _assert_recovery_result(tmp_path, result, api_calls=3, recovered=True)


def test_interrupted_request_restores_processor() -> None:
    service = _HttpService((200, _BAD))
    service.callback_error = KeyboardInterrupt()
    client = GoogleTestCalendarWriteClient(service, target_config=make_prewrite_target_config())
    with pytest.raises(KeyboardInterrupt):
        client.import_event(body=_import_body())
    service.check_calls("import")


def test_previous_decode_error_cannot_mark_another_request(tmp_path: Path) -> None:
    inputs = _budget_inputs(tmp_path, update=False)
    service = _HttpService((200, _BAD))
    client = GoogleTestCalendarWriteClient(service, target_config=inputs[1])
    with pytest.raises(SafeGoogleError) as prior:
        client.import_event(body=_import_body())
    assert prior.value.reason == "invalid_response" and not prior.value.retryable
    _assert_private(str(prior.value) + repr(prior.value))
    assert service.decodes == ["import"]
    service.replies = iter([_json(prewrite_page()), prior.value])
    result = run_test_calendar_write(inputs[0], inputs[1], client, inputs[3], **inputs[2])
    service.check_calls("import", "list", "import")
    assert service.statuses == [200, 200]
    assert result.state is State.FAILED and result.safe_findings == (prior.value.reason,)
    assert result.api_call_count == 2 and result.mutation_attempt_count == 1
    assert result.mutation_retry_count == 0


def test_cli_decode_stop_is_private(tmp_path: Path, monkeypatch, capsys) -> None:
    service = _HttpService(_json(prewrite_page()), (200, _BAD), _json(prewrite_page()))
    client = GoogleTestCalendarWriteClient(service, target_config=make_prewrite_target_config())
    journal, report = _run_stopped_write_cli(tmp_path, monkeypatch, client)
    service.check_calls("list", "import", "list")
    assert journal.state.value == report["state"] == "uncertain"
    assert report["safe_findings"] == ["write_outcome_uncertain"]
    captured = capsys.readouterr()
    _assert_private(captured.out + captured.err + repr(journal) + repr(report))
