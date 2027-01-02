"""Count synthetic wire requests independently of runner and SDK attempts."""

from __future__ import annotations

import gc
import gzip
import io
import json
import ssl
import traceback
import weakref
import zlib
from collections import Counter, defaultdict
from functools import partial
from http.client import (
    _MAXHEADERS,
    _MAXLINE,
    HTTPConnection,
    HTTPException,
    HTTPResponse,
    IncompleteRead,
    LineTooLong,
    RemoteDisconnected,
    ResponseNotReady,
    UnknownProtocol,
)
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from phase5a1_helpers import prewrite_page
from test_test_write_transport_phase5a import _budget_inputs
from test_test_write_update_provenance import _approved_inputs, _candidate

from tridentine_calendar_google_sync.google_errors import SafeGoogleError
from tridentine_calendar_google_sync.google_optional import load_google_optional_bindings
from tridentine_calendar_google_sync.google_test_write_client import (
    GoogleTestCalendarWriteClient,
    _MutationDeliveryUnknown,
    _MutationResponseDecodeError,
    build_test_calendar_write_client,
)
from tridentine_calendar_google_sync.google_test_write_client import (
    TestWriteClientError as ClientError,
)
from tridentine_calendar_google_sync.sensitive_paths import atomic_write_private_text
from tridentine_calendar_google_sync.test_write_journal import (
    load_test_write_journal,
    write_test_write_journal,
)
from tridentine_calendar_google_sync.test_write_report import (
    render_test_write_json_report,
    verify_test_write_json_report,
)
from tridentine_calendar_google_sync.test_write_transport import (
    run_test_calendar_write,
    verify_test_write_execution_result,
)

pytestmark = pytest.mark.google_test_write

_PRIVATE = "SYNTHETIC_WIRE_MARKER"
_AUTH_HOST = "auth.invalid"


def _reply(status=200, value=None, headers="", *, data=None, missing=0):
    if data is None:
        data = json.dumps(value or {}).encode()
    return (
        f"HTTP/1.1 {status} Synthetic\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(data) + missing}\r\n{headers}\r\n"
    ).encode() + data


class _Socket:
    """An in-memory socket below HTTPConnection and HTTPResponse."""

    def __init__(self, wire, connection):
        self.wire = wire
        self.connection = connection
        self.pending = bytearray()
        self.closed = False

    def sendall(self, chunk):
        if (
            not self.pending
            and chunk.startswith((b"POST ", b"PATCH "))
            and self.connection.host != _AUTH_HOST
        ):
            self.wire.started += 1
            self.wire.mutation_sockets.append(self)
            if self.wire.case == "partial":
                self.pending.extend(chunk[:8])
                self.wire.partial += 1
                raise ConnectionResetError(_PRIVATE)
        self.pending.extend(chunk)

    def makefile(self, *args, **kwargs):
        raw = bytes(self.pending)
        self.pending.clear()
        head, sep, body = raw.partition(b"\r\n\r\n")
        assert sep
        line, *fields = head.split(b"\r\n")
        method, path, _ = line.decode().split()
        headers = {k.lower(): v.strip() for k, v in (f.split(b":", 1) for f in fields)}
        assert len(body) == int(headers.get(b"content-length", b"0"))
        if self.connection.host == _AUTH_HOST:
            assert method == "POST"
            self.wire.auth += 1
            if self.wire.case in {"refresh-cut", "refresh-gzip"}:
                return io.BytesIO(_broken_body(200, self.wire.case.removeprefix("refresh-")))
            return io.BytesIO(_reply(self.wire.auth_status))
        if method == "GET":
            self.wire.reads += 1
            return io.BytesIO(self.wire.read(path))
        assert method == self.wire.method and body
        assert headers.get(b"accept-encoding") == b"gzip, deflate"
        if method == "PATCH":
            assert headers[b"if-match"].decode() == self.wire.spec.operation.expected_etag
            assert parse_qs(urlsplit(path).query)["sendUpdates"] == ["none"]
            if "normal_plan" in self.wire.bindings:
                assert set(json.loads(body)) == {"summary", "start", "end"}
            else:
                assert set(json.loads(body)) == {"description"}
        self.wire.payload = json.loads(body)
        self.wire.completed += 1
        return self.wire.response_stream(self.wire.mutate())

    def close(self):
        self.closed = True
        if self.wire.case == "close-error" and self in self.wire.mutation_sockets:
            raise OSError(_PRIVATE)


class _Wire:
    def __init__(self, inputs, update, case):
        self.spec, self.target, self.bindings, self.challenge, self.items, self.desired = inputs
        self.method = "PATCH" if update else "POST"
        self.case = case
        self.started = self.completed = self.partial = self.auth = self.reads = 0
        self.refreshes = self.reconnects = self.final_get = 0
        self.counts = Counter()
        self.auth_status = 200
        self.callback = None
        self.response_stream = io.BytesIO
        self.classified = []
        self.sdk_errors = []
        self.body_errors = []
        self.last_error = None
        self.mutation_sockets = []
        self.requests = []
        self.order = []
        self.desired["etag"] = "synthetic-after"
        self.pages = (
            (9 if case == "one-slot" else 8) - int(update)
            if case.startswith("budget-") or case == "one-slot"
            else 1
        )

    def connect(self, connection):
        if connection.host == "redirect.invalid":
            self.counts["redirect"] += 1
            raise AssertionError("unapproved redirect")
        if (
            not self.final_get
            and self.mutation_sockets
            and self.mutation_sockets[0].connection is connection
        ):
            self.reconnects += 1
            if self.case == "no-reconnect":
                raise ConnectionError(_PRIVATE)
        connection.sock = _Socket(self, connection)

    def read(self, path):
        summary = self.target.expected_summary
        if not self.started:
            if self.reads < self.pages:
                return _reply(value=prewrite_page(next_page_token=str(self.reads), summary=summary))
            if self.reads == self.pages:
                return _reply(value=prewrite_page(self.items, summary=summary))
            return _reply(value=self.items[0])
        self.final_get += 1
        if self.final_get == 1:
            if self.case == "budget-get-eof":
                return b""
            if self.case == "budget-get-401":
                return _reply(401)
        if self.case == "lookup-failed":
            return _reply(403)
        desired = dict(self.desired)
        if self.case == "insufficient":
            desired.pop("etag")
        if "iCalUID" in parse_qs(urlsplit(path).query):
            assert parse_qs(urlsplit(path).query)["iCalUID"] == [
                self.spec.operation.desired_state.ical_uid
            ]
            rows = [desired]
            if self.case == "duplicate":
                rows.append({**desired, "id": "synthetic-other"})
            return _reply(value=prewrite_page(rows, summary=summary))
        assert urlsplit(path).path.endswith("/" + desired["id"])
        return _reply(value=desired)

    def mutate(self):
        case = self.case
        if case == "401-all" or (case in ("401-ok", "budget-401") and self.completed == 1):
            return _reply(401)
        if case == "close-error":
            return _reply(412)
        if case == "challenge":
            return _reply(401, headers='WWW-Authenticate: Basic realm="synthetic"\r\n')
        if case == "combined" and self.completed == 2:
            return _reply(401)
        if case == "eof-412" and self.completed == 2:
            return _reply(412)
        if self.completed == 1:
            if case == "bad-status":
                return _PRIVATE.encode() + b"\r\n"
            if case == "not-ready":
                raise ResponseNotReady(_PRIVATE)
            if case == "reset":
                raise ConnectionResetError(_PRIVATE)
            if case == "timeout":
                raise TimeoutError(_PRIVATE)
            if case == "interrupt":
                raise KeyboardInterrupt()
            if case in {
                "eof-ok",
                "eof-412",
                "combined",
                "no-reconnect",
                "insufficient",
                "duplicate",
                "lookup-failed",
                "budget-eof",
            }:
                return b""
        if case.startswith("redirect-"):
            return _reply(int(case[-3:]), headers="Location: https://redirect.invalid/\r\n")
        if case in {"400", "403", "412"}:
            return _reply(int(case))
        if case == "no-id":
            return _reply()
        if case == "decode":
            return _reply(data=b"\xff")
        return _reply(value=self.desired)

    def execute(self):
        return run_test_calendar_write(
            self.spec,
            self.target,
            self.client,
            self.challenge,
            **self.bindings,
            sleep=lambda _: None,
            jitter=lambda _: 0.0,
        )

    def check(self, result, *, sent=1, auth=0, extra_reads=0, retries=0):
        for name in ("dispatch", "create", "execute", "sdk_transport"):
            assert self.counts[name] == 1
        assert self.started == sent, (
            self.started,
            self.completed,
            self.auth,
            self.reads,
            result.api_call_count,
            result.state.value,
        )
        assert self.completed + self.partial == sent
        assert self.counts["http_request"] == sent
        assert self.counts["redirect"] == self.reconnects == 0
        assert all(sock.connection.sock is None for sock in self.mutation_sockets)
        assert self.refreshes == self.auth == auth
        assert all(req.postproc is processor for req, processor in self.requests)
        assert all(sock.closed for sock in self.mutation_sockets)
        assert result.mutation_attempt_count == sent
        assert result.mutation_retry_count == 0
        assert result.read_retry_count == retries
        assert result.api_call_count == self.reads + self.completed + self.partial - extra_reads
        assert result.api_call_count <= 10


def _setup(tmp_path, monkeypatch, update, case, *, inputs=None):
    import httplib2
    from google.auth.credentials import AnonymousCredentials
    from googleapiclient.http import HttpRequest

    wire = _Wire(inputs or _budget_inputs(tmp_path, update=update), update, case)
    # Avoid urllib3's import-time loopback probe in an isolated test process.
    with monkeypatch.context() as scope:
        scope.setattr("socket.has_ipv6", False)
        bindings = load_google_optional_bindings()
    monkeypatch.setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
    monkeypatch.setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
    for env in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(
        httplib2.HTTPSConnectionWithTimeout, "connect", lambda conn: wire.connect(conn)
    )

    class _Auth(AnonymousCredentials):
        def before_request(self, request, method, url, headers):
            if method == wire.method and wire.case.startswith("refresh"):
                self.refresh(request)
            headers["X-Synthetic"] = _PRIVATE

        def refresh(self, request):
            wire.refreshes += 1
            response = request("https://auth.invalid/refresh", method="POST", body=b"synthetic")
            if response.status >= 400:
                raise ValueError(_PRIVATE)
            if wire.case == "refresh-failed":
                raise TimeoutError(_PRIVATE)

    wire.credentials = _Auth()
    wire.client = build_test_calendar_write_client(
        wire.credentials,
        target_config=wire.target,
        build_service=bindings.build_service,
    )
    operation = "patch_event" if update else "import_event"
    dispatch = getattr(GoogleTestCalendarWriteClient, operation)
    create = HttpRequest.__init__
    execute = HttpRequest.execute
    request = HTTPConnection.request

    def count_dispatch(client, **kwargs):
        wire.counts["dispatch"] += 1
        try:
            return dispatch(client, **kwargs)
        except ClientError as exc:
            wire.last_error = exc
            raise
        except SafeGoogleError as exc:
            wire.last_error = exc
            wire.classified.append(
                (exc.status, exc.reason, exc.retryable, exc.attempt, exc.operation)
            )
            assert _PRIVATE not in str(exc) + repr(exc)
            raise

    def count_created(req, *args, **kw):
        create(req, *args, **kw)
        wire.requests.append((req, req.postproc))
        if req.method == wire.method:
            wire.counts["create"] += 1
            if wire.callback is not None:
                req.add_response_callback(wire.callback)
            if wire.case == "unsafe":
                req.http = object()
            if wire.case == "build-failed":
                raise TimeoutError(_PRIVATE)
            if wire.case == "build-value":
                raise ValueError(_PRIVATE)
            if wire.case == "build-chained":
                raise ClientError("test_write_guard_failed", "Local guard") from ValueError(
                    _PRIVATE
                )

    def count_execute(req, *args, **kw):
        assert kw["num_retries"] == 0
        name = req.methodId.split(".")[-1]
        if name == "list" and "iCalUID" in parse_qs(urlsplit(req.uri).query):
            name = "uid"
        wire.order.append(name)
        if req.method == wire.method:
            wire.counts["execute"] += 1
            http = kw.get("http", req.http)
            original = http.request

            def count_transport(*a, **k):
                if not k.get("_credential_refresh_attempt"):
                    wire.counts["sdk_transport"] += 1
                return original(*a, **k)

            with monkeypatch.context() as scope:
                scope.setattr(http, "request", count_transport)
                try:
                    return execute(req, *args, **kw)
                except Exception as exc:
                    wire.sdk_errors.append(type(exc).__name__)
                    if isinstance(
                        exc.__context__, (IncompleteRead, httplib2.FailedToDecompressContent)
                    ):
                        wire.body_errors.append(exc.__context__)
                    raise
        return execute(req, *args, **kw)

    def count_http(conn, method, *args, **kw):
        if method == wire.method and conn.host != _AUTH_HOST:
            wire.counts["http_request"] += 1
        return request(conn, method, *args, **kw)

    monkeypatch.setattr(GoogleTestCalendarWriteClient, operation, count_dispatch)
    monkeypatch.setattr(HttpRequest, "__init__", count_created)
    monkeypatch.setattr(HttpRequest, "execute", count_execute)
    monkeypatch.setattr(HTTPConnection, "request", count_http)
    return wire


def _assert_detached(error):
    # Inspect the exception that crossed the public client boundary, outside the runner.
    assert error.__context__ is error.__cause__ is None
    assert _PRIVATE not in str(error)
    assert _PRIVATE not in repr(error)
    assert _PRIVATE not in "".join(traceback.format_exception(error))


def _evidence(tmp_path, result):
    verify_test_write_execution_result(result)
    jpath = write_test_write_journal(result.journal, tmp_path / "journal.json")
    rpath = tmp_path / "report.json"
    atomic_write_private_text(rpath, render_test_write_json_report(result), overwrite=False)
    journal = load_test_write_journal(jpath)
    report = json.loads(rpath.read_bytes())
    verify_test_write_json_report(report, journal)
    assert journal == result.journal
    assert report["journal_hash"] == journal.journal_content_hash
    assert report["result_hash"] == result.result_content_hash
    assert report["safe_findings"] == list(result.safe_findings)
    assert journal.entries[-1].safe_error_code == next(iter(result.safe_findings), None)
    assert journal.api_call_count == result.api_call_count
    assert journal.mutation_attempt_count == result.mutation_attempt_count
    assert journal.read_retry_count == result.read_retry_count
    assert journal.recovered_after_uncertain is result.recovered_after_uncertain
    assert report["state"] == result.state.value
    assert report["schema_version"] == result.schema_version == journal.schema_version
    for field in (
        "success",
        "stopped",
        "read_back_verified",
        "recovered_after_uncertain",
        "api_call_count",
        "read_retry_count",
        "mutation_attempt_count",
        "mutation_retry_count",
    ):
        assert report[field] == getattr(result, field)
    assert _PRIVATE not in repr(result) + jpath.read_text("utf-8") + rpath.read_text("utf-8")


@pytest.fixture(params=[False, True], ids=["add", "patch"])
def update(request):
    return request.param


@pytest.mark.parametrize(
    "case", ["normal", "refresh", "budget-ok", "budget-get-eof", "budget-get-401"]
)
def test_acknowledged_and_final_read(tmp_path, monkeypatch, update, case):
    wire = _setup(tmp_path, monkeypatch, update, case)
    result = wire.execute()
    assert result.success, (result.state.value, result.safe_findings, wire.order, dict(wire.counts))
    assert result.success and result.read_back_verified and not result.recovered_after_uncertain
    repeated = case.startswith("budget-get")
    assert wire.final_get == 1 + int(repeated)
    if case.startswith("budget"):
        assert result.api_call_count == 10
        assert wire.reads == 9 + int(repeated)
    assert wire.order[-1] == "get"
    wire.check(result, auth=int(case in ("refresh", "budget-get-401")), extra_reads=int(repeated))
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    "case",
    [
        "eof-ok",
        "eof-412",
        "bad-status",
        "not-ready",
        "no-reconnect",
        "partial",
        "reset",
        "timeout",
        "combined",
        "budget-eof",
        "decode",
        "insufficient",
        "lookup-failed",
    ],
)
def test_sent_without_usable_response(tmp_path, monkeypatch, update, case):
    wire = _setup(tmp_path, monkeypatch, update, case)
    result = wire.execute()
    wire.check(result)
    _assert_detached(wire.last_error)
    if case != "decode":
        assert type(wire.last_error) is _MutationDeliveryUnknown
        operation = "events.patch" if update else "events.import"
        assert wire.classified == [(None, "transport_error", False, 1, operation)]
    assert wire.partial == int(case == "partial")
    assert wire.final_get == 1 and wire.order[-1] == ("get" if update else "uid")
    assert result.api_call_count == (10 if case == "budget-eof" else 3 + int(update))
    assert result.journal.entries[1].status.value == "uncertain"
    assert result.journal.entries[-1].phase.value == "uncertain_check"
    recovered = case not in ("insufficient", "lookup-failed")
    assert result.read_back_verified is result.recovered_after_uncertain is recovered
    assert result.success is recovered and result.stopped is not recovered
    assert result.state.value == ("succeeded" if recovered else "uncertain")
    assert result.journal.state.value == ("completed" if recovered else "uncertain")
    assert result.safe_findings == (() if recovered else ("write_outcome_uncertain",))
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("401-ok", "unauthorized"),
        ("401-all", "unauthorized"),
        ("challenge", "unauthorized"),
        ("budget-401", "unauthorized"),
        ("400", "bad_request"),
        ("403", "forbidden"),
        ("412", "etag_conflict"),
        ("close-error", "etag_conflict"),
        ("redirect-302", "unknown"),
        ("redirect-303", "unknown"),
        ("redirect-307", "unknown"),
        ("redirect-308", "unknown"),
        ("cut-403", "unknown"),
        ("gzip-429", "unknown"),
        ("cut-500", "unknown"),
    ],
)
def test_rejection_or_unclassified_body_error(tmp_path, monkeypatch, update, case, code):
    wire = _setup(tmp_path, monkeypatch, update, case)
    if case.startswith(("cut-", "gzip-")):
        kind, status = case.split("-")
        wire.mutate = lambda: _broken_body(int(status), kind)
    result = wire.execute()
    wire.check(result)
    assert result.safe_findings == (code,)
    assert result.state.value == ("etag_conflict" if code == "etag_conflict" else "failed")
    assert not result.read_back_verified and not result.recovered_after_uncertain
    assert wire.final_get == 0
    assert result.api_call_count == (9 if case == "budget-401" else 2 + int(update))
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    "case", ["one-slot", "refresh-failed", "unsafe", "build-failed", "build-value", "build-chained"]
)
def test_rejected_before_send(tmp_path, monkeypatch, update, case):
    wire = _setup(tmp_path, monkeypatch, update, case)
    result = wire.execute()
    assert result.state.value == "failed"
    assert result.journal.entries[-1].phase.value == "preflight"
    assert result.mutation_attempt_count == result.mutation_retry_count == wire.started == 0
    assert wire.counts["http_request"] == 0
    assert all(req.postproc is original for req, original in wire.requests)
    assert wire.completed == wire.partial == wire.final_get == 0
    assert wire.auth == int(case == "refresh-failed")
    assert result.api_call_count == wire.reads == (9 if case == "one-slot" else 1 + int(update))
    assert wire.counts["execute"] == int(case == "refresh-failed")
    if case != "one-slot":
        assert type(wire.last_error) is ClientError
        _assert_detached(wire.last_error)
        assert wire.last_error.code == "test_write_guard_failed"
        if case == "build-chained":
            assert wire.last_error.public_message == "Local guard"
        elif case.startswith("build-"):
            assert wire.last_error.public_message == "Test mutation could not be constructed"
        else:
            assert wire.last_error.public_message == "Test mutation could not be sent safely"
    _evidence(tmp_path, result)


def _assert_duplicate_stop(journal):
    assert journal.schema_version == "1.0" and journal.operation.value == "add"
    assert journal.state.value == "uncertain"
    assert [(e.phase.value, e.status.value, e.safe_error_code) for e in journal.entries] == [
        ("preflight", "succeeded", None),
        ("mutation", "uncertain", "write_outcome_uncertain"),
        ("uncertain_check", "uncertain", "duplicate_identity"),
    ]
    assert [e.mutation_attempt_count for e in journal.entries] == [0, 1, 1]
    assert journal.mutation_attempt_count == 1 and journal.mutation_retry_count == 0
    assert all(
        e.mutation_retry_count == 0 and not e.recovered_after_uncertain for e in journal.entries
    )
    assert not journal.recovered_after_uncertain


@pytest.mark.parametrize("case", ["duplicate", "no-id"])
def test_add_terminal_contracts(tmp_path, monkeypatch, case):
    wire = _setup(tmp_path, monkeypatch, False, case)
    result = wire.execute()
    wire.check(result)
    assert result.state.value == ("failed" if case == "no-id" else "uncertain")
    if case == "duplicate":
        _assert_duplicate_stop(result.journal)
    assert result.schema_version == ("2.0" if case == "no-id" else "1.0")
    assert result.safe_findings == (
        ("test_write_read_back_identity_missing" if case == "no-id" else "duplicate_identity"),
    )
    assert wire.final_get == int(case == "duplicate")
    _evidence(tmp_path, result)


def test_interrupt_then_independent_request(tmp_path, monkeypatch, update):
    wire = _setup(tmp_path, monkeypatch, update, "interrupt")
    with pytest.raises(KeyboardInterrupt):
        wire.execute()
    assert wire.completed == 1 and wire.mutation_sockets[0].closed
    assert all(req.postproc is original for req, original in wire.requests)
    wire.case = "normal"
    wire.started = wire.reads = 0
    assert wire.execute().success
    assert wire.completed == 2 and wire.final_get == 1


def _google_error(status, reason, *, challenge=None, **overrides):
    error = {"code": status, "message": _PRIVATE, "errors": [{"reason": reason}]}
    error.update(overrides)
    if challenge is None:
        challenge = 'Bearer realm="synthetic"' if status == 401 else ""
    headers = f"WWW-Authenticate: {challenge}\r\n" if challenge else ""
    return _reply(status, {"error": error}, headers)


def _assert_refusal(tmp_path, wire, status):
    result = wire.execute()
    wire.check(result)
    patch = wire.method == "PATCH"
    operation = "events.patch" if patch else "events.import"
    reason = "unauthorized" if status == 401 else "etag_conflict"
    terminal = "failed" if status == 401 else "etag_conflict"
    assert result.state.value == terminal, (
        result.state.value,
        result.journal.state.value,
        result.read_back_verified,
        result.recovered_after_uncertain,
        wire.final_get,
        wire.sdk_errors,
    )
    assert wire.classified == [(status, reason, False, 1, operation)], wire.sdk_errors
    assert type(wire.last_error) is SafeGoogleError
    _assert_detached(wire.last_error)
    assert wire.final_get == 0
    assert wire.reads == wire.pages + int(patch)
    assert result.api_call_count == wire.reads + 1
    assert not result.success and result.stopped
    assert not result.read_back_verified and not result.recovered_after_uncertain
    assert result.safe_findings == (reason,)
    assert result.schema_version == "1.0"
    assert result.journal.state.value == terminal
    assert [
        (x.phase.value, x.status.value, x.safe_error_code, x.api_call_count)
        for x in result.journal.entries
    ] == [
        ("preflight", "succeeded", None, wire.reads),
        ("mutation", "failed", reason, wire.reads + 1),
    ]
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize(
    "reason",
    [
        "backendError",
        "internalError",
        "rateLimitExceeded",
        "userRateLimitExceeded",
    ],
)
def test_explicit_refusal_prevents_false_recovery(tmp_path, monkeypatch, update, status, reason):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    # The rejected write changes nothing. A different writer has independently
    # reached the desired state, visible only if the runner tries to reconcile.
    wire.desired["etag"] = "synthetic-independent-version"
    if not update:
        wire.desired["id"] = "synthetic-other-writer"
    wire.mutate = lambda: _google_error(status, reason)
    _assert_refusal(tmp_path, wire, status)


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize(
    "variant",
    [
        "matching",
        "quota",
        "message",
        "details",
        "content",
        "wrong-code",
        "object",
        "array",
        "integer",
        "invalid-json",
        "invalid-utf8",
        "compressed",
    ],
)
def test_refusal_body_cannot_change_status(tmp_path, monkeypatch, update, status, variant):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    matching = "authError" if status == 401 else "conditionNotMet"
    if variant == "compressed":
        body = json.dumps(
            {"error": {"code": status, "message": _PRIVATE, "errors": [{"reason": "backendError"}]}}
        ).encode()
        reply = _reply(status, headers="Content-Encoding: gzip\r\n", data=gzip.compress(body))
    elif variant in ("invalid-json", "invalid-utf8"):
        reply = _reply(status, data=b"\xff" if variant == "invalid-utf8" else _PRIVATE.encode())
    else:
        overrides = {
            "message": {"message": "backendError"},
            "details": {"details": [{"reason": "rateLimitExceeded"}]},
            "content": {"details": [{"reason": "notListed"}]},
            "wrong-code": {"code": 412 if status == 401 else 401},
            "object": {"message": {}},
            "array": {"message": []},
            "integer": {"message": 1},
        }
        reason = {
            "quota": "quotaExceeded",
            "content": "backendError",
            "wrong-code": "backendError",
        }.get(variant, matching)
        reply = _google_error(status, reason, **overrides.get(variant, {}))
    wire.mutate = lambda: reply
    _assert_refusal(tmp_path, wire, status)


def test_401_overrides_conflict_reason(tmp_path, monkeypatch, update):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _google_error(401, "conditionNotMet")
    _assert_refusal(tmp_path, wire, 401)


@pytest.mark.parametrize(
    "challenge",
    ["", 'Bearer realm="synthetic"', "Bearer", 'Basic realm="synthetic"'],
    ids=["absent", "realm", "bare", "basic"],
)
def test_refusal_challenge_cannot_hide_401(tmp_path, monkeypatch, update, challenge):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _google_error(401, "authError", challenge=challenge)
    _assert_refusal(tmp_path, wire, 401)


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize("case", ["insufficient", "lookup-failed", "budget-refusal", "close-error"])
def test_refusal_never_reconciles(tmp_path, monkeypatch, update, status, case):
    wire = _setup(tmp_path, monkeypatch, update, case)
    wire.mutate = lambda: _google_error(status, "backendError")
    _assert_refusal(tmp_path, wire, status)


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        pytest.param(401, "conditionNotMet", id="conditionNotMet"),
        pytest.param(401, "backendError", id="backendError"),
        (412, "backendError"),
    ],
)
def test_import_refusal_before_duplicate_lookup(tmp_path, monkeypatch, status, reason):
    wire = _setup(tmp_path, monkeypatch, False, "duplicate")
    wire.mutate = lambda: _google_error(status, reason)
    _assert_refusal(tmp_path, wire, status)


def _broken_body(status, kind):
    marker = _PRIVATE.encode()
    if kind == "cut":
        return _reply(status, data=marker, missing=1)
    if kind == "chunked":
        return (
            f"HTTP/1.1 {status} Synthetic\r\nTransfer-Encoding: chunked\r\n\r\n"
            f"{len(marker) + 1:x}\r\n"
        ).encode() + marker
    return _reply(status, headers=f"Content-Encoding: {kind}\r\n", data=b"\xff\xff" + marker)


class _BodyService:
    """Apply the complete request (or a competing write) before damaging the reply."""

    def __init__(self, wire, kind, *, status=200, outcome="applied"):
        self.wire = wire
        self.kind = kind
        self.status = status
        self.outcome = outcome
        self.events = list(wire.items)
        self.applied = 0
        self.preflight = wire.read
        wire.mutate = self.mutate
        wire.read = self.read

    def mutate(self):
        wire = self.wire
        assert wire.completed == 1
        if self.outcome == "other":
            self.events = [{**wire.desired, "etag": "other-version"}]
        elif self.outcome not in {"unchanged", "others-only"}:
            previous = self.events[0] if self.events else {"id": wire.desired["id"]}
            event = {**previous, **wire.payload, "etag": "new-version"}
            self.events = [event]
            self.applied += 1
        if self.outcome in {"applied-and-other", "others-only"}:
            # Persist the competing writes before the reply is lost or damaged.
            for i in range(len(self.events), 2):
                self.events.append({**wire.desired, "id": f"{_PRIVATE}-{i}", "etag": _PRIVATE})
        if self.kind == "eof":
            return b""
        if self.status in (401, 412):
            return _reply(self.status)
        return _broken_body(self.status, self.kind)

    def read(self, path):
        wire = self.wire
        if not wire.completed:
            return self.preflight(path)
        wire.final_get += 1
        if self.outcome == "second-page-failed" and wire.final_get == 2:
            assert parse_qs(urlsplit(path).query)["pageToken"] == ["next"]
            return _reply(403)
        if self.outcome == "read-failed":
            return _reply(403)
        rows = [dict(event) for event in self.events]
        if self.outcome in {"colorId", "eventLabelId"}:
            rows[0][self.outcome] = "unexpected"
        if self.outcome in {"duplicate", "second-page-failed", "budget"}:
            rows.append({**rows[0], "id": "second"})
        if self.outcome == "mismatch":
            rows[0]["summary"] = "different"
        if self.outcome == "wrong-id":
            rows[0]["id"] = "different"
        if self.outcome.startswith("missing-"):
            del rows[0][self.outcome.removeprefix("missing-")]
        if self.outcome.startswith("empty-"):
            rows[0][self.outcome.removeprefix("empty-")] = ""
        if wire.method == "POST":
            assert parse_qs(urlsplit(path).query)["iCalUID"] == [
                wire.spec.operation.desired_state.ical_uid
            ]
            more = self.outcome in {"second-page-failed", "budget"}
            page = prewrite_page(
                rows, summary=wire.target.expected_summary, next_page_token="next" if more else None
            )
            return _reply(value=page)
        assert urlsplit(path).path.endswith("/" + wire.spec.operation.google_event_id)
        return _reply(value=rows[0])


def _normal_inputs(tmp_path, update):
    inputs = _approved_inputs(tmp_path, add=not update)
    plan, spec, challenge = _candidate(inputs, "approved")
    bindings = {
        "normal_plan": plan,
        "current_snapshot_hash": spec.current_snapshot_hash,
        "current_plan_hash": plan.plan_content_hash,
        "current_baseline_hash": spec.trusted_baseline_hash,
    }
    if update:
        bindings.update(
            update_profile=inputs.profile,
            update_source=inputs.source,
            update_snapshot=inputs.snapshot,
            trusted_baseline=inputs.baseline,
        )
    else:
        bindings.update(
            normal_profile=inputs.profile,
            normal_source=inputs.source,
            normal_snapshot=inputs.snapshot,
        )
    return spec, inputs.target, bindings, challenge, inputs.page["items"], inputs.after


def _interrupt_response(wire, kind, status, *, response_refs=None):
    """Use the real HTTP parser. Only the mutation gets this stream."""
    observed = []
    interim = b"HTTP/1.1 100 Continue\r\n\r\n"
    header_errors = {
        "reset": ConnectionResetError,
        "timeout": TimeoutError,
        "tls-headers": ssl.SSLEOFError,
    }

    class Stream(io.BytesIO):
        def readline(self, *args, **kwargs):
            if response_refs is not None and not response_refs:
                response = wire.mutation_sockets[0].connection._receiving
                assert type(response) is HTTPResponse
                response_refs.append(weakref.ref(response))
            if kind == "tls" and not self.tell():
                observed.append("tls")
                raise ssl.SSLEOFError(_PRIVATE)
            if kind == "continue-only" and self.tell() == len(interim):
                observed.append("no-final-status")
                raise OSError(_PRIVATE)
            if kind in header_errors and self.tell():
                raise header_errors[kind](_PRIVATE)
            if kind == "headers" and self.tell():
                observed.append("headers")
                raise OSError(_PRIVATE)
            line = super().readline(*args, **kwargs)
            if line.startswith(b"HTTP/"):
                observed.append(line.split()[1])
            return line

    def stream(_):
        if kind == "protocol":
            return Stream(_reply(status).replace(b"HTTP/1.1", b"HTTP/3.0"))
        if kind == "long":
            return Stream(b"HTTP/1.1 200 " + b"x" * 65536 + b"\r\n")
        if kind == "long-header":
            return Stream(_reply(status, headers="X-Test: " + "a" * 65536 + "\r\n"))
        if kind == "continue-only":
            return Stream(interim)
        if kind in {"count", "continue"}:
            prefix = interim if kind == "continue" else b""
            return Stream(prefix + _reply(status, headers="X-Test: 1\r\n" * 101))
        return Stream(_reply(status))

    wire.response_stream = stream
    return observed


@pytest.mark.parametrize(
    ("kind", "error"),
    [
        ("protocol", UnknownProtocol),
        ("long", LineTooLong),
        ("count", HTTPException),
        ("tls", ssl.SSLEOFError),
        ("headers", OSError),
    ],
)
def test_getresponse_parser_failure(tmp_path, monkeypatch, update, kind, error):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "eof")
    observed = _interrupt_response(wire, kind, 200)
    failures = []
    begin = HTTPResponse.begin

    def parse(response):
        try:
            return begin(response)
        except (OSError, HTTPException) as exc:
            failures.append(type(exc))
            raise

    monkeypatch.setattr(HTTPResponse, "begin", parse)
    result = wire.execute()
    wire.check(result)
    assert failures == [error]
    assert observed == {"tls": ["tls"], "headers": [b"200", "headers"]}.get(kind, [b"200"])
    assert service.applied == 1
    _check_reconciliation(tmp_path, wire, result, recovered=True)


def _check_reconciliation(tmp_path, wire, result, *, recovered, code=None):
    operation = "events.patch" if wire.method == "PATCH" else "events.import"
    assert wire.started == wire.completed == 1
    assert type(wire.last_error) is _MutationDeliveryUnknown
    assert wire.classified == [(None, "transport_error", False, 1, operation)]
    _assert_detached(wire.last_error)
    assert wire.order[-1] == ("get" if wire.method == "PATCH" else "uid")
    assert result.schema_version == "1.0"
    assert result.state.value == ("succeeded" if recovered else "uncertain")
    assert result.journal.state.value == ("completed" if recovered else "uncertain")
    assert result.read_back_verified is result.recovered_after_uncertain is recovered
    assert result.success is recovered and result.stopped is not recovered
    assert result.safe_findings == (() if recovered else (code,))
    assert [(e.phase.value, e.status.value, e.safe_error_code) for e in result.journal.entries] == [
        ("preflight", "succeeded", None),
        ("mutation", "uncertain", "write_outcome_uncertain"),
        ("uncertain_check", "recovered" if recovered else "uncertain", code),
    ]
    _evidence(tmp_path, result)


@pytest.mark.parametrize("normal", [False, True], ids=["dedicated", "normal"])
@pytest.mark.parametrize("outcome", ["applied", "unchanged", "other"])
def test_getresponse_writer_outcome(tmp_path, monkeypatch, update, normal, outcome):
    inputs = _normal_inputs(tmp_path, update) if normal else None
    wire = _setup(tmp_path, monkeypatch, update, "normal", inputs=inputs)
    service = _BodyService(wire, "eof", outcome=outcome)
    # A UID query returns only the target, even if preflight listed the whole calendar.
    service.events = [wire.items[0]] if update else []
    _interrupt_response(wire, "protocol", 200)
    result = wire.execute()
    wire.check(result)
    assert service.applied == int(outcome == "applied")
    if outcome == "other":
        assert service.events[0]["etag"] == "other-version"
    assert wire.final_get == 1
    assert wire.order == (["list", "get", "patch", "get"] if update else ["list", "import", "uid"])
    # The read establishes the desired state, not which actor applied it.
    recovered = outcome != "unchanged"
    _check_reconciliation(
        tmp_path,
        wire,
        result,
        recovered=recovered,
        code=None if recovered else "write_outcome_uncertain",
    )


@pytest.mark.parametrize(
    ("update", "outcome"),
    [
        (False, "missing-id"),
        (True, "wrong-id"),
        (True, "missing-etag"),
        (False, "mismatch"),
        (True, "read-failed"),
        (False, "colorId"),
        (True, "eventLabelId"),
        (False, "duplicate"),
        (False, "second-page-failed"),
        (False, "budget"),
    ],
)
def test_getresponse_inconclusive(tmp_path, monkeypatch, update, outcome):
    case = "budget-lookup" if outcome == "budget" else "normal"
    wire = _setup(tmp_path, monkeypatch, update, case)
    service = _BodyService(wire, "eof", outcome=outcome)
    _interrupt_response(wire, "headers", 200)
    result = wire.execute()
    wire.check(result)
    assert service.applied == 1
    assert wire.final_get == (2 if outcome == "second-page-failed" else 1)
    if outcome == "budget":
        assert result.api_call_count == 10
    code = "duplicate_identity" if outcome == "duplicate" else "write_outcome_uncertain"
    _check_reconciliation(tmp_path, wire, result, recovered=False, code=code)


def _assert_partial_stop(tmp_path, wire, result, service):
    wire.check(result)
    update = wire.method == "PATCH"
    operation = "events.patch" if update else "events.import"
    assert service.applied == 0
    if service.outcome == "other":
        assert service.events == [{**wire.desired, "etag": "other-version"}]
    assert wire.started == wire.completed == wire.counts["http_request"] == 1
    assert wire.final_get == wire.reconnects == result.mutation_retry_count == 0
    assert wire.order == (["list", "get", "patch"] if update else ["list", "import"])
    assert wire.reads == 1 + int(update)
    assert type(wire.last_error) is SafeGoogleError
    assert wire.classified == [(None, "unknown", False, 1, operation)]
    _assert_detached(wire.last_error)
    assert result.state.value == result.journal.state.value == "failed"
    assert result.schema_version == "1.0" and result.safe_findings == ("unknown",)
    assert result.stopped and not result.success
    assert not result.read_back_verified and not result.recovered_after_uncertain
    assert [(e.phase.value, e.status.value, e.safe_error_code) for e in result.journal.entries] == [
        ("preflight", "succeeded", None),
        ("mutation", "failed", "unknown"),
    ]
    _evidence(tmp_path, result)


def _run_partial_status(tmp_path, monkeypatch, update, status, kind, outcome):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "eof", status=status, outcome=outcome)
    refs = []
    observed = _interrupt_response(wire, kind, status, response_refs=refs)
    result = wire.execute()
    wire.check(result)
    lines = ([b"100"] if kind == "continue" else []) + [str(status).encode()]
    assert observed == lines + (["headers"] if kind == "headers" else [])
    assert service.applied == 0
    if outcome == "other":
        assert service.events == [{**wire.desired, "etag": "other-version"}]
    assert wire.mutation_sockets[0].connection._receiving is None
    gc.collect()
    assert len(refs) == 1 and refs[0]() is None
    return wire, service, result


@pytest.mark.parametrize("status", [403, 429, 500])
@pytest.mark.parametrize("kind", ["headers", "tls-headers", "count", "long-header", "protocol"])
@pytest.mark.parametrize("outcome", ["unchanged", "other"])
def test_getresponse_other_status_no_new_recovery(
    tmp_path, monkeypatch, update, status, kind, outcome
):
    wire, service, result = _run_partial_status(
        tmp_path, monkeypatch, update, status, kind, outcome
    )
    _assert_partial_stop(tmp_path, wire, result, service)


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (302, "headers"),
        (400, "protocol"),
        (404, "count"),
        (408, "headers"),
        (409, "tls-headers"),
        (502, "long-header"),
        (503, "protocol"),
        (504, "headers"),
        (403, "continue"),
        (429, "continue"),
        (500, "continue"),
    ],
)
def test_getresponse_partial_redirect_or_error(tmp_path, monkeypatch, update, status, kind):
    wire, service, result = _run_partial_status(
        tmp_path, monkeypatch, update, status, kind, "other"
    )
    _assert_partial_stop(tmp_path, wire, result, service)


@pytest.mark.parametrize("status", [302, 403, 429, 500])
@pytest.mark.parametrize("kind", ["reset", "timeout"])
@pytest.mark.parametrize("outcome", ["unchanged", "other"])
def test_getresponse_existing_recovery(tmp_path, monkeypatch, update, status, kind, outcome):
    wire, service, result = _run_partial_status(
        tmp_path, monkeypatch, update, status, kind, outcome
    )
    if status in (403, 429):
        _assert_partial_stop(tmp_path, wire, result, service)
        return
    # Preserve the existing read on other connection losses.
    assert wire.final_get == 1
    recovered = outcome == "other"
    _check_reconciliation(
        tmp_path,
        wire,
        result,
        recovered=recovered,
        code=None if recovered else "write_outcome_uncertain",
    )


@pytest.mark.parametrize(
    ("status", "kind"), [(200, "continue"), (204, "headers"), (299, "protocol")]
)
def test_getresponse_partial_success_status(tmp_path, monkeypatch, update, status, kind):
    wire, _, result = _run_partial_status(tmp_path, monkeypatch, update, status, kind, "unchanged")
    assert wire.final_get == 1
    _check_reconciliation(tmp_path, wire, result, recovered=False, code="write_outcome_uncertain")


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize("kind", ["headers", "count"])
@pytest.mark.parametrize("outcome", ["unchanged", "other"])
def test_getresponse_partial_headers(tmp_path, monkeypatch, update, status, kind, outcome):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "unused", status=status, outcome=outcome)
    observed = _interrupt_response(wire, kind, status)
    result = wire.execute()
    assert observed == [str(status).encode()] + (["headers"] if kind == "headers" else [])
    _assert_partial_stop(tmp_path, wire, result, service)


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize(
    "kind", ["reset", "timeout", "tls-headers", "long-header", "continue", "protocol"]
)
def test_getresponse_partial_variants(tmp_path, monkeypatch, update, status, kind):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "unused", status=status, outcome="other")
    observed = _interrupt_response(wire, kind, status)
    result = wire.execute()
    assert observed == ([b"100"] if kind == "continue" else []) + [str(status).encode()]
    _assert_partial_stop(tmp_path, wire, result, service)


@pytest.mark.parametrize("status", [401, 412])
def test_getresponse_normal_plan_partial(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "normal", inputs=_normal_inputs(tmp_path, update))
    service = _BodyService(wire, "unused", status=status, outcome="other")
    observed = _interrupt_response(wire, "headers", status)
    result = wire.execute()
    assert observed == [str(status).encode(), "headers"]
    _assert_partial_stop(tmp_path, wire, result, service)


def test_getresponse_continue_without_final_status(tmp_path, monkeypatch, update):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "eof")
    observed = _interrupt_response(wire, "continue-only", 100)
    result = wire.execute()
    wire.check(result)
    assert observed == [b"100", "no-final-status"] and service.applied == 1
    _check_reconciliation(tmp_path, wire, result, recovered=True)


@pytest.mark.parametrize("status", [401, 412])
def test_getresponse_reused_header_error(tmp_path, monkeypatch, status):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    error = OSError(_PRIVATE)
    error.status = error.status_code = status
    error.resp = SimpleNamespace(status=status)

    class Headers(io.BytesIO):
        def readline(self, *args, **kwargs):
            if self.tell():
                raise error
            return super().readline(*args, **kwargs)

    wire.response_stream = Headers
    send = wire.mutate
    wire.mutate = lambda: _reply(status)
    first = wire.execute()
    wire.check(first)
    assert first.safe_findings == ("unknown",) and wire.final_get == 0
    _assert_detached(wire.last_error)

    class NoStatus(io.BytesIO):
        def readline(self, *args, **kwargs):
            raise error

    # Even the same error and its old traceback cannot supply this response's status.
    wire.started = wire.completed = wire.reads = 0
    wire.mutate = send
    wire.response_stream = NoStatus
    second = wire.execute()
    assert wire.started == wire.completed == wire.final_get == 1
    assert wire.counts["http_request"] == 2 and wire.reconnects == 0
    assert wire.mutation_sockets[0].connection is not wire.mutation_sockets[1].connection
    assert second.success and second.recovered_after_uncertain and not second.mutation_retry_count
    assert type(wire.last_error) is _MutationDeliveryUnknown
    _assert_detached(wire.last_error)
    _evidence(tmp_path, second)


@pytest.mark.parametrize("kind", ["ok", "partial", "no-status", "interrupt", "exit"])
def test_getresponse_response_lifetime(tmp_path, monkeypatch, kind):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    seen = []
    begin = HTTPResponse.begin

    def track(response):
        if wire.completed and not wire.final_get:
            assert type(response) is HTTPResponse
            conn = wire.mutation_sockets[0].connection
            seen.append((weakref.ref(response), getattr(conn, "_receiving", None) is response))
        return begin(response)

    monkeypatch.setattr(HTTPResponse, "begin", track)
    if kind in {"partial", "interrupt", "exit"}:
        wire.mutate = lambda: _reply(412, headers=f"X-Test: {_PRIVATE}\r\n")

        error_type = {"partial": TimeoutError, "interrupt": KeyboardInterrupt, "exit": SystemExit}[
            kind
        ]

        class Interrupted(io.BytesIO):
            def readline(self, *args, **kwargs):
                if self.tell():
                    raise error_type(_PRIVATE)
                return super().readline(*args, **kwargs)

        wire.response_stream = Interrupted
    elif kind == "no-status":
        wire.mutate = lambda: b""

    if kind in {"interrupt", "exit"}:
        with pytest.raises(KeyboardInterrupt if kind == "interrupt" else SystemExit):
            wire.execute()
        assert wire.final_get == 0
    else:
        result = wire.execute()
        wire.check(result)
        assert result.success is (kind != "partial")
        if wire.last_error:
            _assert_detached(wire.last_error)
        _evidence(tmp_path, result)
    assert wire.started == wire.completed == 1 and wire.reconnects == 0
    assert len(seen) == 1 and seen[0][1]
    assert all(req.postproc is original for req, original in wire.requests)
    sock = wire.mutation_sockets[0]
    assert sock.closed and sock.connection.sock is None and sock.connection._receiving is None
    # Keep the connection and public error alive while checking the response is collectible.
    gc.collect()
    assert seen[0][0]() is None


@pytest.mark.parametrize("status", [401, 412])
def test_getresponse_untrusted_status(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "normal")

    def fail():
        exc = OSError(_PRIVATE)
        exc.status = exc.status_code = status
        exc.resp = SimpleNamespace(status=status)
        raise exc

    wire.mutate = fail
    result = wire.execute()
    wire.check(result)
    _check_reconciliation(tmp_path, wire, result, recovered=True)


@pytest.mark.parametrize("stage", ["connect", "body", "callback", "read"])
def test_getresponse_scope(tmp_path, monkeypatch, stage):
    wire = _setup(tmp_path, monkeypatch, False, "normal")

    def fail(*args):
        raise OSError(_PRIVATE)

    if stage == "connect":
        connect = wire.connect

        def connect_after_preflight(connection):
            if wire.reads:
                raise ssl.SSLEOFError(_PRIVATE)
            connect(connection)

        wire.connect = connect_after_preflight
    elif stage == "body":

        class BrokenBody(io.BytesIO):
            read = fail

        wire.response_stream = BrokenBody
    elif stage == "callback":
        wire.callback = fail
    else:
        read = wire.read
        wire.read = lambda path: fail() if wire.completed else read(path)

    result = wire.execute()
    sent = int(stage != "connect")
    assert wire.started == wire.completed == result.mutation_attempt_count == sent
    assert wire.reconnects == result.mutation_retry_count == 0
    if stage == "body":
        wire.check(result)
        assert wire.final_get == 1
        _check_reconciliation(tmp_path, wire, result, recovered=True)
        return
    assert result.state.value == "failed" and not result.recovered_after_uncertain
    phase = {"connect": "preflight", "read": "read_back"}.get(stage, "mutation")
    assert result.journal.entries[-1].phase.value == phase
    if stage != "read":
        _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


def _chunk_reply(status, data, kind, *, over=True):
    """Finite wire bytes. MAXLINE includes the terminating CRLF."""

    def padded(prefix):
        return prefix.ljust(_MAXLINE + int(over) - 2, b"a") + b"\r\n"

    raw = f"HTTP/1.1 {status} Synthetic\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
    if data:
        raw += f"{len(data):x}\r\n".encode() + data + b"\r\n"
    raw += padded(b"0;ext=") if kind == "size" else b"0\r\n"
    if kind == "trailer":
        raw += padded(b"X-Test: ")
    elif kind == "count":
        raw += b"X-Test: 1\r\n" * (_MAXHEADERS + int(over))
    return raw + b"\r\n"


def _standard_chunk_read(payload):
    sock = SimpleNamespace(makefile=lambda *args: io.BytesIO(payload))
    with HTTPResponse(sock) as response:
        response.begin()
        return response.read()


def _counts_trailers():
    # Probe the unmodified parser independently of the adapter and its recovery result.
    try:
        data = _standard_chunk_read(_chunk_reply(200, b"{}", "count"))
    except HTTPException as exc:
        assert type(exc) is HTTPException
        return True
    assert data == b"{}"
    return False


def _track_chunk_response(wire):
    refs = []

    class Stream(io.BytesIO):
        def readline(self, *args, **kwargs):
            if not refs:
                response = wire.mutation_sockets[0].connection._receiving
                assert type(response) is HTTPResponse
                refs.append(weakref.ref(response))
            return super().readline(*args, **kwargs)

    wire.response_stream = Stream
    return refs


def _assert_chunk_released(wire, refs):
    sock = wire.mutation_sockets[0]
    assert sock.closed and sock.connection.sock is None
    assert sock.connection._receiving is None
    assert getattr(sock.connection, "_chunk_response", None) is None
    assert getattr(sock.connection, "_success_response", None) is None
    assert getattr(sock.connection, "_body_source", None) is None
    assert all(req.postproc is original for req, original in wire.requests)
    gc.collect()
    assert len(refs) == 1 and refs[0]() is None


@pytest.mark.parametrize("normal", [False, True], ids=["dedicated", "normal"])
@pytest.mark.parametrize(
    ("status", "kind", "late"),
    [
        (200, "size", False),
        (201, "size", True),
        (202, "trailer", False),
        (299, "trailer", True),
        (200, "count", True),
    ],
)
def test_chunk_parser_origin(tmp_path, monkeypatch, update, normal, status, kind, late):
    inputs = _normal_inputs(tmp_path, update) if normal else None
    wire = _setup(tmp_path, monkeypatch, update, "normal", inputs=inputs)
    service = _BodyService(wire, "eof")
    service.events = [wire.items[0]] if update else []
    data = json.dumps(wire.desired).encode() if late else b""
    payload = _chunk_reply(status, data, kind)
    rejected = kind != "count" or _counts_trailers()
    if rejected:
        with pytest.raises(HTTPException) as error:
            _standard_chunk_read(payload)
        assert type(error.value) is (HTTPException if kind == "count" else LineTooLong)
    else:
        # A parser without a trailer count limit returns the JSON normally.
        assert _standard_chunk_read(payload) == data
        wire.read = service.preflight

    refs = _track_chunk_response(wire)
    apply = wire.mutate

    def reply():
        apply()
        return payload

    wire.mutate = reply
    result = wire.execute()
    wire.check(result)
    assert service.applied == wire.final_get == 1
    assert result.api_call_count == 3 + int(update)
    assert wire.mutation_sockets[0].connection.body_status == status
    if rejected:
        assert wire.sdk_errors == ["_InterruptedSend"]
        _check_reconciliation(tmp_path, wire, result, recovered=True)
    else:
        assert not wire.sdk_errors and not wire.classified
        assert result.success and result.read_back_verified and not result.recovered_after_uncertain
        assert wire.order[-1] == "get"
        _evidence(tmp_path, result)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("kind", ["plain", "size", "trailer", "count"])
def test_chunk_parser_at_limit(tmp_path, monkeypatch, update, kind):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    data = json.dumps(wire.desired).encode()
    payload = _chunk_reply(200, data, kind, over=False)
    assert _standard_chunk_read(payload) == data
    refs = _track_chunk_response(wire)
    wire.mutate = lambda: payload
    result = wire.execute()
    wire.check(result)
    assert wire.final_get == 1 and wire.order[-1] == "get"
    assert not wire.sdk_errors and not wire.classified
    assert result.success and result.read_back_verified and not result.recovered_after_uncertain
    assert result.journal.entries[-1].phase.value == "read_back"
    _evidence(tmp_path, result)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("update", "outcome"),
    [
        (False, "unchanged"),
        (True, "unchanged"),
        (False, "other"),
        (True, "other"),
        (True, "mismatch"),
        (False, "missing-id"),
        (True, "wrong-id"),
        (True, "missing-etag"),
        (False, "colorId"),
        (True, "eventLabelId"),
        (True, "read-failed"),
        (False, "applied-and-other"),
        (False, "same-id"),
        (False, "second-page-failed"),
        (False, "budget"),
    ],
)
def test_chunk_parser_reconciliation(tmp_path, monkeypatch, update, outcome):
    case = "budget-lookup" if outcome == "budget" else "normal"
    wire = _setup(tmp_path, monkeypatch, update, case)
    service = _BodyService(wire, "eof", outcome=outcome)
    refs = _track_chunk_response(wire)
    apply = wire.mutate

    def reply():
        apply()
        if outcome == "same-id":
            service.events.append(dict(service.events[0]))
        return _chunk_reply(200, b"", "trailer")

    wire.mutate = reply
    result = wire.execute()
    wire.check(result)
    assert service.applied == int(outcome not in {"unchanged", "other"})
    if outcome == "other":
        assert service.events == [{**wire.desired, "etag": "other-version"}]
    if outcome == "unchanged":
        assert service.events == wire.items
    assert wire.final_get == (2 if outcome == "second-page-failed" else 1)
    assert result.api_call_count == (
        10 if outcome == "budget" else 2 + int(update) + wire.final_get
    )
    # Recovery proves a matching observation only, with no writer or exactly-once guarantee.
    recovered = outcome == "other"
    duplicate = outcome in {"applied-and-other", "same-id"}
    if duplicate:
        _assert_duplicate_stop(result.journal)
    code = "duplicate_identity" if duplicate else "write_outcome_uncertain"
    _check_reconciliation(
        tmp_path, wire, result, recovered=recovered, code=None if recovered else code
    )
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("status", [204, 302, 401, 403, 412, 429, 500])
def test_chunk_parser_excluded_status(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _chunk_reply(status, b"", "size")
    result = wire.execute()
    wire.check(result)
    assert wire.sdk_errors == ["LineTooLong"]
    assert wire.final_get == 0 and result.state.value == "failed"
    assert result.safe_findings == ("unknown",)
    assert not result.read_back_verified and not result.recovered_after_uncertain
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


def _native_readline(error):
    # A closed generator throws immediately. This callable adds no Python frame
    # below the parser's readline call, unlike a Python function raising error.
    generator = (value for value in ())
    generator.close()
    return defaultdict(partial(generator.throw, error)).__getitem__


@pytest.mark.parametrize(
    "kind",
    [
        "native-size",
        "native-trailer",
        "native-count",
        "foreign",
        "prior-size",
        "prior-count",
        "line",
        "http",
        "subclass",
        "tls",
        "os",
        "close",
    ],
)
def test_chunk_parser_wrong_origin(tmp_path, monkeypatch, kind):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    foreign = _chunk_reply(200, b"", "size")
    error = LineTooLong(_PRIVATE)
    if kind.startswith("prior-"):
        if kind == "prior-count":
            foreign = _reply(200, headers="X-Test: 1\r\n" * (_MAXHEADERS + 1))
        with pytest.raises(HTTPException) as caught:
            _standard_chunk_read(foreign)
        error = caught.value
        assert type(error) is (HTTPException if kind == "prior-count" else LineTooLong)
    elif kind in {"http", "native-count"}:
        error = HTTPException(_PRIVATE)
    elif kind == "subclass":
        error = UnknownProtocol(_PRIVATE)
    elif kind == "tls":
        error = ssl.SSLEOFError(_PRIVATE)
    elif kind == "os":
        error = OSError(_PRIVATE)

    class Stream(io.BytesIO):
        def readline(self, *args, **kwargs):
            if wire.mutation_sockets[0].connection.body_status is not None:
                if kind == "foreign":
                    return _standard_chunk_read(foreign)
                if kind != "close" and not kind.startswith("native-"):
                    raise error
            line = super().readline(*args, **kwargs)
            if (kind == "native-size" and line == b"\r\n") or (
                kind in {"native-trailer", "native-count"} and line == b"0\r\n"
            ):
                self.readline = _native_readline(error)
            return line

        def close(self):
            if not self.closed:
                super().close()
                if kind == "close":
                    raise error

    wire.mutate = lambda: _chunk_reply(200, b"", "plain")
    wire.response_stream = Stream
    result = wire.execute()
    wire.check(result)
    if kind in ("tls", "os"):
        # These are stream failures, not framing errors raised by the parser.
        assert wire.sdk_errors == ["_InterruptedSend"] and wire.final_get == 1
        _check_reconciliation(tmp_path, wire, result, recovered=True)
        return
    assert wire.sdk_errors == [type(error).__name__]
    assert wire.final_get == 0 and result.state.value == "failed"
    assert result.safe_findings == ("unknown",) and not result.recovered_after_uncertain
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("stage", ["before", "refresh", "callback", "postproc", "read", "lookup"])
def test_chunk_parser_other_stages(tmp_path, monkeypatch, stage):
    from googleapiclient.model import JsonModel

    wire = _setup(tmp_path, monkeypatch, True, "refresh" if stage == "refresh" else "normal")
    payload = _chunk_reply(200, b"", "size")
    seen = []

    def fail(*args):
        seen.append(stage)
        return _standard_chunk_read(payload)

    if stage == "before":
        original = wire.credentials.before_request

        def before(request, method, url, headers):
            if method == wire.method:
                fail()
            original(request, method, url, headers)

        wire.credentials.before_request = before
    elif stage == "refresh":
        wire.credentials.refresh = fail
    elif stage == "callback":
        wire.callback = fail
    elif stage == "postproc":
        deserialize = JsonModel.deserialize

        def process(model, content):
            if wire.completed:
                fail()
            return deserialize(model, content)

        monkeypatch.setattr(JsonModel, "deserialize", process)
    else:
        read = wire.read

        def get(path):
            if wire.completed:
                wire.final_get += 1
                return payload
            return read(path)

        wire.read = get
        if stage == "lookup":
            wire.mutate = lambda: b""

    result = wire.execute()
    sent = stage not in {"before", "refresh"}
    assert seen == ([] if stage in {"read", "lookup"} else [stage])
    assert wire.started == wire.completed == result.mutation_attempt_count == int(sent)
    assert wire.reconnects == result.mutation_retry_count == 0
    assert wire.final_get == int(stage in {"read", "lookup"})
    assert not result.success and not result.recovered_after_uncertain
    if wire.last_error:
        _assert_detached(wire.last_error)
    if stage == "lookup":
        _check_reconciliation(
            tmp_path, wire, result, recovered=False, code="write_outcome_uncertain"
        )
    else:
        phase = "read_back" if stage == "read" else "mutation" if sent else "preflight"
        assert result.state.value == "failed" and result.journal.entries[-1].phase.value == phase
        _evidence(tmp_path, result)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_chunk_parser_interrupt(tmp_path, monkeypatch, interrupt):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    refs = _track_chunk_response(wire)
    tracked = wire.response_stream

    class Interrupted(tracked):
        def readline(self, *args, **kwargs):
            if wire.mutation_sockets[0].connection.body_status is not None:
                raise interrupt()
            return super().readline(*args, **kwargs)

    wire.response_stream = Interrupted
    wire.mutate = lambda: _chunk_reply(200, b"", "plain")
    with pytest.raises(interrupt):
        wire.execute()
    assert wire.started == wire.completed == 1 and wire.final_get == wire.reconnects == 0
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("status", "kind", "outcome"),
    [
        (200, "cut", "applied"),
        (200, "gzip", "applied"),
        (201, "chunked", "applied"),
        (202, "deflate", "applied"),
        (299, "zlib", "applied"),
        (200, "cut", "unchanged"),
        (200, "gzip", "unchanged"),
        (200, "cut", "other"),
        (200, "gzip", "missing-etag"),
        (200, "cut", "empty-etag"),
        (200, "gzip", "mismatch"),
        (200, "cut", "read-failed"),
    ],
)
def test_success_body_failure(tmp_path, monkeypatch, update, status, kind, outcome):
    case = "budget-body" if outcome == "applied" else "normal"
    wire = _setup(tmp_path, monkeypatch, update, case)
    service = _BodyService(wire, kind, status=status, outcome=outcome)
    result = wire.execute()
    wire.check(result)
    assert service.applied == int(outcome not in {"other", "unchanged"})
    expected_error = "IncompleteRead" if kind in {"cut", "chunked"} else "FailedToDecompressContent"
    assert [type(error).__name__ for error in wire.body_errors] == [expected_error]
    assert wire.final_get == 1 and wire.order[-1] == ("get" if update else "uid")
    assert result.api_call_count == (10 if case == "budget-body" else 3 + int(update))
    assert type(wire.last_error) is _MutationDeliveryUnknown
    operation = "events.patch" if update else "events.import"
    assert wire.classified == [(None, "transport_error", False, 1, operation)]
    _assert_detached(wire.last_error)
    mutation, check = result.journal.entries[-2:]
    assert (mutation.phase.value, mutation.status.value) == ("mutation", "uncertain")
    assert check.phase.value == "uncertain_check"
    # A matching observation cannot establish which writer made the change.
    recovered = outcome in {"applied", "other"}
    assert check.status.value == ("recovered" if recovered else "uncertain")
    assert result.read_back_verified is result.recovered_after_uncertain is recovered
    assert result.success is recovered
    assert result.state.value == ("succeeded" if recovered else "uncertain")
    assert result.safe_findings == (() if recovered else ("write_outcome_uncertain",))
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("update", "outcome"),
    [(False, "missing-id"), (False, "empty-id"), (False, "duplicate"), (True, "wrong-id")],
)
def test_body_failure_identity_evidence(tmp_path, monkeypatch, update, outcome):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "gzip", outcome=outcome)
    result = wire.execute()
    wire.check(result)
    assert service.applied == wire.final_get == 1
    assert result.journal.entries[1].status.value == "uncertain"
    assert not result.read_back_verified and not result.recovered_after_uncertain
    duplicate = outcome == "duplicate"
    assert result.state.value == "uncertain"
    if duplicate:
        # Only the returned page has two rows in this case.
        assert len(service.events) == 1
        _assert_duplicate_stop(result.journal)
    reason = "duplicate_identity" if duplicate else "write_outcome_uncertain"
    assert result.safe_findings == (reason,)
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("kind", "outcome"),
    [
        ("eof", "applied-and-other"),
        ("eof", "others-only"),
        ("cut", "applied-and-other"),
        ("gzip", "applied-and-other"),
    ],
)
def test_import_recovery_with_competing_writes(tmp_path, monkeypatch, kind, outcome):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    service = _BodyService(wire, kind, outcome=outcome)
    result = wire.execute()
    wire.check(result)
    assert service.applied == int(outcome == "applied-and-other")
    assert len(service.events) == len({row["id"] for row in service.events}) == 2
    assert {row["iCalUID"] for row in service.events} == {wire.payload["iCalUID"]}
    assert wire.order == ["list", "import", "uid"] and wire.final_get == 1
    assert type(wire.last_error) is _MutationDeliveryUnknown
    _assert_detached(wire.last_error)
    assert result.state.value == "uncertain" and result.safe_findings == ("duplicate_identity",)
    assert not result.success and result.stopped and not result.read_back_verified
    assert not result.recovered_after_uncertain
    _assert_duplicate_stop(result.journal)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [401, 412])
def test_refusal_after_competing_write(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    service = _BodyService(wire, "unused", status=status, outcome="other")
    _assert_refusal(tmp_path, wire, status)
    assert service.applied == 0 and service.events[0]["etag"] == "other-version"


@pytest.mark.parametrize("kind", ["gzip", "deflate", "zlib", "no-content"])
def test_intact_body_is_not_recovery(tmp_path, monkeypatch, update, kind):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    if kind == "no-content":
        wire.mutate = lambda: _reply(204, data=b"")
    else:
        compress = gzip.compress if kind == "gzip" else zlib.compress
        data = compress(json.dumps(wire.desired).encode())
        wire.mutate = lambda: _reply(headers=f"Content-Encoding: {kind}\r\n", data=data)
    result = wire.execute()
    wire.check(result)
    assert not result.recovered_after_uncertain
    assert result.journal.entries[1].status.value == "succeeded"
    if not update and kind == "no-content":
        assert result.schema_version == "2.0" and wire.final_get == 0
        assert result.safe_findings == ("test_write_read_back_identity_missing",)
    else:
        assert result.success and wire.final_get == 1 and wire.order[-1] == "get"
    _evidence(tmp_path, result)


@pytest.mark.parametrize("kind", ["cut", "gzip"])
@pytest.mark.parametrize("stage", ["before", "refresh", "read", "callback", "postproc"])
def test_unrelated_body_failure(tmp_path, monkeypatch, stage, kind):
    import httplib2
    from googleapiclient.model import JsonModel

    wire = _setup(tmp_path, monkeypatch, stage in {"before", "postproc"}, "normal")
    # The exception carries plausible metadata, but it isn't this response's body failure.
    foreign = httplib2.Response({"status": "200"})
    error = (
        IncompleteRead(_PRIVATE.encode())
        if kind == "cut"
        else httplib2.FailedToDecompressContent(_PRIVATE, foreign, _PRIVATE.encode())
    )
    error.status = 200
    error.response = foreign
    seen = []

    def fail(*args):
        seen.append(stage)
        raise error

    if stage == "before":
        original = wire.credentials.before_request

        def before(request, method, url, headers):
            if method == wire.method:
                fail()
            return original(request, method, url, headers)

        monkeypatch.setattr(wire.credentials, "before_request", before)
    elif stage == "refresh":
        wire.case = "refresh-" + kind
    elif stage == "read":
        read = wire.read

        def read_back(path):
            if wire.completed:
                wire.final_get += 1
                return _broken_body(200, kind)
            return read(path)

        wire.read = read_back
    elif stage == "callback":
        wire.callback = fail
    else:
        deserialize = JsonModel.deserialize

        def postproc(model, content):
            if wire.completed:
                fail()
            return deserialize(model, content)

        monkeypatch.setattr(JsonModel, "deserialize", postproc)

    result = wire.execute()
    sent = stage not in {"before", "refresh"}
    assert seen == ([] if stage in {"refresh", "read"} else [stage])
    assert wire.auth == int(stage == "refresh")
    assert wire.completed == wire.started == result.mutation_attempt_count == int(sent)
    assert result.mutation_retry_count == wire.reconnects == 0
    assert wire.final_get == int(stage == "read")
    assert result.state.value == "failed" and not result.recovered_after_uncertain
    phase = "read_back" if stage == "read" else "mutation" if sent else "preflight"
    assert result.journal.entries[-1].phase.value == phase
    if stage != "read":
        assert type(wire.last_error) is (SafeGoogleError if sent else ClientError)
        _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("kind", ["cut", "gzip"])
def test_prior_body_error_during_another_response(tmp_path, monkeypatch, kind):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    send = wire.mutate
    wire.mutate = lambda: _broken_body(200, kind)
    assert wire.execute().recovered_after_uncertain
    prior = wire.body_errors.pop()
    expected = "IncompleteRead" if kind == "cut" else "FailedToDecompressContent"
    assert type(prior).__name__ == expected
    wire.started = wire.completed = wire.reads = wire.final_get = 0
    wire.mutate = send
    read = HTTPResponse.read

    def unrelated_read(response, *args):
        if wire.completed:
            assert response.status == 200
            raise prior
        return read(response, *args)

    monkeypatch.setattr(HTTPResponse, "read", unrelated_read)
    result = wire.execute()
    assert result.state.value == "failed" and result.safe_findings == ("unknown",)
    assert wire.started == wire.completed == result.mutation_attempt_count == 1
    assert wire.final_get == result.mutation_retry_count == 0
    assert type(wire.last_error) is SafeGoogleError
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


def _body_exchange(tmp_path, monkeypatch, operation, status, outcome="other", framing="length"):
    patch = operation == "update"
    inputs = None if operation == "bootstrap" else _normal_inputs(tmp_path, patch)
    wire = _setup(tmp_path, monkeypatch, patch, "normal", inputs=inputs)
    service = _BodyService(wire, "eof", status=status, outcome=outcome)
    service.events = [wire.items[0]] if patch else []
    challenge = 'WWW-Authenticate: Bearer realm="test"\r\n' if status == 401 else ""

    def reply():
        service.mutate()
        if framing == "length":
            return _reply(status, headers=challenge)
        head = f"HTTP/1.1 {status} Synthetic\r\n{challenge}".encode()
        if framing == "eof":
            return head + b"Connection: close\r\n\r\n{}"
        return head + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Test: 1\r\n\r\n"

    wire.mutate = reply
    return wire, service


def _interrupt_body(wire, status, failure, stage="body"):
    refs = _track_chunk_response(wire)
    seen = []

    class Stream(wire.response_stream):
        def interrupt(self):
            conn = wire.mutation_sockets[0].connection
            response = refs[0]()
            assert conn._receiving is None and conn.body_status == response.status == status
            assert response.fp is (None if stage == "close" else self)
            seen.append(stage)
            raise failure(_PRIVATE)

        def read(self, *args):
            if stage == "body":
                assert super().read(1) == b"{"
                self.interrupt()
            return super().read(*args)

        def readline(self, *args):
            line = super().readline(*args)
            if (stage == "size" and line == b"2\r\n") or (
                stage == "trailer" and line == b"X-Test: 1\r\n"
            ):
                self.interrupt()
            return line

        def close(self):
            if not self.closed:
                super().close()
                if stage == "close":
                    self.interrupt()

    wire.response_stream = Stream
    return refs, seen


@pytest.mark.parametrize("operation", ["add", "bootstrap", "update"])
@pytest.mark.parametrize("failure", [ssl.SSLEOFError, OSError])
def test_success_body_oserror_applied(tmp_path, monkeypatch, operation, failure):
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, 200, "applied")
    refs, seen = _interrupt_body(wire, 200, failure)
    result = wire.execute()
    wire.check(result)
    assert seen == ["body"] and service.applied == 1
    assert wire.reads - wire.final_get == 1 + int(operation == "update")
    assert wire.final_get == 1 and result.api_call_count == 3 + int(operation == "update")
    assert wire.order == (
        ["list", "get", "patch", "get"] if operation == "update" else ["list", "import", "uid"]
    )
    _check_reconciliation(tmp_path, wire, result, recovered=True)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("framing", "stage", "failure"),
    [
        ("eof", "body", OSError),
        ("chunked", "body", ssl.SSLEOFError),
        ("chunked", "size", OSError),
        ("chunked", "trailer", ssl.SSLEOFError),
        ("length", "close", ssl.SSLEOFError),
        ("chunked", "close", OSError),
    ],
)
def test_success_body_oserror_stream(tmp_path, monkeypatch, framing, stage, failure):
    wire, service = _body_exchange(tmp_path, monkeypatch, "add", 201, "applied", framing)
    refs, seen = _interrupt_body(wire, 201, failure, stage)
    result = wire.execute()
    wire.check(result)
    assert seen == [stage] and service.applied == 1 and wire.final_get == 1
    _check_reconciliation(tmp_path, wire, result, recovered=True)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("operation", "outcome"),
    [
        ("add", "unchanged"),
        ("update", "unchanged"),
        ("bootstrap", "mismatch"),
        ("add", "missing-id"),
        ("update", "wrong-id"),
        ("update", "missing-etag"),
        ("bootstrap", "duplicate"),
        ("add", "second-page-failed"),
        ("update", "read-failed"),
        ("add", "other"),
        ("update", "other"),
    ],
)
def test_success_body_oserror_reconciliation(tmp_path, monkeypatch, operation, outcome):
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, 200, outcome)
    refs, seen = _interrupt_body(wire, 200, ssl.SSLEOFError)
    result = wire.execute()
    wire.check(result)
    assert seen == ["body"] and service.applied == int(outcome not in ("unchanged", "other"))
    assert wire.final_get == 1 + int(outcome == "second-page-failed")
    if outcome == "other":
        assert service.events == [{**wire.desired, "etag": "other-version"}]
        _check_reconciliation(tmp_path, wire, result, recovered=True)
    else:
        if outcome == "unchanged" and operation == "add":
            assert not service.events
        code = "duplicate_identity" if outcome == "duplicate" else "write_outcome_uncertain"
        _check_reconciliation(tmp_path, wire, result, recovered=False, code=code)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("kind", ["direct", "nested", "status"])
def test_success_body_oserror_wrong_response(tmp_path, monkeypatch, kind):
    wire, _ = _body_exchange(tmp_path, monkeypatch, "bootstrap", 200, "applied")
    refs = _track_chunk_response(wire)
    seen = []

    class Other(io.BytesIO):
        def read(self, *args):
            seen.append("other")
            raise ssl.SSLEOFError(_PRIVATE)

    class Stream(wire.response_stream):
        def readline(self, *args):
            line = super().readline(*args)
            if kind == "direct" and line == b"\r\n":
                refs[0]().read = foreign.read
            return line

        def read(self, *args):
            if kind == "nested":
                return foreign.read()
            assert wire.mutation_sockets[0].connection.body_status == refs[0]().status == 200
            refs[0]().status = 201
            seen.append("status")
            raise OSError(_PRIVATE)

    wire.response_stream = Stream
    with HTTPResponse(SimpleNamespace(makefile=lambda *args: Other(_reply(200)))) as foreign:
        foreign.begin()
        result = wire.execute()
    assert seen == ["status" if kind == "status" else "other"]
    _assert_http_stop(tmp_path, wire, result, None, "unknown")
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("stage", ["body", "callback"])
def test_success_body_oserror_previous_request(tmp_path, monkeypatch, stage):
    error = OSError(_PRIVATE)
    with monkeypatch.context() as first:
        wire, _ = _body_exchange(tmp_path, first, "bootstrap", 200, "applied")
        refs, seen = _interrupt_body(wire, 200, lambda _: error)
        result = wire.execute()
        wire.check(result)
        assert seen == ["body"] and error.__traceback__ is not None
        (tmp_path / "first").mkdir()
        _check_reconciliation(tmp_path / "first", wire, result, recovered=True)

    wire, _ = _body_exchange(tmp_path, monkeypatch, "bootstrap", 200, "applied")
    if stage == "body":
        _, seen = _interrupt_body(wire, 200, lambda _: error)
    else:

        def callback(response):
            assert response.status == 200
            raise error

        wire.callback = callback
    result = wire.execute()
    assert wire.sdk_errors == ["OSError"]
    if stage == "body":
        assert seen == ["body"]
    _assert_http_stop(tmp_path, wire, result, None, "unknown")
    error.__traceback__ = None
    gc.collect()
    assert refs[0]() is None


@pytest.mark.parametrize("status", [204, 401, 403, 412, 429, 500, 502, 503, 504])
def test_success_body_oserror_excluded_status(tmp_path, monkeypatch, status):
    wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", status)
    stage = "close" if status == 204 else "body"
    refs, seen = _interrupt_body(wire, status, OSError, stage)
    result = wire.execute()
    assert seen == [stage] and service.applied == 0
    _assert_http_stop(tmp_path, wire, result, None, "unknown")
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("failure", [PermissionError, ssl.SSLError, FileNotFoundError])
def test_success_body_oserror_other_type(tmp_path, monkeypatch, failure):
    wire, _ = _body_exchange(tmp_path, monkeypatch, "bootstrap", 200, "applied")
    refs, seen = _interrupt_body(wire, 200, failure)
    result = wire.execute()
    assert seen == ["body"] and wire.sdk_errors == [failure.__name__]
    _assert_http_stop(tmp_path, wire, result, None, "unknown")
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("failure", [OSError, RuntimeError])
def test_success_body_oserror_owned_close(tmp_path, monkeypatch, failure):
    calls = _fail_owned_close(monkeypatch, failure)
    wire, service = _body_exchange(tmp_path, monkeypatch, "update", 200, "applied")
    refs, seen = _interrupt_body(wire, 200, ssl.SSLEOFError)
    result = wire.execute()
    assert calls == ["MutationHttp"] and seen == ["body"] and service.applied == 1
    wire.check(result)
    assert wire.sdk_errors == ["_InterruptedSend"]
    assert wire.order == ["list", "get", "patch", "get"] and wire.final_get == 1
    assert result.api_call_count == 4
    _check_reconciliation(tmp_path, wire, result, recovered=True)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("interrupt", [None, KeyboardInterrupt, SystemExit])
def test_success_body_oserror_lifetime(tmp_path, monkeypatch, interrupt):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    if interrupt is None:
        refs = _track_chunk_response(wire)
        result = wire.execute()
        wire.check(result)
        assert result.read_back_verified and not result.recovered_after_uncertain
    else:
        refs, seen = _interrupt_body(wire, 200, interrupt)
        with pytest.raises(interrupt):
            wire.execute()
        assert seen == ["body"] and wire.completed == wire.started == 1
        assert wire.final_get == wire.reconnects == 0
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("stage", ["refresh", "preflight", "read-back", "lookup"])
def test_success_body_oserror_other_stages(tmp_path, monkeypatch, stage):
    wire = _setup(tmp_path, monkeypatch, True, "normal")
    seen = []

    def fail(*args):
        seen.append(stage)
        raise ssl.SSLEOFError(_PRIVATE)

    if stage == "refresh":
        wire.case = "refresh"
        monkeypatch.setattr(wire.credentials, "refresh", fail)
    else:
        if stage == "lookup":
            _interrupt_body(wire, 200, OSError)
        read = wire.read

        def read_event(path):
            if stage == "preflight" or wire.completed:
                if wire.completed:
                    wire.final_get += 1
                fail()
            return read(path)

        wire.read = read_event

    result = wire.execute()
    sent = stage in ("read-back", "lookup")
    assert seen == [stage]
    assert wire.completed == wire.started == result.mutation_attempt_count == int(sent)
    assert result.mutation_retry_count == wire.reconnects == 0
    assert wire.final_get == int(sent)
    if stage == "lookup":
        _check_reconciliation(
            tmp_path, wire, result, recovered=False, code="write_outcome_uncertain"
        )
    else:
        assert result.state.value == "failed" and not result.recovered_after_uncertain
        assert result.journal.entries[-1].phase.value == ("read_back" if sent else "preflight")
        _evidence(tmp_path, result)


@pytest.mark.parametrize("operation", ["add", "bootstrap", "update"])
@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize("failure", [ConnectionResetError, TimeoutError])
def test_incomplete_refusal_competing_writer(tmp_path, monkeypatch, operation, status, failure):
    # Import does not send If-Match. Its 412 is a synthetic adapter boundary.
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, status)
    refs, seen = _interrupt_body(wire, status, failure)
    result = wire.execute()
    assert seen == ["body"]
    assert service.applied == 0 and service.events == [{**wire.desired, "etag": "other-version"}]
    _assert_partial_stop(tmp_path, wire, result, service)
    assert result.api_call_count == 2 + int(operation == "update")
    assert wire.sdk_errors == ["_InterruptedSend"]
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("status", "framing", "stage", "failure"),
    [
        (401, "length", "body", RemoteDisconnected),
        (412, "length", "body", RemoteDisconnected),
        (412, "eof", "body", ConnectionAbortedError),
        (401, "chunked", "body", BrokenPipeError),
        (401, "chunked", "size", ConnectionResetError),
        (412, "chunked", "trailer", TimeoutError),
        (401, "length", "close", ConnectionResetError),
        (412, "chunked", "close", TimeoutError),
        (401, "length", "body", OSError),
        (412, "length", "body", OSError),
    ],
)
def test_refusal_read_boundaries(tmp_path, monkeypatch, status, framing, stage, failure):
    wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", status, framing=framing)
    refs, seen = _interrupt_body(wire, status, failure, stage)
    result = wire.execute()
    assert seen == [stage]
    assert wire.sdk_errors == ["OSError" if failure is OSError else "_InterruptedSend"]
    _assert_partial_stop(tmp_path, wire, result, service)
    assert wire.mutation_sockets[0].connection._refusal_response is None
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("outcome", ["unchanged", "different", "others-only"])
def test_refusal_read_never_searches_uid(tmp_path, monkeypatch, outcome):
    wire, service = _body_exchange(
        tmp_path, monkeypatch, "bootstrap", 401, "unchanged" if outcome == "different" else outcome
    )
    if outcome == "different":
        reply = wire.mutate

        def competing_write():
            payload = reply()
            service.events = [{**wire.desired, "summary": "different", "etag": "other-version"}]
            return payload

        wire.mutate = competing_write
    _, seen = _interrupt_body(wire, 401, TimeoutError)
    result = wire.execute()
    assert seen == ["body"]
    assert len(service.events) == {"unchanged": 0, "different": 1, "others-only": 2}[outcome]
    assert all(event["iCalUID"] == wire.desired["iCalUID"] for event in service.events)
    _assert_partial_stop(tmp_path, wire, result, service)


@pytest.mark.parametrize(
    ("operation", "status", "failure"),
    [
        ("add", 200, ConnectionResetError),
        ("bootstrap", 201, TimeoutError),
        ("update", 200, TimeoutError),
        ("update", 200, ConnectionResetError),
        ("bootstrap", 200, RemoteDisconnected),
    ],
)
def test_success_read_connection_error(tmp_path, monkeypatch, operation, status, failure):
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, status, "applied")
    _, seen = _interrupt_body(wire, status, failure)
    result = wire.execute()
    wire.check(result)
    assert seen == ["body"] and service.applied == 1
    assert wire.sdk_errors == [failure.__name__]
    reason = "timeout" if failure is TimeoutError else "transport_error"
    assert wire.classified[0][:3] == (None, reason, True)
    assert wire.final_get == 1 and wire.order[-1] == ("get" if operation == "update" else "uid")
    assert result.success and result.read_back_verified and result.recovered_after_uncertain
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [401, 403, 429])
@pytest.mark.parametrize("kind", ["status", "different-reader", "nested-reader"])
def test_refusal_read_wrong_origin(tmp_path, monkeypatch, kind, status):
    wire, _ = _body_exchange(tmp_path, monkeypatch, "bootstrap", status)
    refs = _track_chunk_response(wire)
    observed = []

    class Other(io.BytesIO):
        def read(self, *args):
            observed.append("foreign")
            raise TimeoutError(_PRIVATE)

    class Stream(wire.response_stream):
        def readline(self, *args):
            line = super().readline(*args)
            if kind == "different-reader" and line == b"\r\n":
                refs[0]().read = foreign.read
            return line

        def read(self, *args):
            if kind == "nested-reader":
                return foreign.read()
            assert wire.mutation_sockets[0].connection.body_status == refs[0]().status == status
            refs[0]().status = 412
            observed.append("status")
            raise TimeoutError(_PRIVATE)

    wire.response_stream = Stream
    with HTTPResponse(SimpleNamespace(makefile=lambda *args: Other(_reply(status)))) as foreign:
        foreign.begin()
        result = wire.execute()
    wire.check(result)
    assert observed == ["status" if kind == "status" else "foreign"]
    assert wire.sdk_errors == ["TimeoutError"] and wire.classified[0][:3] == (None, "timeout", True)
    assert wire.final_get == 1 and result.recovered_after_uncertain
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("stage", ["body", "callback"])
def test_refusal_read_reused_disconnect(tmp_path, monkeypatch, stage):
    prior = RemoteDisconnected(_PRIVATE)
    with monkeypatch.context() as first:
        wire, _ = _body_exchange(tmp_path, first, "bootstrap", 401)
        _, seen = _interrupt_body(wire, 401, lambda _: prior)
        result = wire.execute()
        wire.check(result)
        assert seen == ["body"] and prior.__traceback__ is not None
        assert result.safe_findings == ("unknown",) and wire.final_get == 0

    if stage == "body":
        wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", 412)
        _, seen = _interrupt_body(wire, 412, lambda _: prior)
        result = wire.execute()
        assert seen == ["body"] and wire.sdk_errors == ["_InterruptedSend"]
        _assert_partial_stop(tmp_path, wire, result, service)
    else:
        wire = _setup(tmp_path, monkeypatch, False, "normal")

        def callback(response):
            assert response.status == 200
            raise prior

        wire.callback = callback
        result = wire.execute()
        wire.check(result)
        assert wire.sdk_errors == ["RemoteDisconnected"]
        assert wire.classified[0][:3] == (None, "transport_error", True)
        assert wire.final_get == 1 and result.recovered_after_uncertain
        _assert_detached(wire.last_error)
        _evidence(tmp_path, result)


def test_disconnect_before_response_return(tmp_path, monkeypatch):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    seen = []

    class Stream(io.BytesIO):
        def readline(self, *args):
            conn = wire.mutation_sockets[0].connection
            assert conn._receiving is not None and conn.body_status is None
            seen.append("status")
            raise RemoteDisconnected(_PRIVATE)

    wire.response_stream = Stream
    result = wire.execute()
    wire.check(result)
    assert seen == ["status"] and wire.sdk_errors == ["_InterruptedSend"]
    _check_reconciliation(tmp_path, wire, result, recovered=True)


@pytest.mark.parametrize("interrupt", [None, KeyboardInterrupt, SystemExit])
def test_refusal_read_lifetime(tmp_path, monkeypatch, interrupt):
    wire, _ = _body_exchange(tmp_path, monkeypatch, "bootstrap", 401)
    if interrupt is None:
        refs = _track_chunk_response(wire)
        _assert_refusal(tmp_path, wire, 401)
    else:
        refs, seen = _interrupt_body(wire, 401, interrupt)
        with pytest.raises(interrupt):
            wire.execute()
        assert seen == ["body"] and wire.started == wire.completed == 1
        assert wire.final_get == wire.reconnects == 0
    assert wire.mutation_sockets[0].connection._refusal_response is None
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize("failure", ["cut", "gzip"])
def test_incomplete_rejection_is_not_confirmed(tmp_path, monkeypatch, update, status, failure):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _broken_body(status, failure)
    result = wire.execute()
    wire.check(result)
    assert wire.sdk_errors == [
        "IncompleteRead" if failure == "cut" else "FailedToDecompressContent"
    ]
    assert wire.classified[0][:3] == (None, "unknown", False)
    assert result.state.value == "failed" and result.safe_findings == ("unknown",)
    assert wire.final_get == 0
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("status", "reason", "expected", "retryable"),
    [
        (400, "badRequest", "bad_request", False),
        (403, "forbidden", "forbidden", False),
        (403, "rateLimitExceeded", "rate_limited", True),
        (403, "quotaExceeded", "quota_exceeded", False),
        (429, "rateLimitExceeded", "rate_limited", True),
        (500, "backendError", "backend_error", True),
    ],
)
def test_other_status_classification_unchanged(
    tmp_path, monkeypatch, update, status, reason, expected, retryable
):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _google_error(status, reason)
    result = wire.execute()
    wire.check(result)
    assert wire.classified[0][:3] == (status, expected, retryable)
    # Only the server failure in this table permits reconciliation.
    recover = status == 500
    assert wire.final_get == int(recover)
    assert result.success is result.recovered_after_uncertain is recover
    assert result.safe_findings == (() if recover else (expected,))
    _evidence(tmp_path, result)


def _error_exchange(tmp_path, monkeypatch, operation, status, payload, outcome="other"):
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, status, outcome)

    def reply():
        service.mutate()
        return payload

    wire.mutate = reply
    return wire, service


def _assert_http_stop(tmp_path, wire, result, status, reason):
    wire.check(result)
    patch = wire.method == "PATCH"
    operation = "events.patch" if patch else "events.import"
    assert wire.final_get == 0
    assert wire.order == (["list", "get", "patch"] if patch else ["list", "import"])
    assert wire.reads == 1 + int(patch)
    assert wire.classified == [(status, reason, reason == "rate_limited", 1, operation)]
    _assert_detached(wire.last_error)
    assert result.api_call_count == 2 + int(patch)
    assert result.state.value == result.journal.state.value == "failed"
    assert result.schema_version == "1.0" and result.safe_findings == (reason,)
    assert result.stopped and not result.success
    assert not result.read_back_verified and not result.recovered_after_uncertain
    assert [(e.phase.value, e.status.value, e.safe_error_code) for e in result.journal.entries] == [
        ("preflight", "succeeded", None),
        ("mutation", "failed", reason),
    ]
    _evidence(tmp_path, result)


@pytest.mark.parametrize("operation", ["add", "bootstrap", "update"])
@pytest.mark.parametrize(
    ("status", "reason", "expected"),
    [
        (403, "forbidden", "forbidden"),
        (403, "rateLimitExceeded", "rate_limited"),
        (403, "userRateLimitExceeded", "rate_limited"),
        (403, "quotaExceeded", "quota_exceeded"),
        (429, "rateLimitExceeded", "rate_limited"),
        (500, "backendError", "backend_error"),
    ],
)
def test_mutation_error_competing_writer(
    tmp_path, monkeypatch, operation, status, reason, expected
):
    payload = _google_error(status, reason)
    wire, service = _error_exchange(tmp_path, monkeypatch, operation, status, payload)
    result = wire.execute()
    assert wire.sdk_errors == ["HttpError"]
    assert service.applied == 0 and service.events == [{**wire.desired, "etag": "other-version"}]
    if status == 500:
        wire.check(result)
        assert wire.classified[0][:3] == (500, expected, True)
        assert wire.final_get == 1 and result.success and result.recovered_after_uncertain
        assert wire.order[-1] == ("get" if operation == "update" else "uid")
        assert result.read_back_verified and result.api_call_count == 3 + int(operation == "update")
        _assert_detached(wire.last_error)
        _evidence(tmp_path, result)
    else:
        _assert_http_stop(tmp_path, wire, result, status, expected)


@pytest.mark.parametrize(
    ("status", "case", "expected"),
    [
        (403, "missing", "forbidden"),
        (403, "unknown", "forbidden"),
        (403, "unknown-first", "rate_limited"),
        (403, "unknown-last", "rate_limited"),
        (403, "agree", "rate_limited"),
        (403, "rate-first", "forbidden"),
        (403, "quota-first", "forbidden"),
        (403, "forbidden", "forbidden"),
        (403, "conditionNotMet", "forbidden"),
        (403, "backendError", "forbidden"),
        (403, "message", "forbidden"),
        (403, "details", "forbidden"),
        (403, "wrong-code", "forbidden"),
        (403, "empty", "forbidden"),
        (403, "bad-json", "forbidden"),
        (403, "bad-type", "forbidden"),
        (403, "oversize", "forbidden"),
        (403, "deep", "forbidden"),
        (403, "non-json-number", "forbidden"),
        (403, "at-limit", "rate_limited"),
        (403, "duplicate-key", "forbidden"),
        (429, "missing", "rate_limited"),
        (429, "wrong-code", "rate_limited"),
        (429, "conditionNotMet", "rate_limited"),
        (429, "backendError", "rate_limited"),
        (429, "quota-first", "rate_limited"),
        (429, "bad-json", "rate_limited"),
        (429, "retry-after", "rate_limited"),
    ],
)
def test_mutation_error_diagnostics(tmp_path, monkeypatch, status, case, expected):
    rate = "rateLimitExceeded"
    reasons = {
        "unknown": ["future"],
        "unknown-first": ["future", rate],
        "unknown-last": [rate, "future"],
        "agree": [rate, "userRateLimitExceeded"],
        "rate-first": [rate, "quotaExceeded"],
        "quota-first": ["quotaExceeded", rate],
        "forbidden": [rate, "forbidden"],
        "backendError": [rate, "backendError"],
        "conditionNotMet": ["conditionNotMet"],
        "message": ["forbidden"],
        "bad-type": [rate, [rate]],
    }.get(case, [rate])
    error = {
        "code": 500 if case == "wrong-code" else status,
        "message": rate if case == "message" else _PRIVATE,
        "errors": [{"reason": reason} for reason in reasons],
    }
    if case == "missing":
        del error["errors"]
    if case == "details":
        error["details"] = [{"reason": "quotaExceeded"}]
    data = json.dumps({"error": error}).encode()
    if case in {"at-limit", "oversize"}:
        data += b" " * (65536 + int(case == "oversize") - len(data))
    elif case == "non-json-number":
        data = data.replace(b'"code":', b'"other": NaN, "code":')
    elif case == "deep":
        data = b"[" * 2000 + b"0" + b"]" * 2000
    elif case == "duplicate-key":
        data = data.replace(b'"code":', b'"code": 500, "code":')
    elif case in {"empty", "bad-json"}:
        data = b"" if case == "empty" else b"{"
    header = "Retry-After: 120\r\n" if case == "retry-after" else ""
    payload = _reply(status, headers=header, data=data)
    wire, _ = _error_exchange(tmp_path, monkeypatch, "bootstrap", status, payload)

    def no_wait(_seconds):
        pytest.fail("a refusal must not schedule a retry")

    monkeypatch.setattr("time.sleep", no_wait)
    result = run_test_calendar_write(
        wire.spec, wire.target, wire.client, wire.challenge, **wire.bindings, sleep=no_wait
    )
    _assert_http_stop(tmp_path, wire, result, status, expected)


@pytest.mark.parametrize("status", [403, 429])
@pytest.mark.parametrize("stage", ["callback", "change-status", "constructor", "close"])
def test_mutation_error_sdk_boundary(tmp_path, monkeypatch, status, stage):
    import httplib2

    payload = _google_error(status, "rateLimitExceeded")
    wire, _ = _error_exchange(tmp_path, monkeypatch, "update", status, payload)
    refs = _track_chunk_response(wire)
    seen = []

    def fail(*args, **kwargs):
        seen.append(stage)
        raise TimeoutError(_PRIVATE)

    if stage == "constructor":
        monkeypatch.setattr("googleapiclient.http.HttpError", fail)
    elif stage == "close":
        close = httplib2.Http.close

        def fail_close(http):
            close(http)
            seen.append(stage)
            raise RuntimeError(_PRIVATE)

        monkeypatch.setattr(httplib2.Http, "close", fail_close)
    else:

        def callback(response):
            if stage == "callback":
                fail()
            seen.append(stage)
            response.status = 200

        wire.callback = callback
    result = wire.execute()
    assert seen == [stage]
    _assert_http_stop(tmp_path, wire, result, status, "rate_limited")
    assert wire.mutation_sockets[0].connection._refusal_response is None
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("status", [403, 429])
@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_mutation_error_interrupt(tmp_path, monkeypatch, status, interrupt):
    import httplib2

    payload = _google_error(status, "rateLimitExceeded")
    wire, _ = _error_exchange(tmp_path, monkeypatch, "bootstrap", status, payload)
    refs = _track_chunk_response(wire)
    close = httplib2.Http.close

    def fail_close(http):
        close(http)
        raise RuntimeError(_PRIVATE)

    def abort(response):
        raise interrupt()

    monkeypatch.setattr(httplib2.Http, "close", fail_close)
    wire.callback = abort
    with pytest.raises(interrupt):
        wire.execute()
    assert wire.completed == wire.started == 1 and wire.final_get == 0
    assert wire.mutation_sockets[0].connection._refusal_response is None
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("stage", ["replay", "forged"])
def test_mutation_error_requires_current_evidence(tmp_path, monkeypatch, stage):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    send = wire.mutate
    wire.mutate = lambda: _google_error(429, "rateLimitExceeded")
    first = wire.execute()
    wire.check(first)
    prior = wire.last_error
    assert not first.success and wire.final_get == 0
    wire.started = wire.completed = wire.reads = 0
    wire.mutate = send

    def callback(response):
        assert response.status == 200
        if stage == "replay":
            raise prior from ValueError(_PRIVATE)
        raise SafeGoogleError(
            status=429, reason="rate_limited", retryable=True, attempt=1, operation="events.import"
        )

    wire.callback = callback
    result = wire.execute()
    assert type(wire.last_error) is SafeGoogleError and wire.last_error is not prior
    assert wire.started == wire.completed == 1 and wire.counts["http_request"] == 2
    assert result.mutation_retry_count == 0 and wire.final_get == 1
    assert result.success and result.recovered_after_uncertain
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("status", "outcome", "finding"),
    [
        (500, "applied", None),
        (502, "applied", None),
        (503, "applied", None),
        (504, "applied", None),
        (500, "unchanged", "write_outcome_uncertain"),
        (502, "different", "write_outcome_uncertain"),
        (503, "others-only", "duplicate_identity"),
    ],
)
def test_mutation_error_server_outcome(tmp_path, monkeypatch, status, outcome, finding):
    operation = "update" if status in (502, 504) else "bootstrap"
    wire, service = _error_exchange(
        tmp_path,
        monkeypatch,
        operation,
        status,
        _reply(status),
        "other" if outcome == "different" else outcome,
    )
    if outcome == "different":
        reply = wire.mutate

        def different_write():
            data = reply()
            service.events[0]["summary"] = "different"
            return data

        wire.mutate = different_write
    result = wire.execute()
    wire.check(result)
    assert service.applied == int(outcome == "applied")
    assert wire.final_get == 1 and wire.classified[0][2] is True
    assert result.success is result.recovered_after_uncertain is (finding is None)
    assert result.safe_findings == (() if finding is None else (finding,))
    if finding:
        assert result.state.value == "uncertain" and result.stopped
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [403, 429])
@pytest.mark.parametrize(
    ("framing", "stage", "failure"),
    [
        ("length", "body", ConnectionResetError),
        ("eof", "body", TimeoutError),
        ("chunked", "body", RemoteDisconnected),
        ("chunked", "trailer", ConnectionResetError),
        ("length", "close", TimeoutError),
    ],
)
def test_mutation_error_interrupted(tmp_path, monkeypatch, status, framing, stage, failure):
    wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", status, framing=framing)
    refs, seen = _interrupt_body(wire, status, failure, stage)
    result = wire.execute()
    assert seen == [stage] and wire.sdk_errors == ["_InterruptedSend"]
    _assert_partial_stop(tmp_path, wire, result, service)
    assert wire.mutation_sockets[0].connection._refusal_response is None
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("status", [403, 429])
@pytest.mark.parametrize("kind", ["cut", "gzip"])
def test_mutation_error_unfinished_body(tmp_path, monkeypatch, status, kind):
    wire, service = _error_exchange(
        tmp_path, monkeypatch, "update", status, _broken_body(status, kind)
    )
    result = wire.execute()
    assert wire.sdk_errors == ["IncompleteRead" if kind == "cut" else "FailedToDecompressContent"]
    _assert_partial_stop(tmp_path, wire, result, service)


@pytest.mark.parametrize("outcome", ["unchanged", "others-only"])
def test_mutation_error_no_uid_search(tmp_path, monkeypatch, outcome):
    content = gzip.compress(
        json.dumps(
            {"error": {"code": 403, "errors": [{"reason": "userRateLimitExceeded"}]}}
        ).encode()
    )
    payload = _reply(403, headers="Connection: close\r\nContent-Encoding: gzip\r\n", data=content)
    wire, service = _error_exchange(tmp_path, monkeypatch, "bootstrap", 403, payload, outcome)
    result = wire.execute()
    assert service.applied == 0 and len(service.events) == (0 if outcome == "unchanged" else 2)
    _assert_http_stop(tmp_path, wire, result, 403, "rate_limited")


def test_mutation_error_runner_replay(tmp_path, monkeypatch):
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    send = wire.mutate
    wire.mutate = lambda: _google_error(429, "rateLimitExceeded")
    first = wire.execute()
    wire.check(first)
    prior = wire.last_error
    assert not first.success and prior.retryable and type(prior) is not SafeGoogleError
    _assert_detached(prior)
    wire.started = wire.completed = wire.reads = 0
    wire.mutate = send
    dispatch = GoogleTestCalendarWriteClient.import_event

    def replay(client, **kwargs):
        dispatch(client, **kwargs)
        raise prior

    monkeypatch.setattr(GoogleTestCalendarWriteClient, "import_event", replay)
    result = wire.execute()
    assert wire.started == wire.completed == 1 and wire.counts["http_request"] == 2
    assert wire.final_get == 1 and result.mutation_retry_count == 0
    assert result.success and result.recovered_after_uncertain
    _evidence(tmp_path, result)


def test_mutation_error_unrelated_close(tmp_path, monkeypatch):
    import httplib2

    wire = _setup(tmp_path, monkeypatch, False, "normal")
    close = httplib2.Http.close

    def fail_close(http):
        close(http)
        raise RuntimeError(_PRIVATE)

    monkeypatch.setattr(httplib2.Http, "close", fail_close)
    # An unrelated exception in the caller does not make a normal 200 a refusal.
    try:
        raise LookupError("caller")
    except LookupError:
        result = wire.execute()
    wire.check(result)
    assert wire.last_error is None
    _assert_mapping_read(tmp_path, wire, result)


def _fail_owned_close(monkeypatch, failure):
    import httplib2

    calls = []
    close = httplib2.Http.close

    def fail_close(http):
        close(http)
        if type(http).__name__ == "MutationHttp":
            calls.append(type(http).__name__)
            if failure is not None:
                raise failure(_PRIVATE)

    monkeypatch.setattr(httplib2.Http, "close", fail_close)
    return calls


@pytest.mark.parametrize("operation", ["add", "bootstrap", "update"])
@pytest.mark.parametrize("stage", ["authorize", "refresh", "connect", "claimed"])
@pytest.mark.parametrize("failure", [None, OSError, RuntimeError])
def test_close_preserves_preflight(tmp_path, monkeypatch, operation, stage, failure):
    import httplib2

    calls = _fail_owned_close(monkeypatch, failure)
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, 200, "unchanged")
    reads = 1 + int(operation == "update")
    seen = []

    def fail():
        seen.append(stage)
        raise OSError(_PRIVATE)

    if stage == "authorize":
        before = wire.credentials.before_request

        def authorize(request, method, url, headers):
            if method == wire.method:
                fail()
            return before(request, method, url, headers)

        monkeypatch.setattr(wire.credentials, "before_request", authorize)
    elif stage == "refresh":
        wire.case = "refresh-failed"
    elif stage == "connect":
        connect = wire.connect

        def connect_once(conn):
            if wire.reads == reads:
                fail()
            return connect(conn)

        wire.connect = connect_once
    else:
        # The dedicated request has claimed the operation, but has not called send.
        parent = httplib2.HTTPSConnectionWithTimeout
        request = parent.request

        def before_send(conn, verb, *args, **kwargs):
            if verb == wire.method and conn.host != _AUTH_HOST:
                fail()
            return request(conn, verb, *args, **kwargs)

        monkeypatch.setattr(parent, "request", before_send)

    result = wire.execute()
    assert calls == ["MutationHttp"] and seen == ([] if stage == "refresh" else [stage])
    wire.check(result, sent=0, auth=int(stage == "refresh"))
    assert wire.completed == wire.partial == wire.final_get == service.applied == 0
    assert wire.reads == result.api_call_count == reads
    assert type(wire.last_error) is ClientError
    assert wire.last_error.code == "test_write_guard_failed"
    _assert_detached(wire.last_error)
    assert result.state.value == result.journal.state.value == "failed"
    assert result.stopped and not result.success
    assert not result.read_back_verified and not result.recovered_after_uncertain
    assert result.safe_findings == ("test_write_guard_failed",)
    assert [(e.phase.value, e.status.value) for e in result.journal.entries] == [
        ("preflight", "failed")
    ]
    _evidence(tmp_path, result)


@pytest.mark.parametrize("operation", ["add", "bootstrap", "update"])
@pytest.mark.parametrize("fault", [OSError, ssl.SSLEOFError])
@pytest.mark.parametrize("failure", [None, OSError, RuntimeError])
def test_close_preserves_body_interruption(tmp_path, monkeypatch, operation, fault, failure):
    calls = _fail_owned_close(monkeypatch, failure)
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, 200, "applied")
    refs, seen = _interrupt_body(wire, 200, fault)
    result = wire.execute()
    assert seen == ["body"] and service.applied == 1 and calls == ["MutationHttp"]
    wire.check(result)
    assert wire.sdk_errors == ["_InterruptedSend"]
    assert wire.final_get == 1 and result.api_call_count == 3 + int(operation == "update")
    assert wire.order == (
        ["list", "get", "patch", "get"] if operation == "update" else ["list", "import", "uid"]
    )
    _check_reconciliation(tmp_path, wire, result, recovered=True)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (200, "cut"),
        (201, "chunked"),
        (202, "gzip"),
        (299, "deflate"),
        (200, "zlib"),
        (200, "size"),
        (201, "trailer"),
        (200, "close"),
    ],
)
def test_close_preserves_body_origin(tmp_path, monkeypatch, status, kind):
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    wire, service = _body_exchange(tmp_path, monkeypatch, "update", status, "applied")
    if kind == "close":
        refs, seen = _interrupt_body(wire, status, OSError, "close")
    else:
        refs = _track_chunk_response(wire)

        def reply():
            service.mutate()
            if kind in ("size", "trailer"):
                return _chunk_reply(status, b"", kind)
            return _broken_body(status, kind)

        wire.mutate = reply
    result = wire.execute()
    assert calls == ["MutationHttp"] and service.applied == 1
    if kind == "close":
        assert seen == ["close"]
    elif kind not in ("size", "trailer"):
        expected = "IncompleteRead" if kind in ("cut", "chunked") else "FailedToDecompressContent"
        assert [type(e).__name__ for e in wire.body_errors] == [expected]
        wire.body_errors.clear()  # Drop the test observer's traceback before checking lifetime.
    wire.check(result)
    assert wire.final_get == 1 and result.api_call_count == 4
    _check_reconciliation(tmp_path, wire, result, recovered=True)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("operation", "outcome"),
    [
        ("add", "unchanged"),
        ("update", "mismatch"),
        ("bootstrap", "missing-id"),
        ("update", "wrong-id"),
        ("update", "missing-etag"),
        ("add", "applied-and-other"),
        ("bootstrap", "second-page-failed"),
        ("update", "read-failed"),
        ("bootstrap", "other"),
    ],
)
def test_close_preserves_lookup_outcome(tmp_path, monkeypatch, operation, outcome):
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, 200, outcome)
    refs, seen = _interrupt_body(wire, 200, ssl.SSLEOFError)
    result = wire.execute()
    wire.check(result)
    assert seen == ["body"] and calls == ["MutationHttp"]
    assert service.applied == int(outcome not in ("unchanged", "other"))
    assert wire.final_get == 1 + int(outcome == "second-page-failed")
    assert result.api_call_count == 2 + int(operation == "update") + wire.final_get
    if outcome == "other":
        assert service.events == [{**wire.desired, "etag": "other-version"}]
        _check_reconciliation(tmp_path, wire, result, recovered=True)
    else:
        if outcome == "unchanged":
            assert not service.events
        ambiguous = outcome == "applied-and-other"
        if ambiguous:
            assert len(service.events) == 2
        code = "duplicate_identity" if ambiguous else "write_outcome_uncertain"
        _check_reconciliation(tmp_path, wire, result, recovered=False, code=code)
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("kind", ["cut", "gzip"])
@pytest.mark.parametrize("source", ["reader", "connection", "status"])
@pytest.mark.parametrize("failure", [None, RuntimeError])
def test_close_requires_current_body(tmp_path, monkeypatch, kind, source, failure):
    calls = _fail_owned_close(monkeypatch, failure)
    payload = _broken_body(200, kind)
    wire, service = _error_exchange(tmp_path, monkeypatch, "bootstrap", 200, payload, "applied")
    refs = _track_chunk_response(wire)
    used = []

    class Stream(wire.response_stream):
        def readline(self, *args):
            line = super().readline(*args)
            if line == b"\r\n" and source == "reader":
                refs[0]().read = foreign.read
                used.append("reader")
            return line

        def read(self, *args):
            if source == "status":
                assert wire.mutation_sockets[0].connection.body_status == refs[0]().status == 200
                refs[0]().status = 201
                used.append("status")
            return super().read(*args)

    wire.response_stream = Stream
    with HTTPResponse(SimpleNamespace(makefile=lambda *args: io.BytesIO(payload))) as foreign:
        foreign.begin()
        if source == "connection":
            original = HTTPConnection.getresponse

            def other(conn):
                response = original(conn)
                if wire.mutation_sockets and conn is wire.mutation_sockets[0].connection:
                    used.append("connection")
                    return foreign
                return response

            monkeypatch.setattr(HTTPConnection, "getresponse", other)
        result = wire.execute()
    assert used == [source] and calls == ["MutationHttp"] and service.applied == 1
    assert wire.sdk_errors == ["_InterruptedSend"]
    if failure is None:
        # Preserve the pre-existing recovery classification on a clean close.
        wire.check(result)
        assert wire.final_get == 1
        _check_reconciliation(tmp_path, wire, result, recovered=True)
    else:
        _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize(
    "kind",
    [
        "partial",
        "headers",
        "partial-500",
        "nested",
        "reused",
        "callback",
        "decode",
        "non-mapping",
        "bad-json",
        "204",
        "502",
        "504",
    ],
)
def test_close_does_not_extend_recovery(tmp_path, monkeypatch, kind):
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", 200, "other")
    if kind == "partial":
        wire.case = "partial"
    elif kind in ("headers", "partial-500"):
        status = 500 if kind == "partial-500" else 200
        observed = _interrupt_response(wire, "reset", status)
    elif kind == "nested":

        class Stream(io.BytesIO):
            def read(self, *args):
                source = SimpleNamespace(makefile=lambda *a: io.BytesIO(_broken_body(200, "cut")))
                with HTTPResponse(source) as other:
                    other.begin()
                    return other.read()

        wire.response_stream = Stream
    elif kind == "reused":
        prior = OSError(_PRIVATE)
        with pytest.raises(OSError):
            raise prior
        _interrupt_body(wire, 200, lambda _: prior)
    elif kind == "callback":
        prior = _MutationDeliveryUnknown("events.import")

        def callback(response):
            assert response.status == 200
            raise prior

        wire.callback = callback
    else:
        payload = {
            "decode": _reply(data=b"\xff"),
            "non-mapping": _reply(value=[1]),
            "bad-json": _reply(data=b"{"),
            "204": _reply(204, data=b""),
            "502": _reply(502),
            "504": _reply(504),
        }[kind]

        def reply():
            service.mutate()
            return payload

        wire.mutate = reply

    result = wire.execute()
    assert calls == ["MutationHttp"] and service.applied == 0
    if kind == "partial":
        assert wire.partial == 1 and wire.completed == 0
    else:
        assert service.events == [{**wire.desired, "etag": "other-version"}]
    if kind in ("headers", "partial-500"):
        assert observed == [str(status).encode()] and wire.sdk_errors == ["_InterruptedSend"]
    if kind == "204":
        _assert_mapping_missing_id(tmp_path, wire, result)
    elif kind == "decode":
        # The matching event was produced by the other writer.
        wire.check(result)
        _assert_decode_lookup(tmp_path, wire, result)
    elif kind == "non-mapping":
        # The SDK returned this list normally. Check the other writer's state once.
        _assert_list_lookup(tmp_path, wire, result)
    else:
        _assert_http_stop(tmp_path, wire, result, None, "unknown")


def _list_exchange(tmp_path, monkeypatch, operation="bootstrap", outcome="applied", data=b"[1]"):
    status = 201 if operation == "add" else 200
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, status, outcome)

    def reply():
        service.mutate()
        if status == 201:
            return _reply(
                status, headers="Content-Encoding: gzip\r\n", data=gzip.compress(data, mtime=0)
            )
        return _reply(status, data=data)

    wire.mutate = reply
    return wire, service


def _assert_list_lookup(tmp_path, wire, result, reason=None):
    from tridentine_calendar_google_sync.google_test_write_client import _InvalidMutationResponse

    wire.check(result)
    patch = wire.method == "PATCH"
    operation = "events.patch" if patch else "events.import"
    assert type(wire.last_error) is _InvalidMutationResponse
    _assert_detached(wire.last_error)
    assert wire.classified == [(None, "invalid_response", False, 1, operation)]
    assert not wire.sdk_errors and wire.completed == wire.final_get == 1
    assert wire.order == (["list", "get", "patch", "get"] if patch else ["list", "import", "uid"])
    assert result.api_call_count == len(wire.order)
    recovered = reason is None
    assert (
        result.success is result.read_back_verified is result.recovered_after_uncertain is recovered
    )
    assert result.stopped is not recovered
    assert result.safe_findings == (() if recovered else (reason,))
    assert result.state.value == ("succeeded" if recovered else "uncertain")
    assert result.journal.state.value == ("completed" if recovered else "uncertain")
    assert [(e.phase.value, e.status.value, e.safe_error_code) for e in result.journal.entries] == [
        ("preflight", "succeeded", None),
        ("mutation", "uncertain", "write_outcome_uncertain"),
        ("uncertain_check", "recovered" if recovered else "uncertain", reason),
    ]
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("operation", "failure"),
    [
        ("bootstrap", None),
        ("bootstrap", OSError),
        ("bootstrap", RuntimeError),
        ("add", RuntimeError),
        ("update", RuntimeError),
    ],
)
def test_list_close_recovery(tmp_path, monkeypatch, operation, failure):
    from googleapiclient.http import HttpRequest

    wire, service = _list_exchange(tmp_path, monkeypatch, operation, data=b"[]")
    execute = HttpRequest.execute
    observed = []

    def count(req, *args, **kw):
        value = execute(req, *args, **kw)
        if req.method == wire.method:
            observed.append((type(value), len(value)))
        return value

    monkeypatch.setattr(HttpRequest, "execute", count)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert observed == [(list, 0)]
    assert calls == ["MutationHttp"] and service.applied == 1
    _assert_list_lookup(tmp_path, wire, result)


@pytest.mark.parametrize("attribute", [400, 503, "decode"])
def test_list_close_attributes(tmp_path, monkeypatch, attribute):
    class CloseError(RuntimeError):
        status_code = attribute

    def failure(message):
        if attribute == "decode":
            return UnicodeDecodeError("utf-8", b"\xff", 0, 1, message)
        return CloseError(message)

    wire, _ = _list_exchange(tmp_path, monkeypatch)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    _assert_list_lookup(tmp_path, wire, result)


@pytest.mark.parametrize(
    ("operation", "outcome", "reason"),
    [
        ("add", "unchanged", "write_outcome_uncertain"),
        ("bootstrap", "applied-and-other", "duplicate_identity"),
        ("bootstrap", "read-failed", "write_outcome_uncertain"),
        ("update", "mismatch", "write_outcome_uncertain"),
    ],
)
def test_list_close_uncertain(tmp_path, monkeypatch, operation, outcome, reason):
    wire, service = _list_exchange(tmp_path, monkeypatch, operation, outcome)
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    result = wire.execute()
    assert calls == ["MutationHttp"] and service.applied == int(outcome != "unchanged")
    _assert_list_lookup(tmp_path, wire, result, reason)


@pytest.mark.parametrize(
    "kind",
    [
        "equal",
        "copy",
        "prior",
        "response",
        "body",
        "status",
        "processor",
        "decoder",
        "class-decoder",
        "subclass",
        "repeat",
        "reenter",
        "raise",
        "none",
        "replace",
        "delegate",
    ],
)
def test_list_close_requires_current_result(tmp_path, monkeypatch, kind):
    import httplib2
    from google_auth_httplib2 import AuthorizedHttp
    from googleapiclient.http import HttpRequest
    from googleapiclient.model import JsonModel

    class Custom(list):
        pass

    prior = None
    if kind == "prior":
        other = SimpleNamespace(
            request=lambda *a, **kw: (httplib2.Response({"status": "200"}), b"[1]")
        )
        prior = HttpRequest(other, JsonModel().response, "https://example.invalid/").execute(
            num_retries=0
        )
        assert prior == [1]

    wire, _ = _list_exchange(tmp_path, monkeypatch)
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    request = AuthorizedHttp.request
    create = HttpRequest.__init__
    execute = HttpRequest.execute
    seen = []

    def substitute(http, uri, method="GET", **kw):
        response, content = request(http, uri, method=method, **kw)
        if method == wire.method:
            if kind == "response":
                response = httplib2.Response({"status": "200"})
            if kind == "body":
                replacement = memoryview(content).tobytes()
                assert replacement == content and replacement is not content
                content = replacement
            if kind == "status":
                response.status = 201
        return response, content

    def prepare(req, *args, **kw):
        create(req, *args, **kw)
        if req.method != wire.method:
            return
        if kind == "processor":
            req.postproc = lambda *_: [1]
            wire.requests[-1] = req, req.postproc
        if kind == "decoder":
            monkeypatch.setattr(req.postproc.__self__, "deserialize", lambda _: [1])
        if kind == "class-decoder":
            monkeypatch.setattr(JsonModel, "deserialize", lambda *_: [1])

    def finish(req, *args, **kw):
        if req.method != wire.method:
            return execute(req, *args, **kw)
        processor = req.postproc
        if kind == "delegate":
            req.postproc = lambda *a: processor(*a)
        if kind == "reenter":
            # The SDK logs the response inside the original processor, before it decodes.
            def nested(model, response, content):
                if not seen:
                    seen.append("nested")
                    processor(response, content)

            monkeypatch.setattr(JsonModel, "_log_response", nested)
        value = execute(req, *args, **kw)
        assert type(value) is list and value == [1]
        seen.append("returned")
        if kind == "equal":
            return [1]
        if kind == "copy":
            return value.copy()
        if kind == "prior":
            assert value is not prior
            return prior
        if kind == "subclass":
            return Custom(value)
        if kind == "repeat":
            processor(httplib2.Response({"status": "200"}), b"[1]")
        if kind == "raise":
            raise ValueError(_PRIVATE)
        if kind == "none":
            return None
        if kind == "replace":
            req.postproc = lambda *_: value
        if kind == "delegate":
            req.postproc = processor
        return value

    monkeypatch.setattr(HttpRequest, "__init__", prepare)
    monkeypatch.setattr(AuthorizedHttp, "request", substitute)
    monkeypatch.setattr(HttpRequest, "execute", finish)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    assert seen == (["nested", "returned"] if kind == "reenter" else ["returned"])
    _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize("data", [b"null", b"{", b'"text"', b'""', b"", b"true", b"1", b"1.5"])
def test_list_close_excludes_other_values(tmp_path, monkeypatch, data):
    wire, _ = _list_exchange(tmp_path, monkeypatch, data=data)
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_list_close_interrupt(tmp_path, monkeypatch, interrupt):
    wire, _ = _list_exchange(tmp_path, monkeypatch)
    calls = _fail_owned_close(monkeypatch, interrupt)
    with pytest.raises(interrupt):
        wire.execute()
    assert calls == ["MutationHttp"] and wire.order == ["list", "import"]
    assert wire.started == wire.completed == wire.counts["http_request"] == 1
    assert wire.final_get == 0 and all(req.postproc is old for req, old in wire.requests)


def test_list_close_release(tmp_path, monkeypatch):
    import httplib2
    from googleapiclient.http import HttpRequest

    wire, _ = _list_exchange(tmp_path, monkeypatch)
    execute = HttpRequest.execute
    close = httplib2.Http.close
    references = []
    snapshots = []

    def capture(req, *args, **kw):
        value = execute(req, *args, **kw)
        if req.method == wire.method:
            # Identity cannot distinguish in-place changes. Still reject the list.
            value[:] = [wire.desired]
            references.append(weakref.ref(kw["http"]._mapping_evidence))
        return value

    def cleanup(http):
        proof = references[0]()
        snapshots.append((type(http).__name__, proof.reply, proof.candidate, proof.returned))
        close(http)
        raise RuntimeError(_PRIVATE)

    monkeypatch.setattr(HttpRequest, "execute", capture)
    monkeypatch.setattr(httplib2.Http, "close", cleanup)
    result = wire.execute()
    assert snapshots == [("MutationHttp", None, None, False)]
    _assert_list_lookup(tmp_path, wire, result)
    gc.collect()
    assert references[0]() is None


def test_list_close_private_cli(tmp_path, monkeypatch, capsys):
    wire, _ = _list_exchange(tmp_path, monkeypatch, data=json.dumps([_PRIVATE]).encode())
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    code, journal, output = _run_bootstrap_cli(tmp_path, monkeypatch, wire, "json")
    report = json.loads(output)
    verify_test_write_json_report(report, journal)
    assert calls == ["MutationHttp"] and code == 0
    assert wire.order == ["list", "import", "uid"] and wire.final_get == 1
    assert report["recovered_after_uncertain"] and report["read_back_verified"]
    assert report["mutation_attempt_count"] == 1 and report["mutation_retry_count"] == 0
    _assert_detached(wire.last_error)
    captured = capsys.readouterr()
    assert _PRIVATE not in captured.out + captured.err + output + repr(journal)


def _decode_exchange(
    tmp_path, monkeypatch, operation, status=200, outcome="applied", *, gzip_body=False
):
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, status, outcome)

    def reply():
        service.mutate()
        data = bytes((255, 254))
        if gzip_body:
            return _reply(
                status, headers="Content-Encoding: gzip\r\n", data=gzip.compress(data, mtime=0)
            )
        return _reply(status, data=data)

    wire.mutate = reply
    return wire, service


def _assert_decode_lookup(tmp_path, wire, result, *, reason=None):
    patch = wire.method == "PATCH"
    operation = "events.patch" if patch else "events.import"
    assert type(wire.last_error) is _MutationResponseDecodeError
    assert wire.classified == [(None, "invalid_response", False, 1, operation)]
    assert wire.sdk_errors == ["UnicodeDecodeError"]
    assert wire.started == wire.completed == wire.counts["http_request"] == 1
    assert wire.counts["dispatch"] == wire.counts["execute"] == wire.counts["sdk_transport"] == 1
    assert wire.reconnects == wire.auth == wire.refreshes == 0
    assert all(req.postproc is original for req, original in wire.requests)
    expected = ["list", "get", "patch", "get"] if patch else ["list", "import", "uid"]
    assert wire.order == expected and wire.final_get == 1
    assert result.api_call_count == wire.reads + 1 == len(expected)
    assert result.mutation_attempt_count == 1 and result.mutation_retry_count == 0
    assert result.read_retry_count == 0 and result.schema_version == "1.0"
    recovered = reason is None
    assert (
        result.success is result.read_back_verified is result.recovered_after_uncertain is recovered
    )
    assert result.stopped is not recovered
    assert result.safe_findings == (() if recovered else (reason,))
    assert result.state.value == ("succeeded" if recovered else "uncertain")
    assert result.journal.state.value == ("completed" if recovered else "uncertain")
    assert [(e.phase.value, e.status.value, e.safe_error_code) for e in result.journal.entries] == [
        ("preflight", "succeeded", None),
        ("mutation", "uncertain", "write_outcome_uncertain"),
        ("uncertain_check", "recovered" if recovered else "uncertain", reason),
    ]
    assert wire.last_error.__cause__ is None
    assert _PRIVATE not in "".join(traceback.format_exception(wire.last_error))
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    ("operation", "status"), [("add", 201), ("bootstrap", 200), ("update", 200)]
)
@pytest.mark.parametrize("failure", [None, OSError, RuntimeError])
def test_decode_close_recovery(tmp_path, monkeypatch, operation, status, failure):
    wire, service = _decode_exchange(tmp_path, monkeypatch, operation, status)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"] and service.applied == 1
    wire.check(result)
    _assert_detached(wire.last_error)
    _assert_decode_lookup(tmp_path, wire, result)


@pytest.mark.parametrize("failure", [None, RuntimeError])
def test_decode_close_after_gzip(tmp_path, monkeypatch, failure):
    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap", gzip_body=True)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"] and not wire.body_errors
    wire.check(result)
    _assert_decode_lookup(tmp_path, wire, result)


@pytest.mark.parametrize("attribute", [400, 503, "reason", "decode"])
def test_decode_close_attributes(tmp_path, monkeypatch, attribute):
    class CloseError(RuntimeError):
        status_code = attribute if isinstance(attribute, int) else None
        error_details = [{"reason": "backendError"}] if attribute == "reason" else []

    def failure(message):
        if attribute == "decode":
            return UnicodeDecodeError("utf-8", bytes((255, 254)), 0, 1, message)
        return CloseError(message)

    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    wire.check(result)
    _assert_detached(wire.last_error)
    _assert_decode_lookup(tmp_path, wire, result)


def test_decode_close_inside_handler(tmp_path, monkeypatch):
    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    try:
        raise LookupError("caller")
    except LookupError as outer:
        result = wire.execute()
        assert wire.last_error.__context__ is None or wire.last_error.__context__ is outer
    assert calls == ["MutationHttp"]
    wire.check(result)
    _assert_decode_lookup(tmp_path, wire, result)


@pytest.mark.parametrize(
    ("operation", "outcome"),
    [
        ("add", "unchanged"),
        ("bootstrap", "applied-and-other"),
        ("add", "missing-id"),
        ("bootstrap", "missing-etag"),
        ("add", "mismatch"),
        ("update", "mismatch"),
        ("update", "wrong-id"),
        ("update", "read-failed"),
    ],
)
def test_decode_close_uncertain(tmp_path, monkeypatch, operation, outcome):
    wire, service = _decode_exchange(tmp_path, monkeypatch, operation, outcome=outcome)
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    result = wire.execute()
    assert calls == ["MutationHttp"] and service.applied == int(outcome != "unchanged")
    wire.check(result)
    reason = "duplicate_identity" if outcome == "applied-and-other" else "write_outcome_uncertain"
    _assert_decode_lookup(tmp_path, wire, result, reason=reason)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_decode_close_interrupt(tmp_path, monkeypatch, interrupt):
    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = _fail_owned_close(monkeypatch, interrupt)
    with pytest.raises(interrupt):
        wire.execute()
    assert calls == ["MutationHttp"] and wire.sdk_errors == ["UnicodeDecodeError"]
    assert wire.started == wire.completed == wire.counts["http_request"] == 1
    assert wire.order == ["list", "import"] and wire.final_get == 0
    assert all(req.postproc is original for req, original in wire.requests)


@pytest.mark.parametrize("stage", ["before", "detached", "socket"])
def test_decode_close_release(tmp_path, monkeypatch, stage):
    import httplib2

    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = []
    close = httplib2.Http.close
    release = _Socket.close

    def stop(sock):
        if sock not in wire.mutation_sockets:
            return release(sock)
        assert not calls[0]().connections and sock.connection.sock is None
        if stage == "socket":
            release(sock)
        raise RuntimeError(_PRIVATE)

    def cleanup(http):
        assert type(http).__name__ == "MutationHttp"
        calls.append(weakref.ref(http))
        if stage == "before":
            assert len(http.connections) == 1
            raise RuntimeError(_PRIVATE)
        close(http)
        pytest.fail("Expected an interrupted release")

    monkeypatch.setattr(_Socket, "close", stop)
    monkeypatch.setattr(httplib2.Http, "close", cleanup)
    result = wire.execute()
    assert len(calls) == 1
    sock = wire.mutation_sockets[0]
    assert sock.closed is (stage == "socket")
    assert (sock.connection.sock is None) is (stage != "before")
    _assert_detached(wire.last_error)
    _assert_decode_lookup(tmp_path, wire, result)
    gc.collect()
    assert calls[0]() is None


@pytest.mark.parametrize("kind", ["response", "body", "status"])
@pytest.mark.parametrize("failure", [None, RuntimeError])
def test_decode_close_requires_current_reply(tmp_path, monkeypatch, kind, failure):
    import httplib2
    from google_auth_httplib2 import AuthorizedHttp

    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap")
    request = AuthorizedHttp.request
    changed = []

    def substitute(http, uri, method="GET", **kwargs):
        response, content = request(http, uri, method, **kwargs)
        if method == wire.method:
            if kind == "response":
                response = httplib2.Response({"status": "200"})
                changed.append(kind)
            if kind == "body":
                copy = memoryview(content).tobytes()
                assert copy == content and copy is not content
                content = copy
                changed.append(kind)
        return response, content

    def alter(response):
        assert response.status == 200
        response.status = 201
        changed.append(kind)

    if kind == "status":
        wire.callback = alter
    monkeypatch.setattr(AuthorizedHttp, "request", substitute)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"] and changed == [kind]
    assert wire.sdk_errors == ["UnicodeDecodeError"]
    if failure is None:
        wire.check(result)
        _assert_decode_lookup(tmp_path, wire, result)
    else:
        _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize("kind", ["callback", "processor", "previous", "replace"])
def test_decode_close_rejects_unrelated_error(tmp_path, monkeypatch, kind):
    import httplib2
    from googleapiclient.http import HttpRequest
    from googleapiclient.model import JsonModel

    wire, _ = _decode_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    injected = []

    def unrelated(*args):
        injected.append(kind)
        raise UnicodeDecodeError("utf-8", bytes((255, 254)), 0, 1, _PRIVATE)

    if kind == "callback":
        wire.callback = unrelated
    elif kind == "processor":
        create = HttpRequest.__init__

        def substitute(req, *args, **kwargs):
            create(req, *args, **kwargs)
            if req.method == wire.method:
                req.postproc = unrelated
                wire.requests[-1] = req, unrelated

        monkeypatch.setattr(HttpRequest, "__init__", substitute)
    elif kind == "previous":
        mock = SimpleNamespace(
            request=lambda *a, **kw: (httplib2.Response({"status": "200"}), bytes((255, 254)))
        )
        other = HttpRequest(
            mock, JsonModel().response, "https://example.invalid/", methodId="other"
        )
        with pytest.raises(UnicodeDecodeError) as earlier:
            other.execute(num_retries=0)
        wire.order.clear()

        def replay(response):
            injected.append(kind)
            raise earlier.value

        wire.callback = replay
    else:
        execute = HttpRequest.execute

        def replace(req, *args, **kwargs):
            try:
                return execute(req, *args, **kwargs)
            except UnicodeDecodeError:
                unrelated()

        monkeypatch.setattr(HttpRequest, "execute", replace)
    result = wire.execute()
    assert calls == ["MutationHttp"] and injected == [kind]
    assert wire.sdk_errors == ["UnicodeDecodeError"]
    _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize(
    ("first", "last"),
    [
        (None, KeyboardInterrupt),
        (None, SystemExit),
        (SystemExit, KeyboardInterrupt),
        (KeyboardInterrupt, SystemExit),
    ],
)
def test_close_interrupt_takes_precedence(tmp_path, monkeypatch, first, last):
    calls = _fail_owned_close(monkeypatch, last)
    wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", 200, "applied")
    refs, seen = _interrupt_body(wire, 200, first or OSError)
    with pytest.raises(last):
        wire.execute()
    assert seen == ["body"] and calls == ["MutationHttp"] and service.applied == 1
    assert wire.completed == wire.started == wire.counts["http_request"] == 1
    assert wire.final_get == wire.reconnects == 0
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("failure", [None, RuntimeError])
def test_close_decompression_requires_standard_reader(tmp_path, monkeypatch, failure):
    calls = _fail_owned_close(monkeypatch, failure)
    payload = _broken_body(200, "gzip")
    wire, service = _error_exchange(tmp_path, monkeypatch, "bootstrap", 200, payload, "applied")
    reader = HTTPResponse.read
    used = []

    def read(response, *args):
        if wire.completed and not used:
            used.append("other")
            return reader(other)
        return reader(response, *args)

    with HTTPResponse(SimpleNamespace(makefile=lambda *args: io.BytesIO(payload))) as other:
        other.begin()
        monkeypatch.setattr(HTTPResponse, "read", read)
        result = wire.execute()
    assert used == ["other"] and calls == ["MutationHttp"] and service.applied == 1
    assert wire.sdk_errors == ["_InterruptedSend"]
    if failure is None:
        wire.check(result)
        assert wire.final_get == 1
        _check_reconciliation(tmp_path, wire, result, recovered=True)
    else:
        _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize("stage", ["refresh", "body"])
def test_close_preserves_failure_inside_handler(tmp_path, monkeypatch, stage):
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    wire = _setup(
        tmp_path, monkeypatch, False, "refresh-failed" if stage == "refresh" else "normal"
    )
    if stage == "body":
        service = _BodyService(wire, "cut")
    try:
        raise LookupError("caller")
    except LookupError as outer:
        result = wire.execute()
        assert wire.last_error.__context__ is None or wire.last_error.__context__ is outer
    assert calls == ["MutationHttp"] and wire.last_error.__cause__ is None
    assert _PRIVATE not in "".join(traceback.format_exception(wire.last_error))
    wire.check(result, sent=int(stage == "body"), auth=int(stage == "refresh"))
    if stage == "body":
        assert service.applied == 1 and wire.final_get == 1
        assert result.success and result.recovered_after_uncertain
    else:
        assert result.journal.entries[-1].phase.value == "preflight"
        assert result.safe_findings == ("test_write_guard_failed",) and wire.final_get == 0
    _evidence(tmp_path, result)


@pytest.mark.parametrize("stage", ["refresh", "body"])
def test_close_preserves_cli_evidence(tmp_path, monkeypatch, capsys, stage):
    from tridentine_calendar_google_sync import cli

    calls = _fail_owned_close(monkeypatch, RuntimeError)
    wire = _setup(
        tmp_path, monkeypatch, False, "refresh-failed" if stage == "refresh" else "normal"
    )
    if stage == "body":
        service = _BodyService(wire, "gzip")
    code, journal, text = _run_bootstrap_cli(tmp_path, monkeypatch, wire, "json")
    report = json.loads(text)
    verify_test_write_json_report(report, journal)
    attempts = int(stage == "body")
    assert calls == ["MutationHttp"] and wire.counts["http_request"] == attempts
    assert wire.reconnects == report["mutation_retry_count"] == 0
    assert wire.started == wire.completed == report["mutation_attempt_count"] == attempts
    assert report["api_call_count"] == wire.reads + attempts
    if stage == "body":
        assert service.applied == 1 and wire.final_get == 1 and code == cli.EXIT_VALID
        assert report["success"] and report["recovered_after_uncertain"]
    else:
        assert code == cli.EXIT_FATAL_GUARD and wire.final_get == 0
        assert journal.entries[-1].phase.value == "preflight"
        assert report["safe_findings"] == ["test_write_guard_failed"]
    _assert_detached(wire.last_error)
    captured = capsys.readouterr()
    assert _PRIVATE not in captured.out + captured.err + text + repr(journal)


@pytest.mark.parametrize("failure", [OSError, RuntimeError])
def test_close_interrupted_socket_release(tmp_path, monkeypatch, failure):
    import httplib2

    calls = []
    clear = []
    failed = []
    inside = False
    close_http = httplib2.Http.close
    close_socket = _Socket.close
    clear_list = httplib2.Credentials.clear

    def track(http):
        nonlocal inside
        assert type(http).__name__ == "MutationHttp"
        calls.append(weakref.ref(http))
        inside = True
        try:
            close_http(http)
        finally:
            inside = False
            assert not http.connections

    def fail(sock):
        if inside:
            failed.append(weakref.ref(sock))
            raise failure(_PRIVATE)
        close_socket(sock)

    def record(item):
        if inside:
            clear.append(type(item).__name__)
        clear_list(item)

    with monkeypatch.context() as scope:
        wire, service = _body_exchange(tmp_path, scope, "bootstrap", 200, "applied")
        refs, seen = _interrupt_body(wire, 200, OSError)
        scope.setattr(httplib2.Http, "close", track)
        scope.setattr(_Socket, "close", fail)
        scope.setattr(httplib2.Credentials, "clear", record)
        result = wire.execute()
    assert len(calls) == 1 and seen == ["body"] and service.applied == 1
    sock = wire.mutation_sockets[0]
    assert len(failed) == 1 and failed[0]() is sock
    assert not sock.closed and sock.connection.sock is None and not clear
    assert wire.counts["http_request"] == 1 and wire.reconnects == 0
    assert result.mutation_attempt_count == 1 and result.mutation_retry_count == 0
    assert wire.order == ["list", "import", "uid"] and wire.final_get == 1
    assert result.api_call_count == 3 and result.read_retry_count == 0
    _check_reconciliation(tmp_path, wire, result, recovered=True)
    assert all(req.postproc is original for req, original in wire.requests)
    assert sock.connection._success_response is None
    assert getattr(sock.connection, "_body_source", None) is None
    gc.collect()
    assert refs[0]() is None
    # The test harness keeps the connections and the public error traceback alive.
    del sock, service, wire
    gc.collect()
    assert calls[0]() is None


@pytest.mark.parametrize(
    ("status", "kind", "sdk_error"),
    [
        (200, "ok", None),
        (500, "server", "HttpError"),
        (503, "server", "HttpError"),
        (200, "timeout", "TimeoutError"),
        (200, "reset", "ConnectionResetError"),
        (200, "cut", "_InterruptedSend"),
    ],
)
@pytest.mark.parametrize("failure", [OSError, RuntimeError])
def test_owned_close_without_refusal(tmp_path, monkeypatch, status, kind, sdk_error, failure):
    calls = _fail_owned_close(monkeypatch, failure)
    applied = kind in ("ok", "cut")
    wire, service = _body_exchange(
        tmp_path, monkeypatch, "bootstrap", status, "applied" if applied else "other"
    )
    if kind == "ok":
        wire.read = service.preflight

    def reply():
        service.mutate()
        if kind == "server":
            return _google_error(500, "backendError") if status == 500 else _reply(503)
        if kind == "cut":
            return _broken_body(200, "cut")
        return _reply(200, value=wire.desired)

    wire.mutate = reply
    if kind in ("timeout", "reset"):
        fault = TimeoutError if kind == "timeout" else ConnectionResetError
        _, seen = _interrupt_body(wire, status, fault)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    assert wire.sdk_errors == ([sdk_error] if sdk_error else [])
    if kind in ("timeout", "reset"):
        assert seen == ["body"]
    assert service.applied == int(applied)
    if not applied:
        assert service.events == [{**wire.desired, "etag": "other-version"}]
    if failure is RuntimeError and kind == "cut":
        wire.check(result)
        assert wire.order == ["list", "import", "uid"] and wire.final_get == 1
        assert result.api_call_count == 3
        _check_reconciliation(tmp_path, wire, result, recovered=True)
    elif failure is RuntimeError and kind == "ok":
        assert wire.last_error is None
        _assert_mapping_read(tmp_path, wire, result)
    elif failure is RuntimeError:
        # The close error takes precedence even when a lookup would find a match.
        assert type(wire.last_error) is SafeGoogleError
        _assert_http_stop(tmp_path, wire, result, None, "unknown")
    else:
        wire.check(result)
        assert wire.final_get == 1 and result.success and result.read_back_verified
        assert result.recovered_after_uncertain is (kind != "ok")
        assert wire.order[-1] == ("get" if kind == "ok" else "uid")
        if wire.last_error:
            _assert_detached(wire.last_error)
        _evidence(tmp_path, result)


def _assert_mapping_read(tmp_path, wire, result, reason=None):
    wire.check(result)
    before = ["list", "get", "patch"] if wire.method == "PATCH" else ["list", "import"]
    assert wire.order == [*before, "get"] and wire.final_get == 1
    assert result.api_call_count == len(before) + 1
    assert not result.recovered_after_uncertain and result.schema_version == "1.0"
    assert result.success is result.read_back_verified is (reason is None)
    assert result.stopped is (reason is not None)
    assert result.safe_findings == (() if reason is None else (reason,))
    assert [(e.phase.value, e.status.value) for e in result.journal.entries] == [
        ("preflight", "succeeded"),
        ("mutation", "succeeded"),
        ("read_back", "succeeded" if reason is None else "failed"),
    ]
    _evidence(tmp_path, result)


def _assert_mapping_missing_id(tmp_path, wire, result):
    wire.check(result)
    assert wire.order == ["list", "import"] and wire.final_get == 0
    assert result.schema_version == "2.0" and result.state.value == "failed"
    assert result.stopped and not result.success and not result.read_back_verified
    assert not result.recovered_after_uncertain and result.api_call_count == 2
    assert result.safe_findings == ("test_write_read_back_identity_missing",)
    assert [(e.phase.value, e.status.value, e.api_call_count) for e in result.journal.entries] == [
        ("preflight", "succeeded", 1),
        ("mutation", "succeeded", 2),
        ("read_back", "failed", 2),
    ]
    _evidence(tmp_path, result)


def _mapping_exchange(tmp_path, monkeypatch, operation, status=200, outcome="applied"):
    wire, service = _body_exchange(tmp_path, monkeypatch, operation, status, outcome)
    response = dict(wire.desired)

    def reply():
        service.mutate()
        if status == 204:
            return _reply(status, data=b"")
        return _reply(status, value=response)

    def read(path):
        if not wire.completed:
            return service.preflight(path)
        wire.final_get += 1
        assert "iCalUID" not in parse_qs(urlsplit(path).query)
        assert urlsplit(path).path.endswith("/" + wire.desired["id"])
        if outcome == "unchanged":
            return _reply(404)
        if isinstance(outcome, int):
            return _reply(outcome)
        assert len(service.events) == 1
        event = dict(service.events[0])
        if outcome == "missing-etag":
            del event["etag"]
        if outcome == "wrong-id":
            event["id"] = "different"
        if outcome == "mismatch":
            event["summary"] = "different"
        return _reply(value=event)

    wire.mutate = reply
    wire.read = read
    return wire, service, response


@pytest.mark.parametrize("operation", ["add", "bootstrap", "update"])
@pytest.mark.parametrize("failure", [None, OSError, RuntimeError, KeyboardInterrupt, SystemExit])
def test_mapping_close_priority(tmp_path, monkeypatch, operation, failure):
    wire, service, _ = _mapping_exchange(tmp_path, monkeypatch, operation)
    calls = _fail_owned_close(monkeypatch, failure)
    if failure in (KeyboardInterrupt, SystemExit):
        with pytest.raises(failure):
            wire.execute()
        assert wire.started == wire.completed == wire.counts["http_request"] == 1
        assert not wire.reconnects and not wire.final_get
        assert all(req.postproc is original for req, original in wire.requests)
    else:
        _assert_mapping_read(tmp_path, wire, wire.execute())
    assert calls == ["MutationHttp"] and service.applied == 1


@pytest.mark.parametrize(
    ("operation", "status", "kind"),
    [
        ("add", 201, "no-etag"),
        ("bootstrap", 200, "empty"),
        ("add", 200, "missing"),
        ("add", 200, "blank"),
        ("bootstrap", 200, "number"),
        ("add", 204, "empty"),
        ("update", 202, "other"),
        ("update", 200, "missing"),
        ("update", 204, "empty"),
    ],
)
def test_mapping_close_identity(tmp_path, monkeypatch, operation, status, kind):
    wire, _, response = _mapping_exchange(tmp_path, monkeypatch, operation, status)
    if kind == "empty":
        response.clear()
    elif kind == "missing":
        del response["id"]
    elif kind == "no-etag":
        del response["etag"]
    else:
        response["id"] = {"blank": "", "number": 9, "other": "different"}[kind]
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    if operation == "update" or kind == "no-etag":
        _assert_mapping_read(tmp_path, wire, result)
    else:
        _assert_mapping_missing_id(tmp_path, wire, result)


@pytest.mark.parametrize(
    ("status", "attribute"),
    [
        (200, 400),
        (200, 503),
        (204, 400),
        (204, 503),
        (200, 401),
        (200, 403),
        (200, 412),
        (200, 429),
        (200, "reason"),
        (200, "decode"),
    ],
)
def test_mapping_close_attributes(tmp_path, monkeypatch, status, attribute):
    class CloseError(RuntimeError):
        status_code = attribute if isinstance(attribute, int) else None
        error_details = [{"reason": "backendError"}] if attribute == "reason" else []

    def failure(message):
        if attribute == "decode":
            return UnicodeDecodeError("utf-8", b"\xff", 0, 1, message)
        return CloseError(message)

    wire, _, _ = _mapping_exchange(tmp_path, monkeypatch, "bootstrap", status)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"] and not wire.classified
    if status == 204:
        _assert_mapping_missing_id(tmp_path, wire, result)
    else:
        _assert_mapping_read(tmp_path, wire, result)


@pytest.mark.parametrize("failure", [None, RuntimeError])
@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        ("mismatch", "test_write_read_back_mismatch"),
        ("wrong-id", "test_write_read_back_mismatch"),
        ("missing-etag", "test_write_read_back_etag_missing"),
        ("unchanged", "not_found"),
        (403, "forbidden"),
        (412, "test_write_guard_failed"),
        ("other", None),
    ],
)
def test_mapping_close_verification(tmp_path, monkeypatch, failure, outcome, reason):
    wire, service, _ = _mapping_exchange(tmp_path, monkeypatch, "add", outcome=outcome)
    calls = _fail_owned_close(monkeypatch, failure)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    assert service.applied == int(outcome not in ("other", "unchanged"))
    _assert_mapping_read(tmp_path, wire, result, reason)


@pytest.mark.parametrize(
    ("status", "apparent", "reason"),
    [
        (200, 204, "unknown"),
        (500, 200, "unknown"),
        (401, 200, "unauthorized"),
        (403, 200, "forbidden"),
        (412, 200, "etag_conflict"),
        (429, 200, "rate_limited"),
    ],
)
def test_mapping_close_callback_status(tmp_path, monkeypatch, status, apparent, reason):
    wire, _, _ = _mapping_exchange(tmp_path, monkeypatch, "bootstrap", status, "other")

    def change(response):
        assert response.status == status
        response.status = apparent

    wire.callback = change
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    result = wire.execute()
    wire.check(result)
    assert calls == ["MutationHttp"] and not wire.sdk_errors
    assert wire.order == ["list", "import"] and wire.final_get == 0
    assert not result.success and not result.recovered_after_uncertain
    assert result.safe_findings == (reason,)
    assert result.journal.entries[-1].phase.value == "mutation"
    _evidence(tmp_path, result)


@pytest.mark.parametrize(
    "kind",
    ["response", "body", "returned-copy", "raise", "previous", "repeat", "decoder", "key"],
)
def test_mapping_close_requires_current_result(tmp_path, monkeypatch, kind):
    import httplib2
    from google_auth_httplib2 import AuthorizedHttp
    from googleapiclient.http import HttpRequest

    wire, _, _ = _mapping_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    request = AuthorizedHttp.request
    execute = HttpRequest.execute
    previous = RuntimeError(_PRIVATE)
    with pytest.raises(RuntimeError):
        raise previous

    def substitute(http, uri, method="GET", **kwargs):
        response, content = request(http, uri, method, **kwargs)
        if method == wire.method:
            if kind == "response":
                response = httplib2.Response({"status": "200"})
            if kind == "body":
                content = memoryview(content).tobytes()
        return response, content

    def finish(req, *args, **kwargs):
        value = execute(req, *args, **kwargs)
        if req.method == wire.method:
            assert type(value) is dict and value["id"] == wire.desired["id"]
            if kind == "repeat":
                # A wrapper calls postproc a second time, swallows the error,
                # then returns the first result.
                with pytest.raises(UnicodeDecodeError):
                    req.postproc(httplib2.Response({"status": "200"}), b"\xff")
            if kind == "returned-copy":
                return dict(value)
            if kind == "raise":
                raise TimeoutError(_PRIVATE)
            if kind == "previous":
                raise previous
        return value

    if kind in ("decoder", "key"):
        create = HttpRequest.__init__

        def inject(req, *args, **kwargs):
            create(req, *args, **kwargs)
            if req.method == wire.method:
                data = dict(wire.desired)
                if kind == "key":
                    data[1] = "not a JSON key"
                monkeypatch.setattr(req.postproc.__self__, "deserialize", lambda _: data)

        monkeypatch.setattr(HttpRequest, "__init__", inject)
    monkeypatch.setattr(AuthorizedHttp, "request", substitute)
    monkeypatch.setattr(HttpRequest, "execute", finish)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize("kind", ["dict", "subclass", "mapping", "iteration-error"])
@pytest.mark.parametrize("failure", [None, RuntimeError])
def test_mapping_close_custom_processor(tmp_path, monkeypatch, kind, failure):
    from collections import UserDict

    from googleapiclient.http import HttpRequest

    wire, _, _ = _mapping_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = _fail_owned_close(monkeypatch, failure)
    iterations = []

    class Custom(dict if kind == "subclass" else UserDict):
        def __iter__(self):
            iterations.append(1)
            if kind == "iteration-error":
                raise ValueError(_PRIVATE)
            return super().__iter__()

    create = HttpRequest.__init__

    def replace(req, *args, **kwargs):
        create(req, *args, **kwargs)
        if req.method == wire.method:
            factory = dict if kind == "dict" else Custom
            req.postproc = lambda *_: factory(wire.desired)
            wire.requests[-1] = req, req.postproc

    monkeypatch.setattr(HttpRequest, "__init__", replace)
    result = wire.execute()
    assert calls == ["MutationHttp"]
    assert len(iterations) == int(failure is None and kind != "dict")
    if failure is not None or kind == "iteration-error":
        _assert_http_stop(tmp_path, wire, result, None, "unknown")
    else:
        _assert_mapping_read(tmp_path, wire, result)


@pytest.mark.parametrize("stage", ["before", "detached", "socket", "after"])
def test_mapping_close_release(tmp_path, monkeypatch, stage):
    import httplib2

    wire, _, _ = _mapping_exchange(tmp_path, monkeypatch, "bootstrap")
    calls = []
    close = httplib2.Http.close
    release = _Socket.close

    def stop(sock):
        if sock in wire.mutation_sockets:
            assert not calls[0]().connections and sock.connection.sock is None
            if stage == "detached":
                raise RuntimeError(_PRIVATE)
            release(sock)
            if stage == "socket":
                raise RuntimeError(_PRIVATE)
        else:
            release(sock)

    def cleanup(http):
        assert type(http).__name__ == "MutationHttp"
        calls.append(weakref.ref(http))
        if stage == "before":
            assert len(http.connections) == 1
            raise RuntimeError(_PRIVATE)
        close(http)
        assert stage == "after"
        raise RuntimeError(_PRIVATE)

    monkeypatch.setattr(_Socket, "close", stop)
    monkeypatch.setattr(httplib2.Http, "close", cleanup)
    result = wire.execute()
    assert len(calls) == 1
    sock = wire.mutation_sockets[0]
    assert sock.closed is (stage in ("socket", "after"))
    assert (sock.connection.sock is None) is (stage != "before")
    assert wire.started == wire.completed == wire.counts["http_request"] == 1
    assert wire.order == ["list", "import", "get"] and wire.final_get == 1
    assert result.api_call_count == 3 and result.mutation_retry_count == 0
    assert result.success and result.read_back_verified and not result.recovered_after_uncertain
    assert all(req.postproc is original for req, original in wire.requests)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [401, 403, 412, 429])
def test_owned_close_confirmed_refusal(tmp_path, monkeypatch, status):
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    payload = _google_error(status, "rateLimitExceeded")
    wire, service = _error_exchange(tmp_path, monkeypatch, "update", status, payload)
    refs = _track_chunk_response(wire)
    if status in (401, 412):
        _assert_refusal(tmp_path, wire, status)
    else:
        _assert_http_stop(tmp_path, wire, wire.execute(), status, "rate_limited")
    assert service.applied == 0 and calls == ["MutationHttp"]
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (401, "headers"),
        (412, "reset"),
        (403, "reset"),
        (429, "headers"),
        (403, "cut"),
        (429, "gzip"),
        (403, "chunk"),
        (429, "os"),
        (403, "value"),
        (429, "header-value"),
    ],
)
def test_owned_close_incomplete_refusal(tmp_path, monkeypatch, status, kind):
    # A plain RuntimeError would also map to unknown, hiding loss of the refusal.
    class RetryableCloseError(RuntimeError):
        status_code = 503

    calls = _fail_owned_close(monkeypatch, RetryableCloseError)
    wire, service = _body_exchange(tmp_path, monkeypatch, "bootstrap", status)
    if kind == "headers":
        refs = []
        observed = _interrupt_response(wire, "reset", status, response_refs=refs)
    elif kind == "header-value":
        refs = _track_chunk_response(wire)

        class BrokenHeaders(wire.response_stream):
            def readline(self, *args):
                if self.tell():
                    assert refs[0]().status == status
                    raise ValueError(_PRIVATE)
                return super().readline(*args)

        wire.response_stream = BrokenHeaders
    elif kind in ("reset", "os", "value"):
        fault = {"reset": ConnectionResetError, "os": OSError, "value": ValueError}[kind]
        refs, observed = _interrupt_body(wire, status, fault)
    else:
        refs = _track_chunk_response(wire)
        payload = (
            _chunk_reply(status, b"", "size") if kind == "chunk" else _broken_body(status, kind)
        )

        def reply():
            service.mutate()
            return payload

        wire.mutate = reply
    result = wire.execute()
    if kind == "headers":
        assert observed == [str(status).encode()]
    elif kind == "header-value":
        assert wire.sdk_errors == ["ValueError"]
    elif kind in ("reset", "os", "value"):
        assert observed == ["body"]
    assert calls == ["MutationHttp"]
    _assert_partial_stop(tmp_path, wire, result, service)
    assert wire.mutation_sockets[0].connection._refusal_response is None
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("stage", ["callback", "classification"])
def test_owned_close_interrupt_without_refusal(tmp_path, monkeypatch, interrupt, stage):
    calls = _fail_owned_close(monkeypatch, RuntimeError)
    wire = _setup(tmp_path, monkeypatch, False, "normal")
    refs = _track_chunk_response(wire)

    class CallbackFailure(RuntimeError):
        @property
        def resp(self):
            raise interrupt()

    def abort(response):
        assert response.status == 200
        if stage == "classification":
            raise CallbackFailure(_PRIVATE)
        raise interrupt()

    wire.callback = abort
    with pytest.raises(interrupt):
        wire.execute()
    assert calls == ["MutationHttp"] and wire.final_get == 0
    assert wire.started == wire.completed == wire.counts["http_request"] == 1
    _assert_chunk_released(wire, refs)


@pytest.mark.parametrize("kind", ["pre-status", "other-status", "foreign"])
def test_owned_close_unprotected_failure(tmp_path, monkeypatch, kind):
    class OtherCloseError(RuntimeError):
        status_code = 400

    # A non-refusal can also take the no_recovery path. Keep the close diagnostic.
    failure = OtherCloseError if kind == "other-status" else RuntimeError
    calls = _fail_owned_close(monkeypatch, failure)
    wire, service = _body_exchange(
        tmp_path, monkeypatch, "bootstrap", 500 if kind == "other-status" else 403
    )
    if kind == "pre-status":

        def timeout():
            service.mutate()
            raise TimeoutError(_PRIVATE)

        wire.mutate = timeout
    elif kind == "other-status":
        observed = _interrupt_response(wire, "headers", 500)
    else:

        class Other(io.BytesIO):
            def read(self, *args):
                raise TimeoutError(_PRIVATE)

        class Stream(io.BytesIO):
            def read(self, *args):
                with HTTPResponse(
                    SimpleNamespace(makefile=lambda *args: Other(_reply(403)))
                ) as other:
                    other.begin()
                    return other.read()

        wire.response_stream = Stream
    result = wire.execute()
    assert calls == ["MutationHttp"]
    assert service.applied == 0 and service.events == [{**wire.desired, "etag": "other-version"}]
    if kind == "other-status":
        assert observed == [b"500", "headers"]
        _assert_http_stop(tmp_path, wire, result, 400, "bad_request")
    else:
        assert wire.sdk_errors == ["TimeoutError" if kind == "foreign" else "_InterruptedSend"]
        _assert_http_stop(tmp_path, wire, result, None, "unknown")


@pytest.mark.parametrize("status", [401, 412])
def test_refresh_refusal_is_preflight(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "refresh")
    wire.auth_status = status
    result = wire.execute()
    assert wire.refreshes == wire.auth == 1
    assert wire.started == wire.completed == wire.final_get == result.mutation_attempt_count == 0
    assert result.api_call_count == wire.reads == 1 + int(update)
    assert result.journal.entries[-1].phase.value == "preflight"
    assert result.safe_findings == ("test_write_guard_failed",)
    assert not wire.classified
    assert type(wire.last_error) is ClientError
    _assert_detached(wire.last_error)
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [401, 412])
def test_preflight_read_refusal_is_not_a_mutation(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    original = wire.read

    def read(path):
        if update and wire.reads == 1:
            return original(path)
        return _reply(status)

    wire.read = read
    result = wire.execute()
    assert wire.started == wire.completed == result.mutation_attempt_count == 0
    assert wire.auth == wire.refreshes == (2 if status == 401 else 0)
    assert result.journal.entries[-1].phase.value == "preflight"
    assert result.safe_findings == (("unauthorized" if status == 401 else "etag_conflict"),)
    assert not wire.classified
    _evidence(tmp_path, result)


def test_post_ack_get_conflict_is_read_back_failure(tmp_path, monkeypatch, update):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    original = wire.read
    wire.read = lambda path: _reply(412) if wire.started else original(path)
    result = wire.execute()
    wire.check(result)
    assert not wire.classified and wire.order[-1] == "get"
    assert result.state.value == "failed" and result.safe_findings == ("test_write_guard_failed",)
    assert [(e.phase.value, e.status.value) for e in result.journal.entries][-2:] == [
        ("mutation", "succeeded"),
        ("read_back", "failed"),
    ]
    _evidence(tmp_path, result)


@pytest.mark.parametrize("status", [401, 412])
def test_refusal_survives_sdk_error_construction_failure(tmp_path, monkeypatch, update, status):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _google_error(status, "backendError")

    def fail(*args, **kwargs):
        raise ValueError(_PRIVATE)

    monkeypatch.setattr("googleapiclient.http.HttpError", fail)
    _assert_refusal(tmp_path, wire, status)
    assert wire.sdk_errors == ["ValueError"]


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize("event", ["unrelated", "change-status"])
def test_refusal_precedes_callback_result(tmp_path, monkeypatch, update, status, event):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    wire.mutate = lambda: _google_error(status, "backendError")

    def callback(response):
        wire.counts["callback"] += 1
        if event == "unrelated":
            raise TimeoutError(_PRIVATE)
        response.status = 200

    wire.callback = callback
    _assert_refusal(tmp_path, wire, status)
    assert wire.counts["callback"] == 1


@pytest.mark.parametrize("status", [401, 412])
@pytest.mark.parametrize("next_case", ["normal", "eof-ok", "replay", "unrelated", "reason-only"])
def test_refusal_does_not_cross_requests(tmp_path, monkeypatch, update, status, next_case):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    send = wire.mutate
    wire.mutate = lambda: _reply(status)
    _assert_refusal(tmp_path, wire, status)
    prior = wire.last_error
    wire.started = wire.completed = wire.reads = 0
    wire.mutate = send
    wire.case = next_case
    callback_error = next_case in {"replay", "unrelated", "reason-only"}
    if callback_error:

        def callback(response):
            assert response.status == 200
            if next_case == "replay":
                raise prior
            if next_case == "reason-only":
                raise SafeGoogleError(
                    status=None,
                    reason=prior.reason,
                    retryable=False,
                    attempt=1,
                    operation=prior.operation,
                )
            other = ValueError(_PRIVATE)
            other.status_code = status
            raise other

        wire.callback = callback
    result = wire.execute()
    assert wire.completed == wire.started == 1
    assert wire.counts["http_request"] == 2
    assert result.mutation_retry_count == wire.auth == 0
    if callback_error:
        assert wire.classified[-1][:3] == (None, "unknown", False)
        assert wire.last_error.__context__ is wire.last_error.__cause__ is None
        assert result.safe_findings == ("unknown",) and wire.final_get == 0
    else:
        assert result.success and result.read_back_verified
        assert result.recovered_after_uncertain is (next_case == "eof-ok")
        assert wire.final_get == 1


def test_replayed_delivery_error_is_not_current_evidence(tmp_path, monkeypatch, update):
    wire = _setup(tmp_path, monkeypatch, update, "timeout")
    assert wire.execute().recovered_after_uncertain
    prior = wire.last_error
    assert type(prior) is _MutationDeliveryUnknown
    _assert_detached(prior)
    origin = ValueError(_PRIVATE)

    def callback(response):
        assert response.status == 200
        raise prior from origin

    wire.case = "normal"
    wire.callback = callback
    wire.started = wire.completed = wire.reads = wire.final_get = 0
    result = wire.execute()
    assert prior.__cause__ is origin
    assert type(wire.last_error) is SafeGoogleError
    _assert_detached(wire.last_error)
    assert wire.classified[-1][:3] == (None, "transport_error", False)
    assert result.state.value == "failed" and result.safe_findings == ("transport_error",)
    assert wire.final_get == result.mutation_retry_count == 0
    assert wire.started == wire.completed == result.mutation_attempt_count == 1
    assert wire.counts["http_request"] == wire.counts["execute"] == 2
    _evidence(tmp_path, result)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_refusal_callback_interrupt_propagates(tmp_path, monkeypatch, update, interrupt):
    wire = _setup(tmp_path, monkeypatch, update, "normal")
    send = wire.mutate
    wire.mutate = lambda: _reply(412)

    def callback(_response):
        raise interrupt()

    wire.callback = callback
    with pytest.raises(interrupt):
        wire.execute()
    assert wire.completed == 1 and wire.mutation_sockets[0].closed
    assert all(req.postproc is original for req, original in wire.requests)
    wire.callback = None
    wire.mutate = send
    wire.started = wire.completed = wire.reads = 0
    assert wire.execute().success
    assert wire.completed == wire.final_get == 1


def _run_bootstrap_cli(tmp_path, monkeypatch, wire, report_format):
    from conftest import write_profile_directory
    from test_cli_phase5c0 import (
        bootstrap_inputs,
        write_test_bootstrap_add_plan,
        write_test_bootstrap_add_run_spec,
        write_test_calendar_prewrite_snapshot,
        write_test_target_config,
    )

    from tridentine_calendar_google_sync import cli

    bundle, spec, confirmation = bootstrap_inputs(tmp_path)
    profiles = write_profile_directory(bundle.profile, tmp_path / "profiles")
    plan = write_test_bootstrap_add_plan(bundle.plan, tmp_path / "plan.json")
    run_spec = write_test_bootstrap_add_run_spec(spec, tmp_path / "spec.json")
    snapshot = write_test_calendar_prewrite_snapshot(
        bundle.prewrite_snapshot, tmp_path / "prewrite.json"
    )
    target = write_test_target_config(bundle.target, tmp_path / "target.toml")
    journal_path = tmp_path / "journal.json"
    report_path = tmp_path / f"report.{report_format}"
    monkeypatch.setattr(cli, "load_test_write_credentials", lambda *a, **kw: wire.credentials)
    code = cli.main(
        [
            "run-test-calendar-write",
            "--online",
            "--run-spec",
            str(run_spec),
            "--plan",
            str(plan),
            "--profile",
            bundle.profile.profile_id,
            "--profiles-dir",
            str(profiles),
            "--source",
            str(bundle.source_path),
            "--prewrite-snapshot",
            str(snapshot),
            "--target-config",
            str(target),
            "--token-file",
            str(tmp_path / "unused-write.json"),
            "--production-read-token-file",
            str(tmp_path / "unused-read.json"),
            "--confirmation",
            confirmation,
            "--journal-output",
            str(journal_path),
            "--report-output",
            str(report_path),
            "--format",
            report_format,
        ]
    )
    return code, load_test_write_journal(journal_path), report_path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "case",
    [
        "normal",
        "401-ok",
        "build-failed",
        "partial",
        "eof-ok",
        "insufficient",
        "lookup-failed",
        "no-id",
        "conflict-401",
        "conflict-412",
        "body-cut",
        "body-gzip",
    ],
)
def test_cli_persists_the_wire_outcome(tmp_path, monkeypatch, capsys, case):
    from tridentine_calendar_google_sync import cli

    wire = _setup(tmp_path, monkeypatch, False, case)
    if case.startswith("body-"):
        outcome = "applied" if case == "body-cut" else "unchanged"
        _BodyService(wire, case.removeprefix("body-"), outcome=outcome)
    if case.startswith("conflict-"):
        status = int(case[-3:])
        wire.mutate = lambda: _google_error(status, "backendError")
    code, journal, output = _run_bootstrap_cli(tmp_path, monkeypatch, wire, "json")
    report = json.loads(output)
    verify_test_write_json_report(report, journal)
    recovered = case in {"eof-ok", "partial", "body-cut"}
    if case.startswith("body-"):
        assert report["state"] == ("succeeded" if recovered else "uncertain")
        assert wire.final_get == 1
        _assert_detached(wire.last_error)
    success = case == "normal" or recovered
    assert code == (cli.EXIT_VALID if success else cli.EXIT_FATAL_GUARD)
    attempts = int(case != "build-failed")
    assert wire.started == wire.completed + wire.partial == attempts
    assert report["mutation_attempt_count"] == attempts
    assert wire.partial == int(case == "partial")
    assert wire.auth == report["mutation_retry_count"] == 0
    assert report["success"] is success
    assert report["recovered_after_uncertain"] is recovered
    assert report["schema_version"] == ("2.0" if case == "no-id" else "1.0")
    if case.startswith("conflict-"):
        assert report["state"] == ("failed" if status == 401 else "etag_conflict")
        assert report["safe_findings"] == ["unauthorized" if status == 401 else "etag_conflict"]
        assert wire.final_get == 0 and report["api_call_count"] == 2
    captured = capsys.readouterr()
    assert f"state={report['state']}" in captured.out
    assert f"API-calls={wire.reads + attempts}" in captured.out
    assert f"mutation-attempts={attempts}" in captured.out and "mutation-retries=0" in captured.out
    public = captured.out + captured.err + repr(report) + repr(journal)
    for private in (
        _PRIVATE,
        wire.target.calendar_id,
        wire.desired["id"],
        wire.desired["etag"],
        wire.desired["iCalUID"],
        wire.desired["description"],
    ):
        assert private not in public


@pytest.mark.parametrize("report_format", ["json", "text"])
def test_cli_persists_duplicate_import_stop(tmp_path, monkeypatch, capsys, report_format):
    from tridentine_calendar_google_sync import cli

    wire = _setup(tmp_path, monkeypatch, False, "normal")
    service = _BodyService(wire, "cut", outcome="applied-and-other")
    code, journal, output = _run_bootstrap_cli(tmp_path, monkeypatch, wire, report_format)
    captured = capsys.readouterr()
    assert code == cli.EXIT_FATAL_GUARD == 5
    assert service.applied == wire.started == wire.completed == wire.counts["http_request"] == 1
    assert len(service.events) == 2 and wire.order == ["list", "import", "uid"]
    _assert_detached(wire.last_error)
    _assert_duplicate_stop(journal)
    assert "state=uncertain" in captured.out and "success=no" in captured.out
    assert "mutation-attempts=1" in captured.out and "mutation-retries=0" in captured.out
    if report_format == "json":
        report = json.loads(output)
        verify_test_write_json_report(report, journal)
        assert report["state"] == "uncertain" and report["safe_findings"] == ["duplicate_identity"]
        assert report["stopped"] and not report["success"]
        assert not report["read_back_verified"] and not report["recovered_after_uncertain"]
    else:
        assert "state: uncertain" in output and "safe findings: duplicate_identity" in output
        assert "stopped: yes" in output and "success: no" in output
        assert f"journal hash: {journal.journal_content_hash}" in output
    public = captured.out + captured.err + output + (tmp_path / "journal.json").read_text("utf-8")
    assert _PRIVATE not in public and wire.target.calendar_id not in public
    for row in service.events:
        for field in ("id", "etag", "iCalUID", "summary", "description"):
            assert row[field] not in public
