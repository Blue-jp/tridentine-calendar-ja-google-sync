"""Count synthetic wire requests independently of runner and SDK attempts."""

from __future__ import annotations

import io
import json
from collections import Counter
from http.client import HTTPConnection, ResponseNotReady
from urllib.parse import parse_qs, urlsplit

import pytest
from phase5a1_helpers import prewrite_page
from test_test_write_transport_phase5a import _budget_inputs

from tridentine_calendar_google_sync.google_optional import load_google_optional_bindings
from tridentine_calendar_google_sync.google_test_write_client import (
    GoogleTestCalendarWriteClient,
    build_test_calendar_write_client,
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
            return io.BytesIO(_reply())
        if method == "GET":
            self.wire.reads += 1
            return io.BytesIO(self.wire.read(path))
        assert method == self.wire.method and body
        assert headers.get(b"accept-encoding") == b"gzip, deflate"
        if method == "PATCH":
            assert headers[b"if-match"].decode() == self.wire.spec.operation.expected_etag
            assert parse_qs(urlsplit(path).query)["sendUpdates"] == ["none"]
            assert set(json.loads(body)) == {"description"}
        self.wire.completed += 1
        return io.BytesIO(self.wire.mutate())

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
                return b"not a status line\r\n"
            if case == "not-ready":
                raise ResponseNotReady()
            if case == "reset":
                raise ConnectionResetError()
            if case == "timeout":
                raise TimeoutError()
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
        if case == "cut":
            return _reply(data=_PRIVATE.encode(), missing=1)
        if case == "gzip":
            return _reply(headers="Content-Encoding: gzip\r\n", data=b"\xff\xff")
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


def _setup(tmp_path, monkeypatch, update, case):
    import httplib2
    from google.auth.credentials import AnonymousCredentials
    from googleapiclient.http import HttpRequest

    wire = _Wire(_budget_inputs(tmp_path, update=update), update, case)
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
            request("https://auth.invalid/refresh", method="POST", body=b"synthetic")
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
        return dispatch(client, **kwargs)

    def count_created(req, *args, **kw):
        create(req, *args, **kw)
        wire.requests.append((req, req.postproc))
        if req.method == wire.method:
            wire.counts["create"] += 1
            if wire.case == "unsafe":
                req.http = object()
            if wire.case == "build-failed":
                raise TimeoutError(_PRIVATE)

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
                return execute(req, *args, **kw)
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
        ("cut", "unknown"),
        ("gzip", "unknown"),
    ],
)
def test_rejection_or_unclassified_body_error(tmp_path, monkeypatch, update, case, code):
    wire = _setup(tmp_path, monkeypatch, update, case)
    result = wire.execute()
    wire.check(result)
    assert result.safe_findings == (code,)
    assert result.state.value == ("etag_conflict" if code == "etag_conflict" else "failed")
    assert not result.read_back_verified and not result.recovered_after_uncertain
    assert wire.final_get == 0
    assert result.api_call_count == (9 if case == "budget-401" else 2 + int(update))
    _evidence(tmp_path, result)


@pytest.mark.parametrize("case", ["one-slot", "refresh-failed", "unsafe", "build-failed"])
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
    _evidence(tmp_path, result)


@pytest.mark.parametrize("case", ["duplicate", "no-id"])
def test_add_terminal_contracts(tmp_path, monkeypatch, case):
    wire = _setup(tmp_path, monkeypatch, False, case)
    result = wire.execute()
    wire.check(result)
    assert result.state.value == "failed"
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


@pytest.mark.parametrize(
    "case", ["normal", "401-ok", "eof-ok", "insufficient", "lookup-failed", "no-id"]
)
def test_cli_persists_the_wire_outcome(tmp_path, monkeypatch, capsys, case):
    from conftest import write_profile_directory
    from test_cli_phase5c0 import (
        bootstrap_inputs,
        write_test_bootstrap_add_plan,
        write_test_bootstrap_add_run_spec,
        write_test_calendar_prewrite_snapshot,
        write_test_target_config,
    )

    from tridentine_calendar_google_sync import cli

    wire = _setup(tmp_path, monkeypatch, False, case)
    bundle, spec, confirmation = bootstrap_inputs(tmp_path)
    profiles = write_profile_directory(bundle.profile, tmp_path / "profiles")
    plan = write_test_bootstrap_add_plan(bundle.plan, tmp_path / "plan.json")
    run_spec = write_test_bootstrap_add_run_spec(spec, tmp_path / "spec.json")
    snapshot = write_test_calendar_prewrite_snapshot(
        bundle.prewrite_snapshot, tmp_path / "prewrite.json"
    )
    target = write_test_target_config(bundle.target, tmp_path / "target.toml")
    journal_path = tmp_path / "journal.json"
    report_path = tmp_path / "report.json"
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
            "json",
        ]
    )
    journal = load_test_write_journal(journal_path)
    report = json.loads(report_path.read_bytes())
    verify_test_write_json_report(report, journal)
    success = case in {"normal", "eof-ok"}
    assert code == (cli.EXIT_VALID if success else cli.EXIT_FATAL_GUARD)
    assert wire.started == wire.completed == report["mutation_attempt_count"] == 1
    assert wire.auth == report["mutation_retry_count"] == 0
    assert report["success"] is success
    assert report["recovered_after_uncertain"] is (case == "eof-ok")
    assert report["schema_version"] == ("2.0" if case == "no-id" else "1.0")
    captured = capsys.readouterr()
    assert f"state={report['state']}" in captured.out
    assert f"API-calls={wire.reads + 1}" in captured.out
    assert "mutation-attempts=1" in captured.out and "mutation-retries=0" in captured.out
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
