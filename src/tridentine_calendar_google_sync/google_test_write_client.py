"""Narrow Test Calendar Google transport with no generic service escape hatch."""

from __future__ import annotations

import dis
import hmac
import json
import ssl
import sys
import weakref
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import date as Date
from functools import partial
from http.client import (
    BadStatusLine,
    HTTPException,
    HTTPResponse,
    IncompleteRead,
    LineTooLong,
    ResponseNotReady,
)
from types import CodeType, FunctionType, MethodType
from typing import Any, Protocol, TypeGuard, cast

from tridentine_calendar_google_sync.google_errors import (
    SafeGoogleError,
    safe_google_error_from_exception,
)
from tridentine_calendar_google_sync.test_write_target import (
    TestWriteTargetConfig,
    validate_test_write_target_config,
)

TEST_WRITE_MAX_RESULTS = 2500
TEST_WRITE_EVENT_FIELDS = (
    "id,iCalUID,summary,description,start(date,dateTime,timeZone),"
    "end(date,dateTime,timeZone),endTimeUnspecified,status,eventType,etag,sequence,"
    "recurrence,recurringEventId,originalStartTime(date,dateTime,timeZone),"
    "colorId,eventLabelId"
)
TEST_WRITE_LIST_FIELDS = (
    "summary,timeZone,accessRole,nextPageToken,items(" + TEST_WRITE_EVENT_FIELDS + ")"
)
IMPORT_BODY_FIELDS = frozenset({"iCalUID", "summary", "description", "start", "end", "eventType"})
PATCH_BODY_FIELDS = frozenset({"summary", "description", "start", "end"})


class TestWriteClientError(ValueError):
    """A content-free local request validation failure."""

    def __init__(self, code: str, public_message: str) -> None:
        self.code = code
        self.public_message = public_message
        super().__init__(public_message)


class TestCalendarWriteClient(Protocol):
    """The complete Phase 5A Google method allowlist."""

    def verify_bound_target(self, target_config: TestWriteTargetConfig) -> None:
        """Fail before API access unless the approved target matches this capability."""

    def list_events(
        self,
        *,
        page_token: str | None,
        ical_uid: str | None = None,
    ) -> Mapping[str, object]:
        """Execute one Test-only events.list page."""

    def get_event(
        self,
        *,
        event_id: str,
    ) -> Mapping[str, object]:
        """Execute one Test-only events.get request."""

    def import_event(
        self,
        *,
        body: Mapping[str, object],
    ) -> Mapping[str, object]:
        """Execute one Test-only events.import mutation."""

    def patch_event(
        self,
        *,
        event_id: str,
        body: Mapping[str, object],
        etag: str,
    ) -> Mapping[str, object]:
        """Execute one Test-only events.patch mutation with exact If-Match."""


_REFUSAL_STATUSES = (401, 403, 412, 429)
_DISPATCH: ContextVar[object | None] = ContextVar("test_write_dispatch", default=None)


@contextmanager
def _mutation_dispatch() -> Iterator[object]:
    """Bind a refusal to one runner dispatch without retaining the request."""
    key = object()
    token = _DISPATCH.set(key)
    try:
        yield key
    finally:
        _DISPATCH.reset(token)


class _MutationRefusal(SafeGoogleError):
    """A complete 403 or 429. A retry hint does not permit reconciliation."""

    def __init__(self, operation: str, status: int, reason: str, key: object | None) -> None:
        super().__init__(
            status=status,
            reason=reason,
            retryable=reason == "rate_limited",
            attempt=1,
            operation=operation,
        )
        self.dispatch_key = key


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Ambiguous error document")
    return fields


def _reject_json_constant(value: str) -> None:
    raise ValueError("Invalid JSON number")


def _forbidden_reason(content: bytes) -> str:
    """Only consistent, structured Calendar error reasons can refine a 403."""
    if type(content) is not bytes or len(content) > 64 * 1024:
        return "forbidden"
    try:
        document = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=_unique_fields,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, RecursionError):
        return "forbidden"
    error = document.get("error") if isinstance(document, dict) else None
    if not isinstance(error, dict) or type(error.get("code")) is not int or error["code"] != 403:
        return "forbidden"
    # Do not choose between competing SDK detail sources or trust free text.
    entries = error.get("errors")
    if "detail" in error or "details" in error or not isinstance(entries, list):
        return "forbidden"
    reasons = set()
    for entry in entries:
        reason = entry.get("reason") if isinstance(entry, dict) else None
        if not isinstance(reason, str) or not reason:
            return "forbidden"
        if reason in ("rateLimitExceeded", "userRateLimitExceeded"):
            reasons.add("rate_limited")
        elif reason == "quotaExceeded":
            reasons.add("quota_exceeded")
        elif reason in (
            "forbidden",
            "forbiddenForNonOrganizer",
            "conditionNotMet",
            "backendError",
            "internalError",
        ):
            return "forbidden"
    return reasons.pop() if len(reasons) == 1 else "forbidden"


class _UnusableMutationResponse(SafeGoogleError):
    """This mutation requires read-only reconciliation without another dispatch."""

    def __init__(self, operation: str, *, reason: str = "invalid_response") -> None:
        super().__init__(
            status=None, reason=reason, retryable=False, attempt=1, operation=operation
        )


class _InvalidMutationResponse(_UnusableMutationResponse):
    """The mutation's execute call returned a value that failed the shape check."""


class _MutationResponseDecodeError(_UnusableMutationResponse):
    """The SDK failed to decode this mutation's successful HTTP response body."""


class _MutationDeliveryUnknown(_UnusableMutationResponse):
    """This request started sending, but sending or response acquisition failed."""

    def __init__(self, operation: str) -> None:
        super().__init__(operation, reason="transport_error")


class _InterruptedSend(Exception):
    """Escape httplib2's retry handlers without exposing the original error."""


def _raised_during_body_processing(error: Exception, httplib2: Any) -> bool:
    """Require the pinned HTTP reader or decoder to have raised this exception here."""
    # Skip our catch site. A re-raised error has an older traceback tail.
    trace = error.__traceback__
    request = trace.tb_next if trace is not None else None
    request_code = getattr(httplib2.Http._conn_request, "__code__", None)
    if request is None or request.tb_frame.f_code is not request_code:
        return False
    body = request.tb_next
    if body is None:
        return False
    if type(error) is IncompleteRead:
        origin = body.tb_next
        return (
            body.tb_frame.f_code is getattr(HTTPResponse.read, "__code__", None)
            and origin is not None
            and origin.tb_next is None
            and any(
                origin.tb_frame.f_code
                is getattr(getattr(HTTPResponse, name, None), "__code__", None)
                for name in ("_safe_read", "_read_chunked")
            )
        )
    decoder = getattr(httplib2, "_decompressContent", None)
    return (
        type(error) is httplib2.FailedToDecompressContent
        and body.tb_frame.f_code is getattr(decoder, "__code__", None)
        and body.tb_next is None
    )


def _response_code(name: str) -> CodeType | None:
    return getattr(getattr(HTTPResponse, name, None), "__code__", None)


_RESPONSE_READ = _response_code("read")
_CHUNK_READ_PATH = tuple(
    _response_code(name) for name in ("read", "_read_chunked", "_get_chunk_left")
)
_CHUNK_SIZE = _response_code("_read_next_chunk_size")
_CHUNK_TRAILER = _response_code("_read_and_discard_trailer")


def _raised_by_chunk_parser(error: Exception, httplib2: Any, conn: Any) -> bool:
    """Match the current response's direct CPython chunk framing errors only."""
    if type(error) is not LineTooLong and type(error) is not HTTPException:
        return False
    ref = conn._chunk_response
    response = ref() if ref is not None else None
    if type(response) is not HTTPResponse or response.status != conn.body_status:
        return False

    caught = error.__traceback__
    request = caught.tb_next if caught is not None else None
    if (
        request is None
        or request.tb_frame.f_code is not getattr(httplib2.Http._conn_request, "__code__", None)
        or request.tb_frame.f_locals.get("conn") is not conn
        or request.tb_frame.f_locals.get("response") is not response
    ):
        return False
    trace = request.tb_next
    for code in _CHUNK_READ_PATH:
        if trace is None or trace.tb_frame.f_code is not code:
            return False
        if trace.tb_frame.f_locals.get("self") is not response:
            return False
        trace = trace.tb_next
    if (
        trace is None
        or trace.tb_next is not None
        or trace.tb_frame.f_locals.get("self") is not response
    ):
        return False
    parser = trace.tb_frame.f_code
    if parser is not _CHUNK_TRAILER and not (parser is _CHUNK_SIZE and type(error) is LineTooLong):
        return False

    # A native readline can propagate the same exception without a Python frame.
    # Require an explicit raise here, never a call site or a bare re-raise.
    return any(
        op.offset == trace.tb_lasti and op.opname == "RAISE_VARARGS" and op.arg == 1
        for op in dis.get_instructions(parser)
    )


def _interrupted_refusal_read(error: Exception, httplib2: Any, conn: Any) -> bool:
    """Check the live read of this connection's incomplete refusal."""
    return conn.body_status in _REFUSAL_STATUSES and _interrupted_response_read(
        error, httplib2, conn, conn._refusal_response, allow_prior=True
    )


def _interrupted_response_read(
    error: Exception,
    httplib2: Any,
    conn: Any,
    ref: weakref.ReferenceType[HTTPResponse] | None,
    *,
    allow_prior: bool,
) -> bool:
    """Require a direct read of the exact response returned on this connection."""
    response = ref() if ref is not None else None
    if type(response) is not HTTPResponse or response.status != conn.body_status:
        return False

    caught = error.__traceback__
    request = caught.tb_next if caught is not None else None
    if (
        request is None
        or request.tb_frame.f_code is not getattr(httplib2.Http._conn_request, "__code__", None)
        or request.tb_frame.f_locals.get("conn") is not conn
        or request.tb_frame.f_locals.get("response") is not response
    ):
        return False
    read = request.tb_next
    if (
        read is None
        or read.tb_frame.f_back is not request.tb_frame
        or read.tb_frame.f_code is not _RESPONSE_READ
        or read.tb_frame.f_locals.get("self") is not response
    ):
        return False

    # A stream may delegate to a different response. Follow only current calls:
    # reusing an exception appends its old traceback beyond this call chain.
    frame = read.tb_frame
    trace = read.tb_next
    while trace is not None and trace.tb_frame.f_back is frame:
        frame = trace.tb_frame
        if frame.f_code is _RESPONSE_READ and frame.f_locals.get("self") is not response:
            return False
        trace = trace.tb_next
    # A current refusal still stops on a reused error. Never grant a new
    # recovery read on the strength of an exception with an older traceback.
    return allow_prior or trace is None


def _current_body_failure(
    error: Exception, http: Any, conn: Any, method: str, httplib2: Any
) -> bool:
    """Apply a stricter origin check only when granting priority over close()."""
    source = conn._body_source
    caught = error.__traceback__
    request = caught.tb_next if caught is not None else None
    if (
        type(source) is not HTTPResponse
        or source.status != conn.body_status
        or _response_code("read") is not _RESPONSE_READ
        or "read" in vars(source)
        or caught is None
        or request is None
        or request.tb_frame.f_back is not caught.tb_frame
        or request.tb_frame.f_code is not getattr(httplib2.Http._conn_request, "__code__", None)
    ):
        return False
    call = request.tb_frame.f_locals
    if call.get("self") is not http or call.get("conn") is not conn or call.get("method") != method:
        return False
    body = request.tb_next
    if body is None or body.tb_frame.f_back is not request.tb_frame:
        return False
    if type(error) is httplib2.FailedToDecompressContent:
        # httplib2 has replaced the wire response with its Response by this point.
        # Check the decoder's actual input, not its cleared partial output.
        response = call.get("response")
        decoder = body.tb_frame.f_locals
        return (
            response is not None
            and type(response) is httplib2.Response
            and response.status == source.status
            and getattr(error, "response", None) is response
            and decoder.get("response") is response
            and type(call.get("content")) is bytes
            and decoder.get("new_content") is call.get("content")
        )
    if call.get("response") is not source or body.tb_frame.f_locals.get("self") is not source:
        return False
    if type(error) is IncompleteRead:
        origin = body.tb_next
        return (
            origin is not None
            and origin.tb_frame.f_back is body.tb_frame
            and origin.tb_frame.f_locals.get("self") is source
        )
    return True


class _MappingEvidence:
    """One dedicated transport, from completed wire reply through SDK processing."""

    reply: tuple[Any, bytes, int] | None = None
    candidate: object | None = None
    returned = False
    list_returned = False
    decode_error: UnicodeDecodeError | None = None

    def matches(self, response: Any, content: bytes) -> bool:
        # Consume the binding before calling the processor. A second call
        # invalidates the first result even if the second processor raises.
        reply, self.reply = self.reply, None
        self.candidate = None
        return (
            reply is not None
            and response is reply[0]
            and content is reply[1]
            and type(response.status) is int
            and response.status == reply[2]
        )

    def confirm(self, value: object) -> None:
        # An identical list protects classification only. Never inspect its contents.
        self.list_returned = type(value) is list and value is self.candidate
        # Only inspect a plain JSON dict. Leave custom mappings and their
        # potentially stateful iterators to the existing shape check.
        self.returned = (
            type(value) is dict
            and value is self.candidate
            and all(type(key) is str for key in value)
        )


@contextmanager
def _mutation_http(request: Any, method: str) -> Iterator[Any]:
    """Own one Calendar transport. The shared read and refresh transport stays intact."""
    started = False
    claimed = False
    rejection: int | None = None
    refusal_reason = "forbidden"
    operation = "events.import" if method == "POST" else "events.patch"
    owned = None
    mapping = _MappingEvidence()
    incomplete_refusal = False
    interrupted = False
    pending: TestWriteClientError | _MutationDeliveryUnknown | None = None
    try:
        import google_auth_httplib2  # type: ignore[import-untyped]
        import httplib2  # type: ignore[import-untyped]
        from googleapiclient.http import HttpRequest  # type: ignore[import-untyped]

        shared = request.http
        if (
            type(request) is not HttpRequest
            or getattr(request.execute, "__func__", None) is not HttpRequest.execute
            or request.resumable is not None
            or request.method != method
            or not request.uri.startswith("https://")
            or type(shared) is not google_auth_httplib2.AuthorizedHttp
            or type(shared.http) is not httplib2.Http
            or shared.http.disable_ssl_certificate_validation
        ):
            raise ValueError("Unsupported Test mutation transport")

        # The latch belongs to the operation, even if a different connection is
        # constructed. Multiple send() calls can belong to one HTTP request.
        lost = _InterruptedSend()
        # Only a verified body failure on this dispatch can outrank a close error.
        body_lost = _InterruptedSend()
        no_recovery = _InterruptedSend()

        class Connection(httplib2.HTTPSConnectionWithTimeout):  # type: ignore[misc]
            body_status: int | None = None
            _claimed_here = False
            _body_source: HTTPResponse | None = None

            def request(self, verb: str, *args: Any, **kwargs: Any) -> None:
                nonlocal claimed
                if claimed or verb != method:
                    raise lost
                claimed = True
                self._claimed_here = True
                try:
                    super().request(verb, *args, **kwargs)
                except (OSError, HTTPException):
                    raise lost from None

            def send(self, data: Any) -> None:
                nonlocal started
                started = True
                super().send(data)

            _receiving: HTTPResponse | None = None
            _refusal_response: weakref.ReferenceType[HTTPResponse] | None = None
            _success_response: weakref.ReferenceType[HTTPResponse] | None = None
            _chunk_response: weakref.ReferenceType[HTTPResponse] | None = None

            def response_class(self, *args: Any, **kwargs: Any) -> HTTPResponse:
                # Preserve the exact response type needed by the body failure checks.
                response: HTTPResponse = super().response_class(*args, **kwargs)
                self._receiving = response if type(response) is HTTPResponse else None
                return response

            def getresponse(self) -> Any:
                nonlocal incomplete_refusal
                try:
                    response = super().getresponse()
                except (OSError, HTTPException) as exc:
                    # CPython can set the status before version and header checks.
                    status = self._receiving.status if self._receiving is not None else None
                    if status in _REFUSAL_STATUSES:
                        marker = no_recovery
                    elif not isinstance(status, int) or 200 <= status < 300:
                        marker = lost
                    elif isinstance(
                        exc, (BadStatusLine, ResponseNotReady, ConnectionError, TimeoutError)
                    ):
                        # Preserve the existing recovery boundary for other partial statuses.
                        marker = lost
                    else:
                        marker = no_recovery
                else:
                    self.body_status = response.status if type(response) is HTTPResponse else None
                    if type(response) is HTTPResponse and response.status in _REFUSAL_STATUSES:
                        self._refusal_response = weakref.ref(response)
                    if (
                        self.body_status is not None
                        and 200 <= self.body_status < 300
                        and self.body_status != 204
                    ):
                        self._success_response = weakref.ref(response)
                        # The decoder sees a new Response, and the original may already
                        # be detached from the connection. Keep it only until this
                        # _conn_request exits, including on an interrupt.
                        if (
                            self._claimed_here
                            and started
                            and response is self._receiving
                            and _response_code("read") is _RESPONSE_READ
                            and "read" not in vars(response)
                        ):
                            self._body_source = response
                    if type(response) is HTTPResponse and response.chunked:
                        self._chunk_response = weakref.ref(response)
                    return response
                finally:
                    # A status can be available even when header parsing never returns.
                    if (
                        self.body_status is None
                        and self._receiving is not None
                        and self._receiving.status in _REFUSAL_STATUSES
                        and claimed
                        and started
                        and method in ("POST", "PATCH")
                    ):
                        incomplete_refusal = True
                    self._receiving = None
                # Leave the handler first so neither marker retains the parser exception.
                raise marker

        class MutationHttp(httplib2.Http):  # type: ignore[misc]
            def _conn_request(
                self, conn: Any, request_uri: str, verb: str, body: Any, headers: Any
            ) -> tuple[Any, bytes]:
                nonlocal rejection, refusal_reason, incomplete_refusal
                try:
                    response, content = super()._conn_request(
                        conn, request_uri, verb, body, headers
                    )
                # RemoteDisconnected is also an HTTPException. A failure inside
                # read() includes fp.close(), even after the response clears fp.
                except (ConnectionError, TimeoutError) as exc:
                    if not (
                        type(conn) is Connection
                        and claimed
                        and started
                        and verb == method
                        and verb in ("POST", "PATCH")
                        and _interrupted_refusal_read(exc, httplib2, conn)
                    ):
                        raise
                    incomplete_refusal = True
                    marker = no_recovery
                except Exception as exc:
                    if not (
                        type(conn) is Connection
                        and claimed
                        and started
                        and verb == method
                        and verb in ("POST", "PATCH")
                        and conn.body_status is not None
                    ):
                        raise
                    if conn.body_status in _REFUSAL_STATUSES:
                        # Preserve the original classification if cleanup also fails.
                        incomplete_refusal = _interrupted_refusal_read(exc, httplib2, conn) or (
                            type(exc) is httplib2.FailedToDecompressContent
                            and _raised_during_body_processing(exc, httplib2)
                        )
                        raise
                    if not 200 <= conn.body_status < 300 or conn.body_status == 204:
                        raise
                    if type(exc) is OSError or type(exc) is ssl.SSLEOFError:
                        if not _interrupted_response_read(
                            exc, httplib2, conn, conn._success_response, allow_prior=False
                        ):
                            raise
                    elif not isinstance(exc, (HTTPException, httplib2.FailedToDecompressContent)):
                        raise
                    elif _raised_during_body_processing(exc, httplib2):
                        if _current_body_failure(exc, self, conn, method, httplib2):
                            raise body_lost from None
                        raise lost from None
                    elif not _raised_by_chunk_parser(exc, httplib2, conn):
                        raise
                    marker = (
                        body_lost
                        if _current_body_failure(exc, self, conn, method, httplib2)
                        else lost
                    )
                else:
                    # The body has been read and decompressed. Challenge parsing and
                    # SDK callbacks/error decoding can still fail or change the status.
                    if (
                        type(conn) is Connection
                        and claimed
                        and started
                        and verb == method
                        and verb in ("POST", "PATCH")
                        and conn.body_status == response.status
                        and response.status in _REFUSAL_STATUSES
                    ):
                        rejection = response.status
                        if rejection == 403:
                            refusal_reason = _forbidden_reason(content)
                        elif rejection == 429:
                            refusal_reason = "rate_limited"
                    if (
                        type(conn) is Connection
                        and conn._claimed_here
                        and claimed
                        and started
                        and verb == method
                        and verb in ("POST", "PATCH")
                        and type(response) is httplib2.Response
                        and type(content) is bytes
                        and type(conn.body_status) is int
                        and 200 <= conn.body_status < 300
                        and response.status == conn.body_status
                    ):
                        # Successful return from _conn_request includes decompression.
                        # JsonModel also returns a dict for a completed 204.
                        mapping.reply = response, content, conn.body_status
                    return response, content
                finally:
                    if type(conn) is Connection:
                        conn._refusal_response = None
                        conn._success_response = None
                        conn._body_source = None
                        conn._chunk_response = None
                # Leave the read exception behind before raising the per-request marker.
                raise marker

        source = shared.http
        owned = MutationHttp(
            timeout=source.timeout,
            proxy_info=source.proxy_info,
            ca_certs=source.ca_certs,
            tls_minimum_version=source.tls_minimum_version,
            tls_maximum_version=source.tls_maximum_version,
        )
        owned.limit_kwargs = source.limit_kwargs.copy()
        owned.certificates.credentials = source.certificates.credentials.copy()
        owned.follow_redirects = False
        # No cache, HTTP challenge credentials or reusable connections are inherited.
        authorized = google_auth_httplib2.AuthorizedHttp(
            shared.credentials, http=owned, max_refresh_attempts=0
        )
        # before_request can still refresh via the original auth request, even
        # when the refresh itself uses POST. Only the Calendar call is guarded.
        authorized._request = shared._request
        authorized._mapping_evidence = mapping
        authorized.request = partial(authorized.request, connection_type=Connection)
        try:
            yield authorized
        except (_MutationDeliveryUnknown, _MutationRefusal) as exc:
            # A marker re-raised by a callback belongs to a different execution.
            raise safe_google_error_from_exception(exc, attempt=1, operation=operation) from None
        except _InterruptedSend as exc:
            if exc is no_recovery and started:
                raise SafeGoogleError(
                    status=None, reason="unknown", retryable=False, attempt=1, operation=operation
                ) from None
            if exc is body_lost and started:
                pending = _MutationDeliveryUnknown(operation)
                raise pending from None
            if exc is not lost or not started:
                raise
            raise _MutationDeliveryUnknown(operation) from None
    except Exception as exc:
        if not started:
            pending = TestWriteClientError(
                "test_write_guard_failed", "Test mutation could not be sent safely"
            )
            raise pending from None
        if rejection is None:
            # An exception replayed by a callback cannot establish a wire refusal.
            try:
                safe = safe_google_error_from_exception(exc, attempt=1, operation=operation)
            except BaseException as failure:
                # An interrupt here bypasses the sibling handler below.
                interrupted = not isinstance(failure, Exception)
                raise
            if safe.status not in (401, 412) and not (
                safe.status is None and safe.reason in ("unauthorized", "etag_conflict")
            ):
                raise
            raise SafeGoogleError(
                status=None, reason="unknown", retryable=False, attempt=1, operation=operation
            ) from None
    except BaseException:
        # Ordinary exceptions were handled above. Propagate this interrupt unchanged.
        interrupted = True
        raise
    finally:
        # Never infer a pending failure from the caller's exception handler.
        preserve = pending is not None and sys.exception() is pending
        pending = None
        preserve_decode = (
            mapping.decode_error is not None and sys.exception() is mapping.decode_error
        )
        mapping.decode_error = None
        mapping.reply = mapping.candidate = None
        if owned is not None:
            try:
                owned.close()
            except OSError:
                pass
            except Exception:
                if (
                    rejection is None
                    and not incomplete_refusal
                    and not interrupted
                    and not preserve
                    and not preserve_decode
                    and not mapping.returned
                    and not mapping.list_returned
                ):
                    raise

    # A callback can turn an SDK error into an apparent normal return.
    if rejection in (403, 429):
        raise _MutationRefusal(operation, rejection, refusal_reason, _DISPATCH.get())
    if rejection is not None:
        raise SafeGoogleError(
            status=rejection,
            reason="unauthorized" if rejection == 401 else "etag_conflict",
            retryable=False,
            attempt=1,
            operation=operation,
        )


def _sdk_json_decoder(request: Any) -> CodeType | None:
    """Recognize the SDK's standard JSON response path without eager Google imports."""
    try:
        from googleapiclient.http import HttpRequest
        from googleapiclient.model import JsonModel  # type: ignore[import-untyped]
    except ImportError:
        return None

    if type(request) is not HttpRequest:
        return None
    process = getattr(request, "postproc", None)
    decoder = getattr(JsonModel.deserialize, "__code__", None)
    if (
        getattr(process, "__func__", None) is JsonModel.response
        and type(getattr(process, "__self__", None)) is JsonModel
        and isinstance(decoder, CodeType)
    ):
        return decoder
    return None


def _standard_list_processor(process: Any, decoder: CodeType | None) -> bool:
    """Require the SDK's original JSON methods, including the decoder used on this call."""
    if type(process) is not MethodType or decoder is None:
        return False
    model = process.__self__
    methods = vars(type(model))
    deserialize = methods.get("deserialize")
    sdk = sys.modules.get("googleapiclient.model")
    return (
        sdk is not None
        and type(model) is vars(sdk).get("JsonModel")
        and "deserialize" not in vars(model)
        and type(deserialize) is FunctionType
        and deserialize.__globals__ is vars(sdk)
        and deserialize.__code__ is decoder
        and decoder.co_qualname == "JsonModel.deserialize"
        and type(process.__func__) is FunctionType
        and process.__func__.__globals__ is vars(sdk)
        and process.__func__.__code__.co_qualname == "BaseModel.response"
    )


def _execute_mutation(request: Any, method: str) -> tuple[object, bool]:
    """Return the SDK value and whether this request's successful body failed UTF-8 decoding."""
    decoder = _sdk_json_decoder(request)
    observed: UnicodeDecodeError | None = None
    bound_decode = False
    mapping: _MappingEvidence | None = None
    process_calls = 0

    # SDK callbacks also run for HTTP errors. Bind the evidence to the original
    # JSON processor, its actual failing function, and the exception leaving execute.
    def process_response(response: Any, content: bytes) -> object:
        nonlocal observed, bound_decode, process_calls
        process_calls += 1
        bound_decode = False
        current = mapping is not None and mapping.matches(response, content)
        list_source = (
            current
            and response.status != 204
            and process_calls == 1
            and request.postproc is processor_ref()
            and _standard_list_processor(process, decoder)
        )
        try:
            value = process(response, content)
        except UnicodeDecodeError as exc:
            # A re-raised exception retains its old traceback. Require the direct
            # response -> deserialize call for this invocation, with no older tail.
            trace = exc.__traceback__
            caller = trace.tb_next if trace is not None else None
            origin = caller.tb_next if caller is not None else None
            if (
                200 <= response.status < 300
                and response.status != 204
                and type(content) is bytes
                and exc.encoding == "utf-8"
                and exc.object == content
                and caller is not None
                and caller.tb_frame.f_code is process.__func__.__code__
                and origin is not None
                and origin.tb_frame.f_code is decoder
                and origin.tb_next is None
            ):
                observed = exc
                # Keep the normal-close rule. Only the current wire reply can
                # additionally protect this failure during transport cleanup.
                bound_decode = (
                    current
                    and type(process) is MethodType
                    and "deserialize" not in vars(process.__self__)
                )
            raise
        if (
            current
            and mapping is not None
            and type(value) is dict
            and type(process) is MethodType
            and "deserialize" not in vars(process.__self__)
        ):
            mapping.candidate = value
        elif (
            type(value) is list
            and list_source
            and mapping is not None
            and process_calls == 1
            and _standard_list_processor(process, decoder)
        ):
            # Reentrant or repeated processing invalidates the first candidate.
            mapping.candidate = value
        return value

    if decoder is not None:
        process = request.postproc
        processor_ref = weakref.ref(process_response)
    try:
        if decoder is not None:
            request.postproc = process_response
        with _mutation_http(request, method) as http:
            if decoder is not None:
                mapping = getattr(http, "_mapping_evidence", None)
            try:
                value = request.execute(http=http, num_retries=0)
                if mapping is not None and request.postproc is process_response:
                    mapping.confirm(value)
                return value, False
            except UnicodeDecodeError as exc:
                if (
                    bound_decode
                    and exc is observed
                    and mapping is not None
                    and request.postproc is process_response
                ):
                    mapping.decode_error = exc
                raise
            finally:
                value = None
    except UnicodeDecodeError as exc:
        if exc is not observed:
            raise
        return None, True
    finally:
        observed = None
        if decoder is not None:
            request.postproc = process


def _construction_failure(exc: Exception) -> TestWriteClientError:
    if isinstance(exc, TestWriteClientError):
        return TestWriteClientError(exc.code, exc.public_message)
    return TestWriteClientError("test_write_guard_failed", "Test mutation could not be constructed")


def _send_mutation(request: Any, method: str) -> Mapping[str, object]:
    operation = "events.import" if method == "POST" else "events.patch"
    failure: TestWriteClientError | SafeGoogleError
    try:
        response, decode_failed = _execute_mutation(request, method)
        if _is_response_mapping(response):
            return response
    except TestWriteClientError as exc:
        failure = TestWriteClientError(exc.code, exc.public_message)
    except _MutationDeliveryUnknown:
        failure = _MutationDeliveryUnknown(operation)
    except _MutationRefusal as exc:
        assert exc.status is not None
        failure = _MutationRefusal(operation, exc.status, exc.reason, exc.dispatch_key)
    except Exception as exc:
        failure = safe_google_error_from_exception(exc, attempt=1, operation=operation)
    else:
        if decode_failed:
            raise _MutationResponseDecodeError(operation)
        raise _InvalidMutationResponse(operation)
    # A fresh exception raised outside the handler keeps the classification but
    # drops the transport chain, even when an internal raise used "from None".
    raise failure


def _is_response_mapping(response: object) -> TypeGuard[Mapping[str, object]]:
    return isinstance(response, Mapping) and all(isinstance(key, str) for key in response)


def _validated_mapping(response: object, *, operation: str) -> Mapping[str, object]:
    if not _is_response_mapping(response):
        raise SafeGoogleError(
            status=None,
            reason="invalid_response",
            retryable=False,
            attempt=1,
            operation=operation,
        )
    return response


def _validated_all_day_boundary(value: object, *, name: str) -> Date:
    if not isinstance(value, Mapping) or set(value) != {"date"}:
        raise TestWriteClientError(
            "invalid_test_write_payload",
            "Test write payload is invalid",
        )
    raw_date = value.get("date")
    if not isinstance(raw_date, str):
        raise TestWriteClientError(
            "invalid_test_write_payload",
            "Test write payload is invalid",
        )
    try:
        return Date.fromisoformat(raw_date)
    except ValueError:
        raise TestWriteClientError(
            "invalid_test_write_payload",
            f"Test write {name} boundary is invalid",
        ) from None


def validate_import_body(body: Mapping[str, object]) -> None:
    """Require the exact Source-managed all-day import payload."""

    if set(body) != IMPORT_BODY_FIELDS:
        raise TestWriteClientError(
            "invalid_import_payload",
            "Test import payload is not allowlisted",
        )
    if body.get("eventType") != "default":
        raise TestWriteClientError(
            "invalid_import_event_type",
            "Test import requires a default event",
        )
    if (
        not isinstance(body.get("iCalUID"), str)
        or not body.get("iCalUID")
        or not isinstance(body.get("summary"), str)
        or not isinstance(body.get("description"), str)
    ):
        raise TestWriteClientError(
            "invalid_import_payload",
            "Test import payload is invalid",
        )
    start = _validated_all_day_boundary(body.get("start"), name="start")
    end = _validated_all_day_boundary(body.get("end"), name="end")
    if end <= start:
        raise TestWriteClientError(
            "invalid_import_date_span",
            "Test import date span is invalid",
        )


def validate_patch_body(body: Mapping[str, object]) -> None:
    """Require changed Source fields only and an atomic all-day date pair."""

    keys = set(body)
    if not keys or not keys <= PATCH_BODY_FIELDS:
        raise TestWriteClientError(
            "invalid_patch_payload",
            "Test patch payload is not allowlisted",
        )
    for field in ("summary", "description"):
        if field in body and not isinstance(body[field], str):
            raise TestWriteClientError(
                "invalid_patch_payload",
                "Test patch payload is invalid",
            )
    has_start = "start" in body
    has_end = "end" in body
    if has_start is not has_end:
        raise TestWriteClientError(
            "incomplete_patch_date_pair",
            "Test patch date boundaries must be changed atomically",
        )
    if has_start:
        start = _validated_all_day_boundary(body["start"], name="start")
        end = _validated_all_day_boundary(body["end"], name="end")
        if end <= start:
            raise TestWriteClientError(
                "invalid_patch_date_span",
                "Test patch date span is invalid",
            )


class GoogleTestCalendarWriteClient:
    """Adapter exposing only list, get, import, and patch operations."""

    __slots__ = ("__service", "__target_config")

    def __init__(self, service: object, *, target_config: TestWriteTargetConfig) -> None:
        validate_test_write_target_config(target_config)
        self.__service = service
        self.__target_config = target_config.model_copy(deep=True)

    def __repr__(self) -> str:
        return "GoogleTestCalendarWriteClient(test_only=True, production_locked=True)"

    def verify_bound_target(self, target_config: TestWriteTargetConfig) -> None:
        validate_test_write_target_config(target_config)
        bound = self.__target_config
        if not (
            hmac.compare_digest(
                target_config.calendar_id.encode("utf-8", errors="strict"),
                bound.calendar_id.encode("utf-8", errors="strict"),
            )
            and hmac.compare_digest(
                target_config.expected_target_fingerprint,
                bound.expected_target_fingerprint,
            )
            and hmac.compare_digest(
                target_config.expected_summary.encode("utf-8", errors="strict"),
                bound.expected_summary.encode("utf-8", errors="strict"),
            )
            and target_config.target_environment == bound.target_environment
            and target_config.target_label == bound.target_label
            and target_config.target_purpose == bound.target_purpose
            and target_config.expected_access_role == bound.expected_access_role
            and target_config.expected_time_zone == bound.expected_time_zone
        ):
            raise TestWriteClientError(
                "test_write_target_binding_mismatch",
                "Test write client target binding did not match",
            )

    def __validated_bound_calendar_id(self) -> str:
        validate_test_write_target_config(self.__target_config)
        return self.__target_config.calendar_id

    def list_events(
        self,
        *,
        page_token: str | None,
        ical_uid: str | None = None,
    ) -> Mapping[str, object]:
        calendar_id = self.__validated_bound_calendar_id()
        if ical_uid == "":
            raise TestWriteClientError("invalid_ical_uid", "iCalendar identity is invalid")
        try:
            service = cast(Any, self.__service)
            parameters: dict[str, object] = {
                "calendarId": calendar_id,
                "maxResults": TEST_WRITE_MAX_RESULTS,
                "singleEvents": False,
                "showDeleted": True,
                "fields": TEST_WRITE_LIST_FIELDS,
            }
            if ical_uid is not None:
                parameters["iCalUID"] = ical_uid
            if page_token is not None:
                parameters["pageToken"] = page_token
            response = service.events().list(**parameters).execute(num_retries=0)
            return _validated_mapping(response, operation="events.list")
        except (SafeGoogleError, TestWriteClientError):
            raise
        except Exception as exc:
            raise safe_google_error_from_exception(
                exc,
                attempt=1,
                operation="events.list",
            ) from None

    def get_event(
        self,
        *,
        event_id: str,
    ) -> Mapping[str, object]:
        calendar_id = self.__validated_bound_calendar_id()
        if not event_id:
            raise TestWriteClientError("invalid_event_identity", "Google event identity is invalid")
        try:
            service = cast(Any, self.__service)
            response = (
                service.events()
                .get(
                    calendarId=calendar_id,
                    eventId=event_id,
                    fields=TEST_WRITE_EVENT_FIELDS,
                )
                .execute(num_retries=0)
            )
            return _validated_mapping(response, operation="events.get")
        except (SafeGoogleError, TestWriteClientError):
            raise
        except Exception as exc:
            raise safe_google_error_from_exception(
                exc,
                attempt=1,
                operation="events.get",
            ) from None

    def import_event(
        self,
        *,
        body: Mapping[str, object],
    ) -> Mapping[str, object]:
        calendar_id = self.__validated_bound_calendar_id()
        validate_import_body(body)
        try:
            service = cast(Any, self.__service)
            request = service.events().import_(
                calendarId=calendar_id,
                body=dict(body),
                fields=TEST_WRITE_EVENT_FIELDS,
            )
        except Exception as exc:
            failure = _construction_failure(exc)
        else:
            return _send_mutation(request, "POST")
        raise failure

    def patch_event(
        self,
        *,
        event_id: str,
        body: Mapping[str, object],
        etag: str,
    ) -> Mapping[str, object]:
        calendar_id = self.__validated_bound_calendar_id()
        if not event_id:
            raise TestWriteClientError("invalid_event_identity", "Google event identity is invalid")
        if not etag or etag == "*" or "\r" in etag or "\n" in etag:
            raise TestWriteClientError(
                "invalid_if_match",
                "An exact non-wildcard ETag is required",
            )
        validate_patch_body(body)
        try:
            service = cast(Any, self.__service)
            request = service.events().patch(
                calendarId=calendar_id,
                eventId=event_id,
                body=dict(body),
                sendUpdates="none",
                fields=TEST_WRITE_EVENT_FIELDS,
            )
            headers = getattr(request, "headers", None)
            if not isinstance(headers, dict):
                raise TestWriteClientError(
                    "request_headers_unavailable",
                    "Conditional Test patch could not be constructed",
                )
            headers["If-Match"] = etag
        except Exception as exc:
            failure = _construction_failure(exc)
        else:
            return _send_mutation(request, "PATCH")
        raise failure


def build_test_calendar_write_client(
    credentials: object,
    *,
    target_config: TestWriteTargetConfig,
    build_service: Any | None = None,
) -> TestCalendarWriteClient:
    """Validate the Test target before constructing an internal Google service."""

    validate_test_write_target_config(target_config)
    try:
        if build_service is None:
            from googleapiclient.discovery import build  # type: ignore[import-untyped]

            resolved_build = build
        else:
            resolved_build = build_service
        service = resolved_build(
            "calendar",
            "v3",
            credentials=credentials,
            cache_discovery=False,
        )
        return GoogleTestCalendarWriteClient(service, target_config=target_config)
    except Exception as exc:
        raise safe_google_error_from_exception(
            exc,
            attempt=1,
            operation="client.build",
        ) from None


__all__ = [
    "IMPORT_BODY_FIELDS",
    "PATCH_BODY_FIELDS",
    "TEST_WRITE_EVENT_FIELDS",
    "TEST_WRITE_LIST_FIELDS",
    "TEST_WRITE_MAX_RESULTS",
    "GoogleTestCalendarWriteClient",
    "TestCalendarWriteClient",
    "TestWriteClientError",
    "build_test_calendar_write_client",
    "validate_import_body",
    "validate_patch_body",
]
