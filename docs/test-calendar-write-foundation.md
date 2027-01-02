# Test Calendar write transport foundation

## Scope and authority boundary

Phase 5A adds code for a future, explicitly approved write to one dedicated Test Calendar. Development and CI remain mock-only: they do not start OAuth, open a browser, create a token, call Google Calendar, or change an event.

The Test write token is separate from the Production owned-events read-only token. It accepts exactly one scope:

`https://www.googleapis.com/auth/calendar.events.owned`

That scope can delete events at Google's authorization layer, but this project exposes no delete model, payload, adapter method, command, or executor. Broad Calendar scopes, read-only scopes, multiple scopes, and automatic scope fallback are rejected.

## Test target policy

Every write-layer entry point requires a repository-external, non-symlink Test target configuration. The environment and label must both be `test`, the purpose must be `test_calendar_write_acceptance`, the target must not be `primary`, and the observed fingerprint, summary, owner role, and `Asia/Tokyo` timezone must match exactly. The summary must visibly identify the calendar as a test calendar.

The known Production safe reference `T-e10f0095ab8f`, a Production environment or label, and any target that fails the Test policy are blocked before write preflight. Existing Production read-only inspection remains separate.

## One operation per run

A private `TestWriteRunSpec` binds one verified source, current sanitized Test snapshot, non-executable sync plan, target identity, thresholds, and—when updating—a trusted Test baseline. It is always test-only and Production-locked, and permits exactly one operation:

- add `1`, update `0`; or
- add `0`, update `1`.

Zero operations, multiple operations, mixed add/update, delete candidates, unmanaged or ambiguous events, duplicates, and fatal findings are rejected. The exact approval phrase binds the Test target safe reference, run-spec hash, and add/update counts. It grants authority for only that single run spec.

### Inputs to a normal Test write

Keep the approved normal Sync Plan separately from the candidate Run Spec. Pass it to
`run-test-calendar-write` with `--plan`. Its single action determines whether the
run is an ADD or UPDATE. Both require the original `--profile` (and
`--profiles-dir` if used), `--source`, saved `--google-snapshot`, and
`--target-config`. Retain and supply the approved inputs used at build time.

For ADD, the verifier resolves the Plan's Source reference to one event and
checks that its UID is absent from the saved snapshot. It rebuilds the ADD and
compares the complete private operation, including UID, summary, description,
start and end dates, and the fixed field list, with the stored Run Spec. The
approved Plan itself is an input to this check. Normal ADD rejects a trusted
baseline. Normal UPDATE requires `--trusted-baseline` and first recomputes the
entire Plan using its approved thresholds. Both operations still check a fresh
Test Calendar snapshot before sending the mutation.

Python callers of `run_test_calendar_write` must pass the approved `SyncPlan` as
`normal_plan` alongside the existing hash arguments. For normal ADD and UPDATE,
pass the loaded build inputs as `normal_profile`, `normal_source`, and
`normal_snapshot`. UPDATE also takes `trusted_baseline` and continues to accept
the existing `update_profile`, `update_source`, and `update_snapshot` keywords.
Use one keyword group per call. Missing or inconsistent evidence stops the CLI
before credential loading and the runner before its first client call.
Bootstrap ADD and Single UPDATE keep their dedicated plans and approval rules.
Control of the approved input files in a particular deployment must be established
by its operator.

## Read-only prewrite inspection

Phase 5B operations must begin with `inspect-test-calendar-prewrite`, not by weakening or deliberately failing `run-test-calendar-write`. The prewrite command uses the separated Test write token but passes a dedicated list-only Protocol to the application layer. That Protocol can call `events.list` and cannot reach get, import, patch, delete, clear, batch, or a generic Google service.

The prewrite command requires explicit `--online`, but it does not require a mutation approval phrase or Run Spec. It saves a sanitized snapshot and public-safe Human / JSON reports outside the repository. Empty Calendar is the only write-ready result. A non-empty Calendar is preserved unchanged, reported through aggregate counts, and requires manual review; the tool never deletes or clears it automatically.

The saved snapshot is a private `test-calendar-prewrite-snapshot-v1` wrapper that binds the canonical sanitized snapshot to the Test target, page count, total API-call budget, retry count, and hashes. A later consumer must load and verify the wrapper first, then use its nested `snapshot`; it must not pass the wrapper file directly to the ordinary Google snapshot loader.

Production identity, Production environment or label, `primary`, and every target-policy mismatch are rejected before credentials or a Google client are constructed. Development and CI exercise only mock pages and never load operational credentials, token, target, or snapshot files.

## Test-only bootstrap add planning

The normal Sync Plan and Test Bootstrap Add Plan are different artifact types with separate models, schemas, builders, and commands. Bootstrap planning does not alter or suppress the normal `zero_google_event_count`, `all_events_add`, or `mass_change_guard` behavior. Those codes are retained as explicit provenance and are accepted only by the dedicated bootstrap eligibility policy.

Bootstrap eligibility requires a complete, empty, non-Production Test prewrite snapshot and exactly one valid synthetic all-day Source event. The UID must use the reserved `.invalid` domain, the summary and profile must clearly identify a Test purpose, and every update, delete, unmanaged, ambiguous, duplicate, invalid, nonempty, recurring, timed, or Production shape is rejected.

Trusted Baseline is unnecessary only for this first add to an empty Test Calendar. The Bootstrap Plan is non-executable and produces a distinct add-only private Run Spec after independent integrity checks. It cannot contain update or delete operations and cannot reach `events.patch`.

For `run-test-calendar-write`, keep and supply the approved Bootstrap `--plan`,
the build-time synthetic `--profile` and `--source` ICS, the saved
`--prewrite-snapshot`, and the Test `--target-config`. Use `--profiles-dir` for
a custom profile directory. Bootstrap requires the dedicated, complete prewrite
snapshot wrapper from `inspect-test-calendar-prewrite`, including its empty
Google snapshot. It rejects `--google-snapshot` and `--trusted-baseline`.

Python callers of `run_test_calendar_write` pass the same independent inputs as
`bootstrap_plan`, `bootstrap_profile`, `bootstrap_source` (the result of
`inspect_source`), and `prewrite_snapshot` from `load_test_calendar_prewrite_snapshot`,
alongside the existing target, confirmation and hash arguments. Before the CLI
loads credentials or the runner uses the client, the verifier checks the saved
snapshot and its contents, rebuilds the dedicated Plan, and compares the saved
Run Spec's complete private operation with the ADD derived from the Source. This
covers the Source reference, UID, summary, description, start and end dates, and
event type. The runner still reads a fresh snapshot before import. If the
calendar has changed since the snapshot was saved, it stops before sending a
mutation.

After the first add is separately approved and verified in a later stage, the bootstrap path is no longer eligible because the Test Calendar is nonempty. The next step is to build and explicitly trust a normal Test baseline from the matching Source 1 / Google 1 state. Production targets never enter bootstrap planning, and Phase 5C.0 performs no Google API call.

## Test-only single-update planning

The normal Sync Plan and Test Single Update Plan are separate artifacts. A one-event Test Calendar with one update remains blocked by the normal `all_events_update` and `mass_change_guard` policies. Phase 5D.0 does not weaken, suppress, or override those guards. Its dedicated non-executable Plan independently verifies the canonical diff and retains exactly those two codes as original guard evidence.

Eligibility is deliberately narrow: one non-Production Test target, one complete current snapshot event, one valid synthetic Source event, and one trusted baseline that owns the same UID. The sole changed source-managed field must be `description`. Zero or multiple events, summary or date changes, add, delete, unmanaged or ambiguous identities, recurrence, timed events, missing event ID or ETag, unknown guards, and every Production shape are rejected.

The baseline remains ownership evidence and never stores Google event ID or ETag. The dedicated private Run Spec resolves both values from the current verified snapshot and binds the target, source, snapshot, trusted baseline, and single-update Plan hashes. It is fixed to add 0 / update 1 / delete 0 and can reach only the existing `events.patch` path. The public Plan and inspection output contain no raw UID, event text, Calendar ID, event ID, ETag, payload, endpoint, or local path.

For a Single UPDATE through `run-test-calendar-write`, supply the updated
synthetic `--profile` and `--source`, the saved `--prewrite-snapshot`, the
approved dedicated `--plan`, the `--trusted-baseline`, and the `--target-config`.
Use `--profiles-dir` for a custom profile directory. Python callers of
`run_test_calendar_write` pass the updated profile as `single_update_profile`
and the result of inspecting the updated Source as `single_update_source`,
alongside `single_update_plan`, `trusted_baseline`, and `prewrite_snapshot`.
Load the dedicated snapshot with `load_test_calendar_prewrite_snapshot`.

Both entry points verify the dedicated snapshot and its nested Google snapshot.
They rebuild the Plan and expected operation before the CLI loads credentials
or the runner uses the client. The expected PATCH contains only the updated
Source description. Its event ID, ETag and previous values come from the saved
snapshot. The baseline establishes ownership of the UID and binds that snapshot;
the original and updated Source files may have different hashes. The live
preflight and the GET immediately before PATCH still check the observed event.

The Plan is not executable. A later patch still requires the exact Test-only approval phrase, a fresh `events.get`, an exact non-wildcard `If-Match`, `sendUpdates="none"`, at most one mutation attempt, zero mutation retries, and post-patch read-back. Phase 5D.0 uses only synthetic inputs and mock transport and performs no OAuth flow or Google Calendar API call.

## Narrow Google adapter

The adapter surface is limited to `events.list`, `events.get`, `events.import`, and `events.patch`. Construction requires the fully validated Test target config, stores that target privately, and every operation uses only its Calendar identity; operation methods accept no per-call Calendar ID. The runner verifies that the approved Run Spec target matches the client binding before the first API call and again immediately before mutation. A generic Google service is not exposed to application code. There is no insert, full update, delete, move, watch, clear, ACL, CalendarList, Calendars, or batch method.

Add uses `events.import` so the source UID remains the Google `iCalUID`. The payload allowlist is `iCalUID`, `summary`, `description`, all-day `start.date`, exclusive `end.date`, and `eventType=default`. A fresh list preflight must find no matching `iCalUID`; the imported event is then read back with `events.get` and compared exactly.

Update uses `events.patch` with only changed source-managed fields. Date changes carry a valid all-day start/end pair. A fresh `events.get` supplies the exact event ID and ETag; the patch sends that ETag as `If-Match` and sets `sendUpdates="none"`. `If-Match: *` is forbidden.

## Retry, uncertain outcomes, and verification

The runner counts logical API calls. It allows at most ten and requires two
remaining slots before a mutation, one for the mutation and one for the first
verification read. It dispatches at most one import or patch with
`num_retries=0`. The adapter gives that execution a separate HTTPS transport.
The first Calendar mutation request consumes the transport's single attempt,
even if only part of the request is sent. The adapter prevents another send
on reconnection, HTTP authentication challenge, or redirect. It closes only
the transport it owns. If it cannot install these controls, it stops before
sending the mutation.

Credentials can still refresh before sending, through the original authentication
transport. A mutation never triggers a refresh and resend after HTTP 401.

### Confirmed mutation refusals

For the current import or patch, the adapter records a refusal after the
dedicated connection sends the request and httplib2 finishes reading the
response body and any required decompression. It uses the observed status
before authentication challenge parsing, SDK callbacks or error construction.

- HTTP 401 ends in `FAILED` with `unauthorized`.
- HTTP 412 ends in `ETAG_CONFLICT` with `etag_conflict`.
- HTTP 403 ends in `FAILED` with `forbidden`, `rate_limited` or `quota_exceeded`.
- HTTP 429 ends in `FAILED` with `rate_limited`, including when `Retry-After`
  is present. The runner does not wait or resend the mutation.

Only a 403 uses the body to refine its diagnostic. The adapter accepts a
UTF-8 JSON object of at most 64 KiB with integer `error.code` 403 and a list
of structured `error.errors[].reason` values. `rateLimitExceeded` and
`userRateLimitExceeded` indicate `rate_limited`. `quotaExceeded` indicates
`quota_exceeded`. Unknown names do not override a consistent known reason.
Conflicting known reasons, missing or malformed fields, a conflicting code,
duplicate keys, alternate `detail` or `details` fields, or an unreadable or
oversized JSON document leave the default `forbidden`. Free text cannot
change the diagnostic. A 403 or 429 cannot become an ETag conflict or a
recoverable backend error through its body.

A retry hint describes whether a future attempt might be useful. It does
not establish that this mutation's outcome is uncertain or authorize a
recovery lookup. For example, `rate_limited` stays retryable, but a refusal
from this dispatch stops the runner. Shared reads keep their retry policy.
All four refusals record `MUTATION/FAILED` in v1 with one attempt, zero
retries and both verification and recovery flags false. There is no
verification GET or recovery lookup. Another writer could have produced a
matching event. A stop does not prove the remote state was unchanged.
Refresh responses, read responses, callbacks and earlier requests cannot
supply refusal evidence for this dispatch.

### Read accounting and uncertain outcomes

Read-only list/get calls keep their bounded retry policy and normal authentication
behavior. A read can also be retried inside the HTTP or authentication library.
Those internal requests do not increment the runner's API or read retry counters.
For example, a retry inside the final GET can produce eleven Calendar HTTP
requests with ten logical API calls. Authentication requests are separate.
These counters cannot establish how many changes the remote service applied.

When updating google-api-python-client, google-auth-httplib2, httplib2, google-auth
or Python, recheck the SDK transport override, pre-send refresh and the
wire-level regression tests. In httplib2 0.32.0, `Http._conn_request` returns
after body reading and decompression, before challenge parsing and SDK response
callbacks. Revalidate that ordering and the SDK JSON decoder boundary on upgrades.

For import and patch, the v1 journal records `MUTATION/UNCERTAIN` and the runner
uses the same recovery reads as for a lost response in the following cases.

- A send that has started fails with a transport error. During response
  acquisition, the dedicated connection also treats an `OSError` (including
  TLS errors) or `http.client.HTTPException` as a lost response if the final
  status is still unknown or is 2xx. Partial responses with other statuses
  follow the rules below. Reconciliation never resends the mutation.
- This request's HTTP 2xx response (except 204) fails during body reading
  (`http.client.IncompleteRead`) or decompression
  (`httplib2.FailedToDecompressContent`). The runner reconciles by reading
  the observed state and never repeats the import or patch.
- Reading this request's 2xx body (except 204) raises exactly `ssl.SSLEOFError`
  or exactly `OSError`. The runner uses read-only reconciliation without
  resending the mutation, even though the public retry hint is false.
- On a chunked 2xx response (except 204), CPython's parser rejects an
  overlong chunk size line, an overlong trailer line or too many trailers.
  The adapter uses the same read-only recovery and never resends the write.
- `execute(num_retries=0)` returns a non-mapping or a mapping with a non-string key.
- The SDK receives an HTTP 2xx response for this request and its JSON deserializer
  raises `UnicodeDecodeError` while decoding that response body as UTF-8.
  The SDK skips body decoding for HTTP 204.

The dedicated connection delegates to the standard `response_class` factory.
It tracks the exact `HTTPResponse` only during this call to `getresponse()`.
In CPython 3.12, `HTTPResponse.begin()` skips `100 Continue` and sets the
final numeric status before validating the HTTP version and reading headers.
A failure before the final status still permits recovery.

If that response already holds 401, 403, 412 or 429 when either exception family
interrupts `getresponse()`, the run stops at `MUTATION/FAILED` with
`unknown` and no recovery read. This includes an unsupported HTTP version.
A matching read could reflect another writer's change. The stop neither
confirms a refusal nor proves the mutation had no effect. Exception attributes
and earlier responses cannot supply the status.

For other non-2xx statuses already parsed, including redirects and 500,
only the previously handled `BadStatusLine`, `ResponseNotReady`,
`ConnectionError` and `TimeoutError` families permit a recovery read.
Other `OSError` and `HTTPException` failures at this point still stop as
`unknown` / `FAILED` without a read. This keeps the broader handling of
lost responses from turning a competing write into a new recovery success.
The existing recovery paths can still observe another writer's change.
These rules apply only while `getresponse()` is running. They do not define
a general policy for whether an HTTP error proves the mutation failed.

After `getresponse()` returns, httplib2 0.32.0 reads and decompresses the body
outside this handler. For 401, 403, 412 and 429, `IncompleteRead` and
`FailedToDecompressContent` at this stage stop as `unknown` / `FAILED`
without a recovery read. An incomplete HTTP response differs from a
complete response whose JSON cannot refine the diagnostic.

The same stop applies when a `ConnectionError` or `TimeoutError` (including
subclasses) interrupts `HTTPResponse.read()` on this mutation's 401, 403, 412 or 429.
This includes closing the body stream inside `read()`, even if the response
has already cleared `fp`. Closing the dedicated transport after a confirmed
refusal leaves that refusal intact. The runner performs neither a recovery
lookup nor a normal read-back. A matching event could come from another
writer. `FAILED` does not prove the remote state was unchanged.

The dedicated connection holds a weak reference to the returned refusal
response through body processing. The adapter checks the saved status and
the current calls from httplib2's `_conn_request` to that same response's
`read()`. A nested read of another response cannot supply this evidence.
If a stream raises an old exception again, only the current call chain
counts. On Python or SDK upgrades, recheck these frame and response
identities, stream finalization and the exception hierarchy, including
`RemoteDisconnected` (both `ConnectionError` and `HTTPException`).
The existing recovery rules for 2xx responses are unchanged.

For 2xx recovery, the adapter checks the raising functions in `Http._conn_request`
because the same exception types can arise outside this response. On Python
or SDK upgrades, recheck the response factory, interim responses, status
assignment, version checks and the header/body boundary. Also recheck the
direct code paths from `HTTPResponse.read` to
`_safe_read` or `_read_chunked` and from `_conn_request` to `_decompressContent`
(gzip, deflate and zlib in httplib2 0.32.0). An unrecognized path or an older
traceback tail does not qualify. Exception attributes, authentication refresh,
shared reads, callbacks and SDK postprocessing cannot supply this evidence.

For chunk framing failures, the dedicated connection keeps a weak reference
to the exact `HTTPResponse` returned by `getresponse()` until body processing
ends. Recovery requires the direct reader and parser traceback for that same
response and an explicit raise by the parser. A native stream can propagate
the same exception at a call site without adding a Python frame. Stream and
TLS errors, close errors, callbacks, old exceptions and other responses do
not qualify under this rule.

Some Python 3.12 patch releases enforce a trailer count limit and others
accept the same response. The adapter adds no limit. If the parser accepts
the body, normal response processing and verification still apply. On
upgrades, recheck the parser call chain, the CPython raise instruction,
the line and count limits and the SDK's response handling order.

The stream interruption rule is separate from the chunk parser rule. After
the dedicated connection starts sending the claimed POST or PATCH, it keeps
a weak reference to the exact successful `HTTPResponse` until body processing
ends. The saved and current status must agree. The traceback must connect
httplib2's `_conn_request` on that connection directly to `read()` on that
response. Another response's read, including a nested read, or an older
traceback tail disqualifies the error. The check covers fixed-length and
EOF-delimited bodies, chunk data, size lines and trailers. If `fp.close()`
fails inside `read()`, the caller still receives no body, so the same rule
applies even after `fp` is cleared.

This rule does not extend to other `OSError` subclasses. Connection errors
and timeouts retain their existing handling. It does not apply to setup,
authentication, shared reads, SDK callbacks, refusals or closing the dedicated
transport.

### Failure while closing the dedicated transport

The adapter attempts to close its own HTTP transport once. A close failure
alone never authorizes a read or a resend. An ordinary exception from that
close cannot replace either of these failures while it is propagating:

- A local guard failure established before the first send, even if the
  connection has already claimed the request. The runner stops in preflight
  with zero mutation attempts and counts only the preceding reads. Once
  sending starts, lack of a reply does not establish that nothing was sent.
- A verified body failure on this request's 2xx response (except 204).
  This includes the stream interruptions above, incomplete reads, failed
  decompression and the supported chunk framing errors. The runner performs
  only the existing read-only reconciliation. A failed lookup or insufficient
  evidence leaves the result uncertain.

The adapter checks which connection claimed the request and retains the
original response only through body processing. A read failure must belong
to that response. For decompression, httplib2 has already converted it to a
new response object. The check binds the converted response and decoder
input to the current HTTP call. The adapter distinguishes this request's
body failure from other losses and checks that the same failure is still
pending at close. An exception in the caller is not such evidence.

Confirmed and interrupted refusals retain their stop rules. An ordinary
close error cannot mask an interrupt. An interrupt from close itself
propagates. Transport close continues to ignore `OSError`.

A completed 2xx reply can also take precedence over an ordinary close
error. The connection must have claimed and started this import or patch
and returned the response after reading and decompressing the body. The
standard SDK JSON processor must receive that same response and body
with the original status. For dictionary protection, the SDK must return
the same plain dictionary with string keys that the processor produced.
A callback that changes a refusal to an apparent success cannot establish
this evidence.
Status or reason attributes on the close error cannot turn a confirmed
dictionary return into a rejection or a recovery lookup.

The runner still verifies the event before reporting success. An Add
uses the returned ID for the ordinary read-back. A missing, empty or
non-string ID stops with the existing v2 missing-identity result and no
lookup. This includes a 204, which the SDK represents as an empty
dictionary. An Update reads the planned ID even for a 204. A failed
read-back stops verification. Neither path starts uncertain-outcome
reconciliation or resends the mutation.

If the standard SDK instead fails to decode that same body as UTF-8,
the original decoding exception must propagate out of execute and still
be active at close. An ordinary close error, even another decoding error
or one carrying a status or reason, then leaves the existing
invalid_response classification intact. The runner reconciles by UID
for Add or by the planned ID for Update without resending the change.
A failure from a callback, another request or a substituted exception
cannot establish this protection. A 204 bypasses decoding.

A completed 2xx response other than 204 has one more protected outcome.
The standard SDK JSON processor must receive the original response,
status and decompressed bytes for this mutation, run once and return
a built-in list (including an empty list). The caller must receive that
exact list from a normal execute return. A copy, a list subclass or a
substituted processor does not qualify. This assumes the standard SDK
path and wrappers that forward the result unchanged. Identity checks
cannot detect arbitrary in-place edits. No list contents are used.

Unlike a dictionary acknowledgement or a UTF-8 exception, this is an
unusable normal return. An ordinary close error leaves it available to
the existing response check, which reports invalid_response. The runner
checks the UID for Add or the planned ID for Update without resending
the mutation. A match establishes the observed state only. Another
writer may have produced it. Preserving the outcome does not guarantee
that close released all resources.

This additional protection excludes None, strings (including malformed
JSON returned as text), other scalars and custom processors.
An ordinary close error other than `OSError` can still replace those
outcomes and affect their classification. The existing rules for send
and header failures, timeouts, connection resets and 5xx replies remain
unchanged. When upgrading the SDK or HTTP libraries, recheck response
and body identity, callback order, JSON return types and 204 handling.

Closing the transport is separate from `fp.close()` inside `read()`. A failure
partway through transport cleanup can leave a socket or subsequent cleanup
unfinished even if the connection pool is empty. The adapter does not reuse
that transport or close it again. Verification uses the shared reader. A
successful verification proves neither complete cleanup nor which writer
applied a change. Recheck the request and response identities, reader and
decoder frames, and cleanup order when upgrading Python or the HTTP libraries.

### Verification after a write

Other body failures, read-back failures after acknowledgement and retries for shared
reads or authentication keep their existing handling. The same applies to
other transport errors, complete 5xx responses (including 500, 502, 503 and 504)
and decode exceptions without the required evidence. A string-keyed import
response without a usable event ID follows the v2 stop below.

For import recovery, the runner looks up the `iCalUID`. Recovery requires exactly one matching event with the desired state, a nonempty string Google event ID, and a nonempty string ETag.

For patch recovery, the runner gets the planned event ID. Recovery requires that ID, the desired state, and a nonempty string ETag. The new ETag may differ from the pre-write `If-Match` value. In either path, insufficient recovery evidence stops the run as `UNCERTAIN` with `write_outcome_uncertain` in the v1 journal. The runner never resends the mutation. A 412 on the verification GET is a read-back failure.

Recovery verifies the observed state, including after a chunk parser error.
Another writer may have produced it. Recovery cannot prove exactly-once delivery.
The observation cannot establish which request applied the change or how many
changes occurred.

Every successful mutation requires post-write read-back. A mismatch stops the run. The tool performs no automatic delete, rollback, reapply, or batch operation.

### Multiple candidates after an uncertain import

For both normal and Bootstrap ADD, a completed recovery lookup returning two
or more rows stops the run as `UNCERTAIN`. The v1 journal retains
`write_outcome_uncertain` on `MUTATION/UNCERTAIN` and records
`duplicate_identity` on `UNCERTAIN_CHECK/UNCERTAIN`. The result and report
retain that single terminal diagnostic. There is one mutation attempt, no
mutation retry and no verified read-back or recovery.

The diagnostic means the lookup could not establish a unique candidate. It
counts returned mappings across all pages, including repeated IDs, rows with
a different UID and rows missing an ID. It cannot prove separate events
exist, who caused the ambiguity or how many changes took effect. The runner
never selects one row from several. Invalid page structure, a later read
failure, a token cycle or an exhausted budget prevents the lookup from
completing. In those cases the terminal code remains `write_outcome_uncertain`
even if earlier pages contained multiple rows. Preflight guards, PATCH and
acknowledged writes keep their existing behavior.

Update readers before enabling writers that emit this v1 combination.
Earlier Python verifiers reject it even though the v1 JSON fields and hash
domains are unchanged. Updated readers still accept legacy v1 duplicate
stops recorded as `FAILED` and preserve their original state and hashes.
Do not rewrite those records or infer that the import failed to take effect.
There is no automatic resend. Reconcile the calendar before considering
another attempt.

### Acknowledged import without an event ID

An ADD import can return normally without a usable event ID (the field is absent,
empty, or not a string). The runner records the acknowledged mutation and stops
before attempting the verification GET. It does not look up the UID or
automatically resend the import. The event may already exist; keep the evidence
for explicit reconciliation.

Only this stop emits journal, result and JSON report version `2.0`, with type
identifiers `test-write-operation-journal-v2`, `test-calendar-write-result-v2`
and `test-calendar-write-report-v2`. The journal ends in `FAILED` with
`PREFLIGHT/SUCCEEDED → MUTATION/SUCCEEDED → READ_BACK/FAILED` and reason
`test_write_read_back_identity_missing`. The final entry repeats the previous
entry's actual counters because verification could not start. If preflight used
`n` calls, including retries, the three cumulative API counts are `n, n+1, n+1`.
The two-slot admission check limits `n` to 1–8. The report records one mutation
attempt, zero mutation retries, and no verified read-back or recovery.

Writers keep all other outcomes in v1, including a failed verification GET that
actually ran. The new reader verifies both formats. Previous v1 readers reject
v2; consumers must support v2 to inspect the missing-ID stop. Each version has
its own entry, journal, result and report hash domains. Verify a decoded JSON
report against the separately loaded journal with `verify_test_write_json_report`.
The [v2 journal schema](../schemas/test-write-journal-v2.schema.json) and
[v2 report schema](../schemas/test-write-report-v2.schema.json) describe the
wire fields. The Python verifiers additionally check the transitions, hash
chain and links between the artifacts.

## Storage and public output

Test target config, credentials, Test write token, snapshot, trusted Test baseline, plan, run spec, journal, report, and receipt belong outside the repository. New output files, including run specs and operation journals, must be written atomically without overwriting an existing destination.

Initial Test write authorization creates a new dedicated token file atomically. It rejects an existing destination, reuse of the Production read-only token, and scope expansion.

For an initial Test write save on POSIX, prepare an existing repository-external parent directory owned by the effective user with mode exactly `0700`. Use an unused filename and a directory chain that passes the no-follow ancestor checks. The command checks the destination before starting OAuth without creating output and rechecks it through the retained parent directory at save time.

A failure before the publication attempt means this invocation did not attempt to create the final file. A failure after the attempt, or with unknown publication status, means the output may exist. OAuth may already have issued credentials if the flow ran. Review the designated destination locally without displaying token contents before deciding what to do. The command does not automatically reauthorize, retry the save, or delete an output.

Loading valid Test write credentials leaves the token file untouched. When an existing Test token is expired and refreshable, the loader writes the refreshed token back to its designated Test token path only after a successful refresh and checks of credential validity and exact scope. Before saving, it rechecks the Test target policy and separation from the Production read-only token file.

On POSIX, the loader applies the replacement checks when an expired Test write token requires a refresh. The destination must be an existing, single-link regular file owned by the effective user with mode exactly `0600`, under an existing parent directory owned by the effective user with mode exactly `0700`. The directory chain must pass the no-follow ancestor checks. The loader checks the destination and original bytes before making the refresh request, then rechecks them at save time. The expected bytes come from the first safe read before refresh and preserve any valid JSON whitespace, key order, and final newline as read. A direct POSIX call to `persist_test_write_authorized_user_credentials` with `overwrite_for_refresh=True` requires those original bytes in `expected_token_bytes`.

A replacement file with identical contents can satisfy the byte comparison. The final checks and the replace operation are separate. The loader returns refreshed credentials only after a verified save. After a successful provider refresh, a local save failure leaves the provider and local file states to be reconciled. If replacement was attempted or its status is unknown, inspect the designated files locally without displaying token contents before reauthorizing, retrying, restoring, or deleting anything. Recovery requires separate operator action.

`inspect-test-calendar-prewrite` can perform this local token update while its Calendar event access remains list-only.

The private run spec may temporarily hold raw source and Google identity needed for the one operation. The journal and public report contain only safe target/UID references, hashes, allowlisted state, and counters. They exclude Calendar ID, raw UID, Google event ID, ETag, summary, description, payload, endpoint, token, credentials, and absolute paths.
