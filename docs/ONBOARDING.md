# Onboarding a new e-sign vendor

The platform talks to vendors only through `EsignProvider`
(`esign_adapter/provider.py`). Adding a vendor is a five-step job; the
rest of the system does not change.

## 1. Know the contract

```
class EsignProvider(Protocol):
    def create_flow(self, file_key, signers, sign_fields, callback_url, expire_at=None) -> CreateFlowResult
    def get_flow(self, flow_id) -> FlowState
    def download_signed(self, flow_id) -> SignedFile
    def cancel_flow(self, flow_id, reason) -> FlowState
    def urge(self, flow_id, signer_id=None) -> int
    def verify_callback(self, headers, raw_body) -> EsignEvent
```

Callers depend on the value objects in `esign_adapter/contracts.py`, never
on vendor payloads:

- `EsignEventType` has exactly six members: `flow_created`, `signer_viewed`,
  `signer_signed`, `signer_rejected`, `flow_completed`, `flow_cancelled`.
  A vendor event that does not map onto one of them must be dropped, not
  invented as a new type.
- `EsignFlowStatus` / `SignerStatus` are the only statuses the API returns.
- Provider failures surface as `EsignProviderError` carrying an
  `EsignErrorCode` (`ESIGN_AUTH_FAILED`, `ESIGN_BAD_REQUEST`,
  `ESIGN_UNAVAILABLE`, ...); never let an `httpx` exception escape.

## 2. Copy the HTTP template

`esign_adapter/providers/http.py` is a working implementation against a
generic REST vendor. Copy it to `providers/<vendor>.py` and change only:

1. the path of each operation in its `_PATHS` table;
2. the request body builders (`_create_payload`, `_signees_payload`);
3. the response mappers (`_to_flow_state`, `_to_event`);
4. the signature algorithm in `verify_callback` **only** if the vendor
   refuses HMAC-SHA256 over `<timestamp>.<body>`.

Keep the transport: `HttpTransport` owns timeouts, the retry ladder
(`0.5s / 1.0s / 2.0s`, three attempts) and the rule that only
`get_flow` and `download_signed` are retried. Creating a flow twice would
create two flows, so writes are never retried.

## 3. Never hardcode the endpoint

The vendor base URL comes from `ESIGN_BASE_URL`. Do not put a scheme plus
host in the package, not even in a docstring or a default argument:
`tests/test_config_and_domain.py` walks every module in `esign_adapter/`
and fails if any literal URL appears, and the delivery check greps the
package for vendor domains.

## 4. Register it

Add one branch to `providers/registry.py`:

```
def build_provider(settings):
    if settings.provider == "mock":
        return MockEsignProvider()
    if settings.provider == "http":
        return HttpEsignProvider(settings)
    raise ValueError(f"unknown ESIGN_PROVIDER {settings.provider!r}")
```

then set `ESIGN_PROVIDER=<vendor>` in the environment.

## 5. Prove it

The suite must stay green with the vendor present but unused
(`python -m pytest -q`). Then add one offline test that replays a captured
vendor response through the mapper, and one callback test that signs a body
with the vendor's own example secret and asserts `verify_callback` accepts
it and rejects a tampered body. No test may open a socket: use
`httpx.MockTransport` as `tests/conftest.py` does.

## Callback handling checklist

- `x-esign-signature`, `x-esign-timestamp`, `x-esign-event-id` must all be
  present; a missing header is `ESIGN_BAD_REQUEST`.
- Timestamps older than 300 seconds are rejected.
- `event_id` is stored with a unique constraint, so a vendor redelivery is
  idempotent rather than a second state transition.
- The callback handler answers `200` for an already-seen event and `401`
  for a bad signature - never `500`, and never echo the payload back.

## Logging checklist

Log through `log_event()` from `esign_adapter/logging_setup.py`.
The formatter redacts phone numbers and ID numbers in `msg`, in `args`
and in every exception traceback, so a vendor response echoed into a log
line cannot leak a signer's number.
