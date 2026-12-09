# esign adapter - provider-agnostic electronic signature layer

A small, production-shaped adapter that lets the platform run electronic
signature flows against **any** in-country e-sign vendor without letting a
vendor's hostnames or phone numbers leak into code, logs or tests.

- a single provider contract (`esign_adapter/contracts.py` +
  `esign_adapter/provider.py`) with a mock and an HTTP implementation;
- an end-to-end flow: create -> view -> sign -> complete -> download;
- callback verification (HMAC-SHA256 over `<timestamp>.<body>`);
- dev-only flow advancement that disappears when `APP_ENV` is not `dev`;
- log redaction for phone numbers and ID numbers;
- no vendor hostname appears anywhere in the package (test enforced).

## Layout

```
esign_adapter/
  contracts.py      value objects, enums, error codes
  provider.py       EsignProvider protocol (runtime_checkable)
  config.py         EsignSettings loaded from environment variables only
  errors.py         vendor HTTP status -> EsignErrorCode mapping
  redaction.py      phone / ID-number masking primitives
  logging_setup.py  JSON log formatter that redacts every record
  transport.py      HTTP transport with retry policy (reads retried, writes not)
  security.py       callback signature verification and replay guard
  db.py             SQLAlchemy 2 models for the four esign_* tables
  tenant.py         org/site scoping helper
  providers/
    mock.py         MockEsignProvider used by tests and by dev
    http.py         HttpEsignProvider: the template for a real vendor
    registry.py     ESIGN_PROVIDER -> provider factory
  api/
    app.py          create_app(): wiring, dev-only routes
    routes.py       /api/esign/... endpoints
    schemas.py      request/response models
  main.py           ASGI entrypoint
migrations/         Alembic migration for the esign_* tables
tests/              pytest suite (54 tests, no network access)
docs/evidence/      raw output of every acceptance check
reproduce.py        regenerates every evidence log in docs/evidence/
docs/ONBOARDING.md  how to plug in a new vendor
```

## Run

```
python -m pip install -r requirements.txt
python -m pytest -q
python reproduce.py
```

`reproduce.py` needs no credentials: it starts the dev app in-process,
drives a full flow through the HTTP API and writes the logs that the
delivery note cites into `docs/evidence/`.

## Configuration

All settings come from environment variables (see `.env.example`).
Nothing is read from a file and no value is compiled into the code.

| variable | meaning |
| --- | --- |
| `APP_ENV` | `dev` enables the mock advancement endpoint, anything else disables it |
| `ESIGN_PROVIDER` | `mock` or `http` |
| `ESIGN_APP_ID` / `ESIGN_APP_SECRET` | vendor credentials |
| `ESIGN_BASE_URL` | vendor endpoint, configured per environment |
| `ESIGN_CALLBACK_SECRET` | shared secret for callback HMAC verification |
| `DATABASE_URL` | SQLAlchemy URL consumed by Alembic |

## Migrations

```
DATABASE_URL=<sqlalchemy-url> alembic upgrade head
DATABASE_URL=<sqlalchemy-url> alembic downgrade base
```

`migrations/env.py` scopes autogenerate and comparison to the `esign_*`
tables, so the migration is safe to run in a database that also hosts
other modules.

## Adding a vendor

See `docs/ONBOARDING.md`.
