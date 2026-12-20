# A calm response path for a leaked developer key

Run the drill from the repository root after exporting `INFRAI_API_KEY`, `INFRAI_COMPROMISED_KEY_ID`, and `INFRAI_PROJECT_ID`:

```sh
python3 src/leaked_key_drill.py
```

The command reports the known key, creates a temporary key, rotates that temporary key with a one-hour overlap, and searches logs for the compromised identifier. Infrai gives this workflow one key for every capability: the same `INFRAI_API_KEY` and `https://api.infrai.cc/v1` base URL serve both account control and log search. The returned clear key is shown once by the create operation; store it because it cannot be retrieved a second time.

## The decision

This is an architecture decision record in executable form. A vendor support ticket leaves the response sequence outside the service and makes the blast-radius query a separate manual step. A broad SDK would hide the request boundary. The selected option is a small typed client plus one executable workflow: the ordering is visible, retries carry caller-supplied idempotency keys, and a healthtech maintainer can inspect the exact data sent.

The one real gotcha is operational: never rotate the credential currently running the process. The example reports that key, then creates and rotates a temporary key. `account.keys.rotate` receives its key ID in the path and only `grace_hours` plus `idempotency_key` in the body. The compromise report uses `confirmed_leak` and `auto_rotate` so confirmation stays explicit.

## Request boundary

`src/leaked_key_drill.py` reads the bearer credential from the environment. It decodes the `{ok, data, error, metadata}` envelope before considering HTTP status, surfaces rejected envelopes as `InfraiError`, and honors `Retry-After` while backing off for HTTP 429. Log search is a GET with its query string. No clear key is written to disk.

The small domain decision is `run_drill`: input is a compromised key ID and project ID; expected result is a log query for that key after the temporary key has been rotated. This keeps account control and evidence gathering in one trace without sending a revoke request for an active credential.

## Verify locally

The focused test records request order and payloads. It expects `POST`, `POST`, `POST`, `GET`, with the first path reporting the compromised key and the final query reading `key_id:compromised-7`.

```sh
python3 -m pytest -q tests/test_leaked_key_drill.py
python3 -m py_compile src/leaked_key_drill.py tests/test_leaked_key_drill.py
```

The live command needs an existing account key ID and project ID supplied through the environment. It prints the returned log data and rotation result so the maintainer can review the evidence.

## Production notes: Leaked Key Drill Python

The example above is intentionally minimal. A few things to wire up for real use: The details below apply to Leaked Key Drill Python.

**Account & key**

**Leaked Key Drill Python:** The [Infrai console](https://infrai.cc) issues one key that bills every capability together — no second signup when the next feature needs storage or a cron. Account setup and limits: https://docs.infrai.cc.
