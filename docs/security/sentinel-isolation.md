---
title: Sentinel responder isolation
purpose: Explain how the device write credentials of the Sentinel responder are kept out of the API process, the database, the AI and the console, and how to verify it.
scope: The Sentinel responder (backend/veyrs/features/sentinel/responder.py, credentials.py, fortiweb.py), the units infrastructure/systemd/veyrs-responder.{service,timer} and the install.sh block that creates its user and directory.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/sentinel/credentials.py, backend/veyrs/features/sentinel/responder.py, backend/veyrs/features/sentinel/actions.py, frontend/console/modules/sentinel.js, infrastructure/systemd/veyrs-responder.service, infrastructure/systemd/veyrs-responder.timer, install.sh, tests/test_mod_sentinel_responder.py]
related: [functional/sentinel.md, security/hardening.md]
---

# Sentinel responder isolation

## The rule

Device WRITE credentials (FortiWeb REST accounts) are held by exactly one
process: the responder, `python -m veyrs sentinel-responder`, run by
`veyrs-responder.service` as the system user `veyrs-responder`. They are never
stored in the database, never returned by the API, never given to AI, never
logged, and the API process (user `veyrs`) cannot read them.

## Where they live

```
/etc/veyrs-responder/              root:root 0700   (install.sh)
/etc/veyrs-responder/credentials.json   root:root 0600
{"devices": {"<credential_ref>": {"username": "...", "password": "...", "vdom": "root"}}}
```

`veyrs-responder.service` has `LoadCredential=devices.json:/etc/veyrs-responder/credentials.json`:
systemd (as root) copies the file into a private credentials directory that
only this service instance can read, and the responder reads
`$CREDENTIALS_DIRECTORY/devices.json`. No other unit sees it. Without a credentials directory the responder
falls back to `$VEYRS_RESPONDER_CREDENTIALS`, then to
`/etc/veyrs-responder/credentials.json` (`credentials.path`). The device row
in VEYRS holds only `credential_ref` (the key in that file).

`veyrs-responder.timer` runs the oneshot service every 60 s; the service's
`ExecCondition=` skips the run while the `sentinel` module is off, and
`InaccessiblePaths=` hides `/opt/veyrs/var`, `/opt/veyrs/.env.test` and
`/etc/veyrs` from it. `install.sh` creates the user, the directory and an
empty `{"devices": {}}` file, installs both units and enables neither:
`veyrs-modules-sync` starts the timer while the module is on.

## What the responder refuses

`credentials.load()` returns no credential at all - and no device is touched -
when:

* the file is readable, writable or executable by group or others;
* the file is owned by the API user, or the API user (or its groups) could read it;
* the process itself runs as the API user;
* the file is missing or does not parse.

The problems (never the values) are written into the responder heartbeat
(`sentinel_responder_status`: node, last tick, run-as user, `credentials_ok`,
problems, the list of `credential_ref` names) and shown in Settings ->
Sentinel -> Devices.

## Separation of duties

| | API (`veyrs`) | responder (`veyrs-responder`) |
|---|---|---|
| reads/writes the database | yes | yes (its rows; audited `sentinel:responder`) |
| reads the credentials file | no | yes (via LoadCredential) |
| contacts a WAF | never | FortiWeb REST only |
| contacts a FortiGate | never (it serves a read-only list) | never |
| can move an action to `queued` | yes (approval) | - |
| executes, verifies, rolls back | no | yes, after the 13 controls pass again |

## Verification

```
systemctl cat veyrs-responder.service | grep -E 'User=|LoadCredential='
stat -c '%U:%G %a' /etc/veyrs-responder /etc/veyrs-responder/credentials.json   # root:root 700 / 600
runuser -u veyrs -- cat /etc/veyrs-responder/credentials.json                  # Permission denied
journalctl -u veyrs-responder.service -n 5                                     # one JSON line per tick
```

The permission logic is covered by
`tests/test_mod_sentinel_responder.py::test_credentials_file_permission_logic`.
