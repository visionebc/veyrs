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
```

```json
{"devices": {"<credential_ref>": {
    "org": "<organization uuid>",
    "base_url": "https://waf.example.com",
    "username": "...", "password": "...", "vdom": "root"}}}
```

`org` and `base_url` are required. They bind the secret to one organization and
one address, in a file only root can write. A device row (address, organization,
`credential_ref`) is written by whoever holds `sentinel:admin`; the responder
sends a credential only when the row's organization is `org` and its address has
the same scheme, host and port as `base_url`. The address must be `https`. A
different path does not matter. The one exception, plain `http` to `127.0.0.1`,
exists for tests and needs `VEYRS_OUTBOUND_ALLOW_LOOPBACK=true`, which stays off
in production.

> [!IMPORTANT]
> **A credentials file from before this check has neither field, and none of its
> entries is used until they are added.** Sentinel then refuses new actions, and
> cannot remove a block early (the appliance's own block period still lifts it).
> For each entry, as root:
>
> 1. Add `"org"`: the id of the organization that owns the device. The device's
>    check result in Settings -> Sentinel -> Devices names it, and
>    `GET /api/v1/auth/me` returns it as `organization_id`.
> 2. Add `"base_url"`: the `https` address of the device, as in its VEYRS row.
> 3. If two organizations use one entry, give each its own entry and `credential_ref`.
> 4. Request a check of the device. No restart is needed: every run reads the file again.
>
> The responder's journal names the entries still without the two fields.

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

One credential is refused, before any connection to the device, when its entry
has no `org` or `base_url`, when `org` is not the device's organization, or when
the device's address is not the `https` origin of `base_url`
(`responder._client`). The reason is shown on the device's check and on the action.

The problems (never the values) are written into the responder heartbeat
(`sentinel_responder_status`: node, last tick, run-as user, `credentials_ok`,
problems, the list of `<org>/<credential_ref>` names) and shown in Settings ->
Sentinel -> Devices. "Present" on a device means an entry bound to the caller's
own organization; the name of another organization's entry is never confirmed.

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
`tests/test_mod_sentinel_responder.py::test_credentials_file_permission_logic`,
the binding by `tests/test_audit_0122_b2.py`.
