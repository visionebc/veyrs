---
title: Threat intelligence feeds
purpose: Explain what each intelligence feed fetches, from where, how often, how the schedule is decided, what happens after a feed lands, and how each feed fails.
scope: Covers CWE, NVD, EPSS and KEV synchronisation, the NVD history load, the tick, the console refresh, how the per-tenant schedule decides what is due, failure modes and the article and source registry. The intelligence routes (CVE catalogue, schedule, health, run history, ingest) are in functional/threat-intelligence.md; risk scoring formulas are not covered.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/intel/feeds.py, backend/veyrs/services/nvd_backfill.py, backend/veyrs/services/intel_refresh.py, backend/veyrs/api/v1/intel_refresh.py, backend/veyrs/services/intel_schedule.py, backend/veyrs/services/intel_pipeline.py, backend/veyrs/services/intelligence.py, backend/veyrs/api/v1/intel.py, backend/veyrs/cli.py, backend/veyrs/config.py, scripts/sync-intel.sh, integrations/systemd/veyrs-intel-sync.timer, integrations/systemd/veyrs-intel-sync.service, docker/tick.sh, backend/veyrs/services/threatintel.py, backend/veyrs/api/v1/knowledge.py, backend/veyrs/services/tick.py, backend/veyrs/features/intel_plus/api.py, backend/veyrs/features/tip/__init__.py]
related: [functional/threat-intelligence.md, integrations/README.md, integrations/automation.md, integrations/notifications.md, reference/configuration.md, INTEGRATIONS.md]
---

# Threat intelligence feeds

Four public feeds make up the global intelligence corpus. The corpus is **shared by every organization** in the deployment: `cves`, `kev_entries`, `epss_scores` and `cwe` have no `organization_id`, because a CVE is the same row for everyone. What differs per organization is what the corpus is correlated against (its own inventory).

The feeds download the **whole public catalogue**, not only the CVEs that touch an inventory: NVD every CVE modified since the last run (the full history from 2002 on the first load), KEV the whole CISA catalogue, EPSS a score for every CVE. The inventory filter is applied afterwards, at correlation (see *What happens after a feed lands*). A product added to an inventory tomorrow is therefore matched against CVEs that are already in the database, without waiting for a new download. On 2026-12-20 the reference node held 441,464 CVE rows and 1,867 KEV entries.

## The feeds

| Feed | CLI | Source (setting, default) | What it provides | Default cadence |
|---|---|---|---|---|
| `cwe` | `veyrs sync-cwe` | `VEYRS_CWE_CATALOG_URL`, `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` | Names and descriptions of weaknesses, categories (and CWE 5.0 groupings) and views | 1440 min |
| `nvd` | `veyrs sync-nvd [--full]` | `VEYRS_NVD_API_URL`, `https://services.nvd.nist.gov/rest/json/cves/2.0` | CVE records, CVSS, CPE applicability | 1440 min |
| `epss` | `veyrs sync-epss` | `VEYRS_EPSS_CSV_URL`, `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Exploit probability per CVE, daily snapshot kept in `epss_history` | 1440 min |
| `kev` | `veyrs sync-kev` | `VEYRS_KEV_JSON_URL`, CISA `known_exploited_vulnerabilities.json` | Known-exploited flag and dates | 1440 min |

All four accept `--no-correlate` (ingest only; do not raise or rescore tenant findings, for a bulk backfill you correlate afterwards) and `--full`, meaningful for NVD only: load the whole NVD history again from 2002-01-01. Other settings: the NVD API key (optional, raises the rate limit; console **Threat intel > Schedule** or `VEYRS_NVD_API_KEY`), `VEYRS_FEED_HTTP_TIMEOUT` (default 60 s), `VEYRS_EPSS_HISTORY_DAYS` (default 365). See [Configuration reference](../reference/configuration.md).

### Network access the four feeds need

Outbound HTTPS (TCP 443) to these hosts, and nothing else, gives the full CVE, KEV, EPSS and CWE corpus:

| Host | Feed | Need |
|---|---|---|
| `services.nvd.nist.gov` | NVD (CVE records, CVSS, CPE) | recommended |
| `www.cisa.gov` | KEV (known exploited) | recommended |
| `epss.empiricalsecurity.com` | EPSS (the URL redirects to a dated file on the same host) | recommended |
| `cwe.mitre.org` | CWE names | optional |

KEV and NVD need no other host and no account; the NVD API key below is optional. The optional `intel_plus` sources (GitHub advisories, OSV, Exploit-DB, Metasploit, VulnCheck KEV, vendor advisories) add their own hosts. The authoritative, live list for an installation, including those modules and any mirror URL configured, is **Administration > Network access** (`services/network_requirements.py`). A host that cannot reach a feed can POST the file to `/api/v1/intel/feeds/<feed>` instead.

### NVD API key: what it changes and how to get one

The key is **free**. It only raises NVD's per-address rate limit; the data is the same with or without it.

| | Without a key | With a key |
|---|---|---|
| NVD rate limit | 5 requests per rolling 30 s | 50 requests per rolling 30 s |
| VEYRS pause between requests | 7 s (`DELAY_ANONYMOUS`) | 1 s (`DELAY_WITH_KEY`) |
| Daily incremental run (one or two pages of 2,000) | seconds | seconds |
| First history load from 2002, or `--full` | roughly 30 to 60 minutes | a few minutes |

Without a key the daily sync is slower, not broken. A key matters for the first load, for `--full`, and when several installations leave through the same public address (they share the anonymous limit and NVD answers `403`).

To get one:

1. Open https://nvd.nist.gov/developers/request-an-api-key.
2. Enter an organization name, an e-mail address and the organization type, and accept the NVD Terms of Use.
3. NVD sends a single-use activation link to that address. Open it **within seven days**, otherwise the request expires and must be repeated. The page the link opens shows the key once: store it in the secret vault at that moment, because NVD cannot recover a lost key.
4. Requesting a new key with the same e-mail address replaces the previous one once the new link is opened, so every installation using the old key must be updated.

**Set it in the console (0.93.6):** **Threat intel > Schedule > NVD API key** (platform administrators only; the card is not shown to anyone else). Paste the key and **Save key**. It is stored encrypted in `installation_settings["nvd_api_key"]`, is never shown again, applies from the next NVD pull on every node without a restart, and each change is audited (`nvd_api_key.update`, the value is never recorded). The card says where the key in force comes from: *Stored here*, *From VEYRS_NVD_API_KEY (.env)* or *No key*. **Remove** clears the console key; the environment key, if any, applies again. API: `GET` / `PUT /api/v1/admin/nvd-api-key` with `{"key": "..."}` (`""` removes it). Only the UUID shape NVD issues is accepted.

**Or in the environment** (a key stored in the console wins over this one). Set it on every app node that runs the intelligence sync and restart the units that read the environment:

```bash
# On each app node, as root. /opt/veyrs/.env is root:veyrs 0640.
grep -q '^VEYRS_NVD_API_KEY=' /opt/veyrs/.env \
  && sed -i 's|^VEYRS_NVD_API_KEY=.*|VEYRS_NVD_API_KEY=<key>|' /opt/veyrs/.env \
  || echo 'VEYRS_NVD_API_KEY=<key>' >> /opt/veyrs/.env
systemctl restart veyrs-api.service   # the console refresh runs in the API; the timer-started sync re-reads .env on every tick
```

On a Docker Compose installation put the same line in the compose environment file instead and recreate the containers.

VEYRS sends the key in the `apiKey` HTTP header, never in the URL. Check the effect in the next NVD run (`journalctl -u veyrs-intel-sync`, or the console's **Feed runs** tab): a backfill page should follow the previous one after about 1 s instead of 7 s. NVD still asks clients to pause between requests even with a key, which is why the 1 s floor stays.

Sources: [NVD developers, Start here](https://nvd.nist.gov/developers/start-here), [NVD API key request](https://nvd.nist.gov/developers/request-an-api-key), [NVD terms of use](https://nvd.nist.gov/developers/terms-of-use).

On 2026-12-17 the reference node showed: NVD run of 1,397 records in 15 s, EPSS 406,741 rows, KEV 1,781 entries, CWE 1,477 entries at catalogue version 5.0, `cve` table 417,419 rows.

### How each feed behaves

**NVD** is incremental by `lastModified`, never by publication date, so a CVE re-scored yesterday comes back. The watermark is the **end** of the window last requested. NVD refuses ranges over 120 days, so a backfill is walked in 120-day windows.

**The NVD history loads by itself (0.59.0).** An installation that does not hold the history loads it from 2002-01-01 on its next NVD pull, whatever started that pull (the tick, the console refresh, `veyrs sync-nvd`). Before 0.59.0 a first run reached back 90 days and older CVEs arrived only with a hand-typed `--full`, so an installation whose first runs failed kept findings on older CVEs without CVSS, EPSS or KEV. The load is state of the installation, `installation_settings["nvd_backfill"]` (`status` pending / running / complete, and a `cursor`), and it is **resumable**: the cursor moves to the end of each 120-day window once that window is stored, so a load that is killed or loses its network continues from there instead of from 2002. Until the load is complete NVD is due on every tick, whatever its interval (`intel-due` prints `NVD history not loaded yet, continuing from <date>`). Installations that loaded the history before 0.59.0 have no such row and are recognised by holding at least 150,000 CVEs published more than a year ago. `--full` (or the console option) starts the load again from 2002. Without an NVD API key the first load takes roughly 30 to 60 minutes. Pages are 2,000 records. The client enforces NVD's per-address rate limit by sleeping 7 s between requests (1 s with an API key), because NVD answers a rate limit with `403`. Each page is committed before the next is fetched, and each record is written in its own savepoint: a record the database refuses is rolled back alone and named in `feed_runs.details`, while the rest is stored and the watermark moves on. The command then exits **3**, not 0.

**EPSS** downloads a gzip file (handled whether FIRST serves it as a gzip body or as `Content-Encoding`). The `#` metadata line carries `model_version` and `score_date`; the history table is keyed on `score_date`. Unknown CVEs are skipped, so EPSS must run after NVD. After ingest it prunes `epss_history` to `VEYRS_EPSS_HISTORY_DAYS` (0 keeps everything). The same pruning runs on demand:

```bash
# On an app node, as root or veyrs, from /opt/veyrs/backend with the venv and .env loaded.
cd /opt/veyrs/backend && set -a && . ../.env && set +a
PYTHONPATH=. ../venv/bin/python -m veyrs prune-epss-history --dry-run
```

**KEV** ingests the whole catalogue each run; an empty `vulnerabilities` array is a `FeedError`, not a success. A KEV entry for a CVE NVD has not delivered yet creates a stub CVE row (`tests/test_phase3_intel.py::test_ingest_kev_creates_stub_for_unknown_cve`).

**CWE** unpacks MITRE's zip (member size capped at 128 MiB as a zip-bomb guard), refuses XML that declares entities, and streams it with `iterparse`. MITRE versions the XML namespace with the schema (`cwe-7`, then `cwe-8` from CWE 5.0), so the namespace is matched as a family. Categories, groupings and views are ingested alongside weaknesses because CVE records cite their ids.

### What happens after a feed lands

`services/intel_pipeline.refresh_after_feed` is the only code that walks every tenant:

- **NVD** new or revised CVEs are run against every active organization's inventory (`correlate_new_cves`): this is what raises findings.
- **EPSS and KEV** change urgency, not applicability, so only the open findings for the touched CVEs are re-scored (`rescore_for_cves`), five thousand ids at a time.
- **CWE** triggers nothing: it is vocabulary.

Each tenant is processed under its own row-level-security binding and committed separately; the caller's tenant binding is restored afterwards.

## The tick and the schedule

The timer does not decide *what* runs; it asks. Since 0.59.0 it wakes **every minute**: it runs a refresh queued from the console, if there is one, and does its hourly work only when the last tick started at least 55 minutes ago.

```text
veyrs-intel-sync.timer  (OnCalendar=minutely, Persistent=true)
  -> veyrs-intel-sync.service  (oneshot, User=veyrs since 0.93.0, TimeoutStartSec=infinity, OOMPolicy=continue)
    -> scripts/sync-intel.sh
         0. veyrs intel-refresh run-requested   a console refresh, if queued (silent otherwise)
            veyrs intel-refresh hourly-due      exit here unless the last tick started 55+ min ago
            veyrs tick start           record the tick (read back by GET /intel/health)
            veyrs asset-sources sync-due   the asset sources whose own interval elapsed (0.106.0)
         1. veyrs intel-due            prints DUE or skip with a reason, for every feed
         2. veyrs intel-due --quiet    one due feed per line
         3. for feed in cwe nvd epss kev: veyrs sync-<feed>   (fixed order, isolated)
         4. veyrs intel-sources sync --due   module intel_plus sources; does nothing while the module is off
            veyrs connectors sync-due   scanner and ITSM connectors whose own interval elapsed (0.107.0)
         5. veyrs run-sla              every tick, even when no feed was due
         6. veyrs maintenance          notifications, agent leases, acceptances, retention, CVE relink
            veyrs tick finish --status <worst exit status>
```

The fixed order matters: CWE names what NVD creates; EPSS skips CVEs it has never seen; KEV is the last word on urgency. A failing feed sets the script's exit status to 1 but does not stop the others. `scripts/sync-intel.sh --full-run` skips step 0, ignores the schedule and runs all four feeds and `intel-sources sync --all`, then steps 5 and 6; it is the hand-run escape hatch:

```bash
# On an app node, as root or veyrs. Runs every feed now regardless of schedule, then the SLA sweep and maintenance.
/opt/veyrs/scripts/sync-intel.sh --full-run
```

Container stacks run the same script from `docker/tick.sh intel 60 5` (service `intel`, compose profile `workers`). `install.sh --skip-timers` skips installing the timers for air-gapped hosts, which then rely on `POST /intel/feeds/*` (see below).

### Refresh now from the console

Settings → Platform → Network access, card *Refresh now* → **Refresh all feeds now** (platform administrators; API `GET|POST|DELETE /admin/intel-refresh`, audited `intel.refresh_requested` / `intel.refresh_cancelled`). It queues a refresh of CWE, NVD, EPSS and KEV in the fixed order, whatever the schedule; the option *Also reload the whole NVD history from 2002* is `--full` for NVD. The same card shows the state of the NVD history load and, per feed, this refresh, the last success and the last run.

- The request is a row (`installation_settings["intel_refresh"]`), so any app node accepts it. **The intelligence worker runs it** (step 0 above), within a minute: it is the process built for long runs (EPSS takes over an hour on a production database). The module jobs runner is not used: on host installs it is a 15-minute oneshot.
- Every feed is recorded as it starts and ends. A worker that dies mid-refresh continues the unfinished feeds on its next minute (three attempts per feed); NVD also continues its history load from its cursor. A feed already running in another process (the hourly tick, a hand run) is not started twice: the step reads `skipped`. Every `veyrs sync-<feed>` takes the same per-feed lock and prints `already running in another process; skipped`.
- A request still queued after three minutes is flagged: the worker is not running (Docker: start with `--with-workers`) or the host still has the hourly timer (reinstall `veyrs-intel-sync.timer`). From a shell: `veyrs intel-refresh request [--full-nvd]`, `veyrs intel-refresh status`, `veyrs intel-refresh run-requested`.

### How "due" is decided

`intel_schedule.due_feeds` compares the time since the **last successful** `feed_runs` row (status `succeeded`; a failed run never resets the clock) with the **effective interval**. Example output of `veyrs intel-due`:

```text
skip cwe   548 min since last success, interval 1440 min
skip nvd   188 min since last success, interval 1440 min
```

Each organization stores its demand in `organizations.settings.intel_schedule` (`enabled`, `interval_minutes`, per feed; default enabled, 1440 min). Because the corpus is global, the effective schedule is the **tightest** demand across active organizations: a feed is fetched if any active organization has it enabled, at the smallest interval asked for. An administrator who sets 24 h and observes 1 h is seeing another tenant's setting, not a bug. The effective schedule clamps stored values to 60 to 43,200 minutes; the tick's feed work runs at most hourly, so 60 is the floor. The schedule routes, their validation and audit are in [Refresh schedule](../functional/threat-intelligence.md#refresh-schedule).

`veyrs intel-due` always exits 0, including when nothing is due, so a quiet hour never paints `systemctl --failed` red.

## API

The intelligence routes are documented once, in [Threat intelligence](../functional/threat-intelligence.md#features): CVE catalogue and detail, exposure, EPSS history, KEV, CWE, vendors, the air-gapped ingest routes `POST /intel/feeds/nvd|epss|kev` (platform administrators), feed run history, the refresh schedule and `GET /intel/health` (stale after NVD 48 h, EPSS 48 h, KEV 72 h, CWE 72 h; its `tick` block is `ok`, `failing`, `stale` after `VEYRS_TICK_STALE_MINUTES`, or `never_run`). The console refresh routes `GET|POST|DELETE /admin/intel-refresh` are [above](#refresh-now-from-the-console); the `intel_plus` source routes (`/intel/feed-sources*`, `/intel/history`, `/intel/cves/{id}/timeline|history|exploitability`, `/intel/lifecycle`) are in [Intelligence+](../functional/intel-plus.md). Reference: [threat intelligence API](../api/reference/threat-intelligence.md).

`FeedRun.status` is `running`, `succeeded` or `failed`. A run that fetches nothing is not recorded as succeeded: the freshness shown by `/intel/health` is derived from successful runs only.

## Failure modes

| Symptom | Cause | Where to look |
|---|---|---|
| `intel/health` shows `stale` | Feed failing or timer not firing | `journalctl -u veyrs-intel-sync -n 100`; `systemctl list-timers veyrs-intel-sync.timer` |
| Every tick prints `skip` lines | Intervals not reached; normal | The `reason` text in the journal |
| `nvd: ... answered 403` after four attempts | Rate limit; backoff is 5, 10, 20 s | Set an NVD API key (Threat intel > Schedule); reduce parallel installs sharing an address |
| Unit exits non-zero, `records REJECTED by the database` | `sync-nvd` exit 3: partial result | `feed_runs.details` names the CVE ids and errors |
| `EPSS file parsed to zero rows`, `KEV catalogue came back with no vulnerabilities`, `CWE catalogue parsed to zero weaknesses` | Upstream format change or truncated download | The `FeedError` message; the run is recorded `failed` |
| KEV stops while EPSS runs | Historic: an OOM kill of the wrapper shell mid-loop. `OOMPolicy=continue` in the unit prevents systemd from stopping the rest of the cgroup | The unit file comment |
| Feeds silently never run | Historic (0.21.0 to 0.32.4): `intel-due --quiet` prints one feed per line, which the script's `case` did not match. Fixed by joining lines; pinned by `tests/test_sync_intel_script.py` | Run `/opt/veyrs/scripts/sync-intel.sh` by hand and read the DUE lines |
| First NVD pull takes hours | 7 s per request anonymously, 120-day windows of 2,000 records | `TimeoutStartSec=infinity` is intentional |

## Threat sources and articles

Separate from the four feeds there is a per-organization registry of advisory sources (`threat_sources`: kind `rss`, `atom`, `json`, `misp`, `opencti`, `vendor_advisory`, `cert`, `manual`; `url`, `trust` 0 to 1, `poll_interval_minutes` 5 to 10,080) and a table of articles (`threat_articles`).

**Status: Partial.** Nothing polls these per-organization sources: no code reads a source's URL or honours `poll_interval_minutes`, and the `FeedRun.feed` column comment lists `rss` and `misp` without any code writing them. Articles enter through `POST /intel/articles` (an external script or workflow posts entries, optionally naming `source_slug`, which stamps `last_polled_at`). Articles are de-duplicated per organization by a content hash and scored for relevance against the organization's estate; `GET /intel/news` returns the relevance-ordered digest. In this registry MISP and OpenCTI are source kinds only; MISP, TAXII 2.1, CSV, plain-list and STIX-URL feeds are pulled by the optional `tip` module into its own indicator store (job `tip.feeds`, routes `/tip/feeds*`; [threat intelligence platform](../functional/threat-intelligence-platform.md)), not into `threat_articles`. The sources VEYRS does poll are installation-wide and belong to the optional `intel_plus` module (GitHub advisories, OSV, Exploit-DB, Metasploit, VulnCheck KEV, vendor advisories including vendor RSS; `features/intel_plus/sources.py`), run by `veyrs intel-sources sync --due` on the hourly tick ([intel-plus](../functional/intel-plus.md)). Routes: `GET /intel/sources` and `GET /intel/news` (`intel:read`), `POST /intel/sources` and `POST /intel/articles` (`intel:write`), in `api/v1/knowledge.py`; `POST /intel/articles` runs synchronously and answers 200.

## Sources

- Feeds: `intel/feeds.py` (constants at lines 61-87), `cli.py:803-829` (`intel_due`), `cli.py:525-545` (`prune_epss_history`).
- Schedule: `services/intel_schedule.py`; defaults `DEFAULT_INTERVAL_MINUTES`, `MIN_INTERVAL_MINUTES=60`, `MAX_INTERVAL_MINUTES=43200`.
- Health: `api/v1/intel.py:559-604`, `services/tick.py` (`health`).
- Live: `GET /api/v1/intel/health`, `/intel/schedule`, `/intel/feeds/runs`; `journalctl -u veyrs-intel-sync` on the reference node (2026-12-17).
