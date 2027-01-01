# Changelog

## 0.131.0 — The devices of SATOM in the inventory, and the VEYRS client on its Linux servers

- **Asset sources › SATOM.** SATOM sends the list of the devices it manages, and here you choose what is imported:
  every device of every ADOM, whole ADOMs (with the devices added later), or only some devices. The chosen ones
  become assets with their name, address, serial number and firmware, so their CVEs are found; when SATOM reports a
  change, they follow. The source appears by itself when SATOM reports, with nothing chosen.
- **Linux servers of SATOM**, a new switch in *Settings → SATOM*, off by default. With it on, SATOM installs, updates
  and removes the package inventory client on the Linux servers it manages, over its own SSH connection, and may ask
  for a nuclei scan of them. SATOM keeps no copy of the client: it asks VEYRS for the install script each time, so it
  is always the one of this version. It also shows the open findings of each server.
- The switch gives the pairing code more power: whoever holds it can add servers and start scans of them. Every such
  action is in the audit log with the name of the person in SATOM.
- **API**, all with the pairing code: `POST /agents/self/satom/devices`, `/servers`, `/servers/client`,
  `/servers/client/removed` and `/servers/scan`. It needs SATOM 4.21.0.
- The client (agent program 1.6.1) waits up to 5 minutes for the answer to its package list. The first list of a server
  can take VEYRS more than one minute, and the installation failed although the list had arrived.
- The package list of a server recalculates the findings of that server only, and saves them in small steps. Before,
  it recalculated every server with the same CVEs, and when two similar servers reported at the same time one of them
  got an error.
- FortiAuthenticator devices of NetBox and SATOM are now matched to their CVEs by firmware.

Nothing changes in the database.

## 0.130.0 — A review of the DNS questions and the connections of each device

- **Security operations › DNS review.** Which names and addresses each device asked for that deserve a look, the
  worst first, with the reasons in plain words and the points of each. It finds names on a threat list, names made by
  a machine, hidden tunnels, DNS that goes around the company, VPN, proxy, Tor and remote control, crypto mining,
  programs that call home like a clock, and addresses in the countries your organization marked. No country is marked
  by default, and the page says that a country is a registration, not a place.
- **For each finding:** *It is fine* (with a reason and an optional end), the events behind it, an alert, a case, or
  the draft of a detection rule. *Own list* keeps what is accepted and what is never allowed; *New domains* shows what
  nobody had asked for before; *Review a file* judges one log file and stores nothing.
- **The logs of DNS servers are read**, with the new source kind `dns`: BIND, Unbound, dnsmasq and Pi-hole, the
  Windows DNS debug log and AdGuard Home. The DNS logs of FortiGate and FortiADC, and the DNS events of Windows, now
  give the name, the type, the answer and the client.
- **Private.** The module is off, has a role of its own (*DNS Reviewer*), and every look is in the audit log. What it
  finds is deleted together with the events.
- **Public address lists** (country, Tor, VPN, hosting) are downloaded by VEYRS or loaded from a file. *Threat
  intelligence › Feeds* offers two free lists to start with.
- Fixed: a sub-page of a module (for example *Threat intelligence › Feeds*) closed its menu and showed a raw name in
  the path at the top.

Six new tables, created by the normal update (`init-db`). New permission `dnsreview` and new role `dns-reviewer`.

## 0.129.0 — A finding that the IPS of a FortiGate already stops

- **Compensating controls › Blocked by the IPS of a FortiGate**, and a line on the page of the finding: which open
  findings a FortiGate stops today, in which networks, with which signature, and what still gets past.
- **The risk goes down only for a complete block**: every address of the device is behind a FortiGate that blocks the
  CVE, and nothing gets past (encrypted traffic nobody opens, another policy without that protection). It goes up
  again by itself when that is no longer true. The finding stays open until the patch.
- Nobody ticks anything: SATOM reads the FortiGates, FORGE 0.35.0 passes it on, VEYRS reads it every 15 minutes. It
  needs the connection in *Settings → FORGE*.
- **API**: `GET /api/v1/forge-link/ips`, and `ips_coverage` in every finding.

One new column, `findings.ips_coverage`, added by the normal update.

## 0.128.0 — A manual for people who have never used VEYRS, and the "i" on every screen

- **User manual.** One page for each screen, 175 in all, in simple English: what the screen is for, a picture with
  numbers, the work step by step, what the words mean, and what to do when something looks wrong. It starts with
  *What VEYRS is*, *Your first day* (one problem from the first look to the closed ticket) and a list of words. It is
  the first section of the Docs Center of each installation and needs no internet.
- **The "i" beside the title is on every screen**, also on the page of one finding, ticket, device, risk or case, and
  ends with *Open the manual of this screen*. Many of its texts are simpler, and all are in Spanish, German, French
  and Italian.
- Click a picture of the manual to see it at full size.
- Fixed: the page of one risk did not open. Fixed: the page of one CVE showed no CVSS vector, EPSS, affected products
  or EPSS history.
- The former *User Manual* is now the *Operator Reference*, and the former *User Guide* is *Daily tasks and their API
  calls*. Their addresses did not change.

Nothing changes in the database.

## 0.127.0 — FORGE is connected from the console, and its tests say which protections act

- **Settings → FORGE.** The address and the API key of FORGE, tested before they are saved. Until now the
  connection that sends FORGE the signature requests could only be written in the database.
- **Compensating controls › Proven protection.** A control lowers a risk when it acts, not when it is
  configured. The page lists the last conclusive test FORGE made of each protection with its ARES module
  (attacks, bots, rate limit, failure of a server, TLS), whether it still counts after a change of firmware or
  policy, and a link to the test. It needs FORGE 0.32.0.
- New in the API: `GET`, `PUT` and `DELETE /forge-link`, and `GET /forge-link/protection`.

Nothing changes in the database.

## 0.126.0 — The targets of an agent are managed in the console

- **No file to edit for each device.** With `VEYRS_AGENT_ALLOW=@console` on the machine of an agent, set once,
  the agent scans the **Allowed targets** of *Settings → Scanning agents*: addresses, networks and names. Before,
  names and networks also had to be written in a file on that machine. *Add an agent on another machine* now
  gives that value. The scanner on the VEYRS server already worked this way.
- **Devices to scan** says what a device needs before it can be scanned: to be in the asset inventory, in the
  allowed targets of the agent, and accepted by the agent. The page shows whether the chosen agent takes its
  targets from the console, and the steps to change it.
- The machine of the agent still decides: with a list of its own in `VEYRS_AGENT_ALLOW`, the agent refuses what
  is not in it, as before.
- The agent program is 1.6.0. Older agents keep working with their own list.

Nothing changes in the database.

## 0.125.0 — Add devices to scan, and Linux servers that report their packages

- **Settings → Scanning agents › Devices to scan.** The list of what an agent may scan, with its groups, its
  type and its last scan, and a filter in every column. *Add devices* takes one device per line: each goes into
  the asset inventory (without a second copy of one that is there) and into the allowed targets of the agent.
  Select the ones you want and *Scan selected* starts one nuclei scan for each.
- **Settings → Scanning agents › Package inventory.** *Add a Linux server* gives one command to run on that
  server. It installs a small service that reports the installed packages (dpkg or rpm) every 6 hours, and
  VEYRS matches them to CVEs. The table says which servers report, how many packages and since when. Until now
  this needed a setting of the agent that the console never mentioned.
- *Diagnostics* warns when a server stops reporting its packages.
- New in the API: `POST /agents/inventory`, `GET /agents/self/installer`, `GET` and `POST
  /agents/{agent_id}/devices`, `POST /agents/{agent_id}/devices/scan`, and the `inventory` filter of
  `GET /agents`.

Nothing changes in the database.

## 0.124.1 — The page of a Sentinel incident opens

- **Fixed.** A click on a Sentinel incident, or a link to it, went back to the list instead of opening its
  page. The score, the evidence, the timeline and *Reported by SATOM INC-…* could not be seen in the console.

Nothing changes in the database.

## 0.124.0 — WAF attacks and verdicts straight from SATOM

- **WAF attacks from SATOM.** When SATOM is connected (*Administration › SATOM*), it now also sends the attacks
  it reads from its FortiWeb and FortiADC appliances. VEYRS stores them as security events and Sentinel
  correlates them. There is no new connection and no new code to paste: the pairing code is the one already in
  use. The FortiWeb needs no log server for this.
- **Machine Learning detections** of a FortiWeb are named by their threat (*Machine Learning: SQL Injection*)
  and fall in the family of that threat.
- **The incident says who reported it.** *Reported by SATOM INC-…* on the incident page is the number of the
  same incident in SATOM.
- **Verdicts.** When an operator marks a detection in SATOM as an attack or a false positive, the verdict
  appears in the timeline of the VEYRS incident. When every detection of the incident is a false positive,
  VEYRS closes it as one.
- New in the API: `POST /agents/self/satom/events`, only for the SATOM connection.

It needs a SATOM that sends attacks, and the *Security events* and *Sentinel* modules on. Without them the
rest of the SATOM connection works as before.

Nothing changes in the database.

## 0.123.1 — The source of an ART-IMPORT finding is called art-import

- **Findings** has a **Source** filter in its bar, next to KEV. It lists the sources that reported something,
  in the grouped layout and in the flat list. Before, a source was only a chip when a link carried it.
- What comes from ART-IMPORT, by API or by file, is recorded with the source `art-import`. In 0.123.0 the
  source and the import format were called `artex`.
- *Scanner import › Pull from a connected source* has **Edit schedule** next to **Import now**: how often
  VEYRS reads that source, and the rest of its settings.
- New in the API: `GET /findings/sources`.

## 0.123.0 — ARTEX findings from ART-IMPORT, and a filter in every column of Data sources

**ARTEX findings, by API or by file**

- New scanner connector **ART-IMPORT**: VEYRS reads the ARTEX findings through its API, on the schedule of
  the connector or with a button. It needs ART-IMPORT 0.26.0 and a read-only API key from it. Choose one
  project, or *Every project, including new ones*.
- The JSON of ART-IMPORT can also be uploaded in *Scanner import*, like any other report (format `artex`).
- Each finding gets a recommendation in plain words. When a WAF can help, it also gets the text of a signature
  request, which goes to FORGE if the organization has it connected.
- A finding that ARTEX rewords or rates again is updated, not duplicated. A finding closed in ART-IMPORT is
  not closed in VEYRS.

**Data sources**

- Every table has a filter in each column: Import runs, Scanner connectors, ITSM connectors, Webhooks and
  Documentation. Numbers take `>=7`, `<5` or `7-9`.
- *Scanner import* has **Import now** for each connected source, next to the file form.
- In *Import runs*, the source opens its findings. `GET /findings` takes `scanner`.
- The connector form shows only the credentials of the chosen driver, and has *Create assets*, which could
  only be set through the API.

Nothing changes in the database.

## 0.122.1 — pypdf 7.4.2

- **Security.** `pypdf`, which reads the text of uploaded PDF documents, goes from 6.21.4 to 7.4.2.
  The old version had a High advisory (GHSA-vxwm-8m4v-3m2w): a crafted PDF could exhaust the memory
  of the API. Uploading one needs the `document:write` permission.
- **Known.** `pillow` 13.0.0 has a Moderate advisory (GHSA-rr9w-vmjp-9cg9) with no fixed release yet.

A Python dependency changes: a Docker host needs the full package, and a native installation must run
`venv/bin/pip install --require-hashes -r requirements.txt` before the restart.

Nothing changes in the database.

## 0.122.0 — Security audit: the high and medium findings

A review of the whole product found 5 high, 19 medium and 33 low findings. The high ones are fixed,
and so are the medium ones, within the limits listed at the end.

**Read before updating**

- **Sentinel.** Each entry of `/etc/veyrs-responder/credentials.json` must now say which organization
  (`org`) and address (`base_url`, https) it belongs to. Until it does, Sentinel refuses new actions on
  that device and cannot lift a block early. Steps: `docs/security/sentinel-isolation.md`.
- **Backups** of a native installation go to `/var/backups/veyrs`. Earlier ones stay in
  `/opt/veyrs/var/backups` and nothing touches them. Change any cron or rsync line that names the old folder.
- **A git repository pinned in `.env`** installs only signed tags. Set `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS`,
  or `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1` to go on as before.
- **Docker.** If `docker/.env` holds the only copy of the first administrator password, save it: the first
  successful start removes it.
- **Stored secrets.** Results of background jobs could hold secrets that are shown once (agent tokens,
  webhook signing secrets). `init-db` blanks them. Older database backups may still have them: replace
  those created in the console before this version.

**Accounts and sign-in**

- An API key can no longer approve anything: risk acceptances, changes, remediation scripts, detection
  rules, playbooks or Sentinel actions.
- Setting up a second factor asks for the current password. `POST /auth/mfa/enroll` takes `current_password`.
- When the same address exists in several organizations, a directory or RADIUS password works only
  with the organization named.
- Nobody can rename, disable, delete or change the roles of an account that holds more than they do, and
  an administrator limited to some teams cannot remove that limit, create users or issue API keys.
- A role mapping of the directory or single sign-on cannot hand out more than the person saving it holds.
- Too many wrong passwords no longer interrupt a session that is already open. An IPv6 /64 network counts
  as one source.
- A scheduled report pauses, and says why, when its owner may no longer read it.
- The author of a playbook, or whoever proposed a Sentinel action, cannot approve it while another person could.

**Connections, scans and imports**

- Changing the address of a connection, or switching off its TLS verification, asks for the credential again.
- A scan target is exactly one host. Address ranges, lists and options are refused by the server and by the
  agent. Results about another registered asset are rejected. An EASM scan starts only from its own page.
- A large import no longer stops the other users of the same worker. Archives, webhooks, uploads and agent
  results stop at a limit while they are being read.
- XML files with entity declarations are refused in every encoding.
- One damaged security event no longer discards its whole batch. The syslog receiver ignores unknown senders
  at no cost. New setting `VEYRS_EVENTS_STREAM_MAX_BYTES` (256 MiB per organization).
- A detection rule with a pattern that could run forever is refused, and every pattern has a time limit.
- Outbound connections keep the address that was checked. Links from feeds are links only when they are http(s).
- The AI audit names the hosted provider also when its call failed.

**Installation and releases**

- Native: `.env` is readable by root only, and the audit records are pruned by a job of their own
  (`veyrs-retention.timer`). The scanner on the server runs as `veyrs-scanner`. The unit of the separate scan
  agent no longer runs as root; an agent already installed keeps running as it is until you move it
  (`docs/operations/services.md`).
- Docker: images are pulled by the digest that the release signs. An offline bundle needs its signature, and
  so does an old release, unless you pass `--allow-unsigned`.
- Nuclei templates follow the VEYRS release, with a pinned hash. *Update templates* and uploads still work.
- New file `THIRD_PARTY_NOTICES.md`.

**Known limits**

- The API still holds its own keys in memory, and the console keeps its session in the browser's local storage.
- Downloads of feeds and updates follow redirects of the fixed addresses they start from.

`init-db` is needed: it blanks the stored secrets. No table changes.

## 0.121.1 — Documentation opens in the same tab

- **Changed.** *Documentation* no longer opens a new tab: in the console (sign-in page, user menu and
  footer) and on the product site, where the links to a document on GitHub do the same. The browser's
  Back button returns to where you were.

Nothing changes in the database.

## 0.121.0 — Every installation carries its own web page

- **New.** The product overview is part of the Docs Center of every installation, Docker and native:
  `/docs-center/product/`, next to Capabilities, Architecture, Security and Download. Every page of
  the Docs Center links it at the bottom (*Product overview*). None of it needs the Internet.
- **Changed.** The public site, `veyrs.example.com`, has no *Open the console* button: it offers
  the download. The console is the one of each installation.
- **Changed.** The internal copy of the product site is no longer published on a name of its own.
  `scripts/publish-sites.sh` publishes the console and the Docs Center; `--only web` still builds it.

Nothing changes in the database.

## 0.120.0 — Filters that act at once, advisories you integrate, accepted risk in the charts

- **Fixed.** *Findings*, grouped: the filters under the column titles did nothing, except the text
  one with Enter. A list filter now applies as soon as it is chosen, and typed text a moment after
  the last key, in every list. Enter still works, and the cursor stays where it was.
- **Changed.** *Vendor advisories*: adding one only records it, and its page shows by itself which
  assets it affects. **Integrate with VEYRS** then registers its CVEs and raises the findings and
  the tickets. Nothing is created twice: an asset that has a finding of the CVE keeps it, whoever
  raised it, and an advisory with the same reference is updated instead of added again.
- **New.** The page of a CVE lists the vendor advisories that name it, with their link.
- **New.** *Include accepted risk* on the *Executive*, *Technical* and *SLA* dashboards and on the
  posture dashboards. It is on at first: accepted risk is charted with the open findings. Untick it
  to leave it out of every figure. The browser remembers the choice.
- **New.** *Cloudflare Firewall* and *Cloudflare WAF*: a filter under each column title.
- **Changed.** Under the pointer, the rows of every table, the menus, the submenus, the tabs and
  the buttons turn the light blue of the logo, in every style, light and dark. Buttons that delete
  stay red.
- **API.** `POST /advisories` takes `integrate` (default `true`, as before) and `replace`, and
  answers 409 when the reference is already recorded; `GET /advisories/{id}/impact` is new; an
  advisory says whether it is `integrated`. `GET /dashboard/executive`, `/technical`, `/sla`,
  `GET /sla/summary` and the posture dashboards take `accepted`; without it nothing changes.

Nothing changes in the database.

## 0.119.0 — The assistant reads what the team wrote

- **New.** Ask how something was solved or why it was decided: the assistant looks first in what
  people wrote in VEYRS. It reads ticket comments and resolutions, the reasons of accepted risks,
  false positives and new scores, triage notes, the risk register, published knowledge articles
  and uploaded documents. A comment counts from the moment it is saved; there is nothing to
  index or to install. The question can be in another language than the text.
- It reads only what the person who asks may read. TLP:AMBER, TLP:RED, documents classified
  *Restricted* and cases are left out. *VEYRS data behind this answer* shows the texts used.
- Figures still come from the reports, which count every record.

Nothing changes in the database.

## 0.118.0 — The assistant looks the answer up

- **Fixed.** "Which device has the most CVEs?" got a list of products with the word *device* in
  their name. The assistant only searched for the words of the question and nothing was counted.
  The model now picks up to three reports that hold the answer, from the catalog of the report
  builder (findings, assets, vulnerabilities, tickets, risks: filters, groups and totals, in any
  language). VEYRS checks each report and runs it with the permissions of the person who asks,
  and the model answers from the rows. The model still never writes or runs a query.
- **New.** *VEYRS data behind this answer*, under each answer, shows what was looked up.
- **New.** *Product* and *Vendor* of a finding in the report builder.
- **Changed.** A question asks the model twice, so it counts twice in the daily call limit.
  Without a model, VEYRS shows an overview: the assets with the most CVEs, findings by severity,
  the vulnerabilities with the highest risk, and tickets by state.
- **Fixed.** A report stopped by its time limit no longer undoes what the same request had written.

Nothing changes in the database.

## 0.117.2 — The assistant says why no model answered, and finds the records

- **Fixed.** *AI Assistant* could answer "AI generation is unavailable" with a provider whose
  *Test connection* works: the assistant sends Confidential data, and the policy of a new
  installation allows less. The answer now gives the reason, and so does the list of providers,
  where **Allow for the assistant** changes what is missing in the policy. The policy itself
  stays as it was until somebody does that.
- **Fixed.** The assistant searched for the whole question as one text, so a sentence found no
  record. It now reads the filters in it ("critical findings with KEV") and the names in it
  (assets, products, CVEs, tickets), and gives the model the data of each record and not only
  its title. Findings of a TLP:AMBER or TLP:RED advisory are left out.
- **Fixed.** *AI audit* showed no verdict and no reason. The assistant answers in the language
  of the console.

Nothing changes in the database.

## 0.117.1 — The sign-in of an AI provider finds its own way out

- **Fixed.** The address where an AI provider signs in and the model may be on two networks,
  one behind the outbound proxy and the other not. *Test connection* now tries each one both
  ways and saves what works; *Sign in without the outbound proxy* is a setting of its own.
- **Changed.** When no connection can be opened, *Test connection* says which address the server
  tried, whether a proxy is set, and whether the proxy would reach it.
- **Changed.** *Block source IP* and *Block destination IP* are not in the menu while the only
  thing connected is a Cloudflare for queries only: it takes no block.
- **Changed.** *Cloudflare WAF* and *Cloudflare Firewall*: the ID of a rule is seen on opening the
  rule; the column *Actions* only has buttons, and is not there for a connection for queries
  only; after five values or conditions the rest is folded.

Nothing changes in the database.

## 0.117.0 — AI providers can be edited, and the WAF pages are easier to read

- **Added.** *AI providers & policy*: a provider can be edited, tested with the settings on
  the screen before they are saved, and made the default. A stored key or password is only
  kept while the kind, the authentication and the servers it is sent to stay the same.
- **Changed.** *Test connection* works for every kind of provider, shows what the model
  answered, and says which side failed. When the outbound proxy is what fails, it tries
  without it and saves that (*Connect without the outbound proxy*).
- **Fixed.** A gateway with a long answer could end in a 504. VEYRS now asks OpenAI-compatible
  gateways to stream, sends only the model and the messages (no `temperature` or
  `max_tokens`), and waits up to 180 seconds of silence instead of 60.
- **Fixed.** An address that the outbound proxy setting reaches directly still went through a
  proxy defined in the environment of the server.
- **Changed.** *Cloudflare WAF* and *Cloudflare Firewall*: a table that is easier to read, the
  conditions of a rule in words, a switch for its state, and a form that builds the expression.
  *Activity* is a small chart of the last 24 hours that opens larger.
- **Changed.** With nothing connected, *Block source IP* and *Block destination IP* are not in
  the menu.

A column is added: `ai_providers.direct`. An installation that updates needs `init-db`, which
the updater runs.

## 0.116.1 — The firewall policies of a Cloudflare account are shown

- **Fixed.** With a Cloudflare account connected (*Cloudflare Firewall policies*), its policies
  were only seen in *Check now*. *Network security › Cloudflare Firewall* lists them
  all, whoever made them, and is in the menu while an account is connected.
- **Added.** *Block source IP* and *Block destination IP* say that they only have what was
  added in VEYRS, and link to everything there is at Cloudflare.

## 0.116.0 — The WAF of Cloudflare, and only what is connected

- **Added.** *Network security › Cloudflare WAF*: the custom rules of each connected domain,
  whoever made them, with their state and activity. An administrator can add rules there, and
  edit, deactivate or remove the ones made in VEYRS. A connection with *Queries only* shows
  them and changes nothing.
- **Changed.** People are only offered what is connected. A FortiGate, an OPNsense or a
  Cloudflare that is not connected no longer appears in the form that adds an entry, *Block
  destination IP* asks for a site or an address only when both can be blocked, and *Cloudflare
  WAF* is in the menu only while a domain is connected.
- **Changed.** The connection *Cloudflare* (one domain) is now called *Cloudflare WAF*. Existing
  connections go on as they are.

Nothing changes in the database.

## 0.115.0 — IP blocking: Cloudflare without a domain, names, and a log

- **Added.** *Cloudflare Firewall policies* as a connection: the packet rules of a whole
  account (Network Firewall, paid), with an Account ID instead of a domain. They block an
  IPv4 address as the source or as the destination.
- **Added.** Each connection allows *Queries only* or *Queries and changes*.
- **Added.** *Check now* shows its result, and the rules that Cloudflare has now.
- **Added.** An entry has a *Name* and *Requested by*, and can be deactivated and activated.
  The form shows the expression that Cloudflare gets; one of more than 4,000 characters is
  refused.
- **Added.** The lists show the ID of the entry, the ID of the rule at Cloudflare and its
  activity in the last 24 hours. The activity needs a token that may read Analytics.
- **Added.** The log of everything done, in *Settings → IP blocking* and in the audit log.

`POST /ip-blocking/blocks` now requires `name` and `requested_by`. Entries from before have
neither until somebody edits them. An installation that updates needs `init-db`, which the
updater runs.

## 0.114.0 — Tickets of one device

- **Added.** *Tickets*, board and list, have a *Device* filter next to *Team*. It is a search
  box: name, hostname, IP or alias. With a team chosen it offers only the devices of that
  team, and the two filters apply together.
- **Added.** `GET /tickets` takes `asset_id`. With a device chosen the board shows that
  device's own tickets, sub-tickets included, each in its own column.
- **Fixed.** A view of the ticket list with *Hide sub-tickets* could not be saved.

The device is remembered on your account like the team. Changing to a team that does not own
the chosen device clears it.

## 0.113.0 — A device has other names

- **Added.** *Aliases* on an asset, one or more, in **Edit** and in **New asset**. What SATOM
  reports, and what a scanner reports without a hostname, arrives as an asset named after its
  IP: an alias says which device it is.
- **Added.** *Assets*, *Findings*, *Tickets* (list and board), *Issues*, *Sentinel* and the
  search at the top find a device by its alias. The report builder has the column and the
  filter *Aliases*.
- **Added.** The alias is shown next to the name of the device in those lists, in the CVE and
  ticket pages and in *Recent scans*, which now also names the asset behind the address.
- **Fixed.** The *Assets* filter said *Name, hostname or IP* and did not look at the IP. It
  does now, and the other searches above do too.

An alias is only for people: it never decides which asset a scan result belongs to, nor what
may be scanned. No sync writes or removes it. An installation that updates needs `init-db`,
which the updater runs.

## 0.112.1 — SATOM's permission says what it is

- **Fixed.** *Settings → SATOM → Nuclei scans* said *Revoked by SATOM* when SATOM had never
  been asked for permission or nobody had answered yet. It now says *Waiting for SATOM to
  allow it*, and *Revoked* only after a permission is taken back.

## 0.112.0 — Every CVE finding gets its ticket

- **Fixed.** Automatic tickets were off on a new installation, and once turned on they
  still left out findings with a risk under 70 or on a device without a team. Nothing on
  *Tickets* said so. They are now on by default for every open finding.
- **Added.** *Tickets → Sync with CVE*. It says how many open findings have no ticket and
  how many the saved rules leave out, then creates them.
- **Added.** The ticket pass also runs right after *Refresh all feeds now*, not only every
  hour. *Threat intel feeds → Schedule* shows it, with its last result.
- **Added.** The list and the page of a ticket show its CVE, and the page of a CVE or a
  vulnerability lists its tickets.
- **Added.** The *Context* of a finding shows the version of the device.
- **Changed.** Creating many tickets is saved every 500, shows how far it got in *Jobs*
  and can be stopped there.

A policy saved before the update is not changed: press *Sync with CVE* and leave the box
ticked to cover every finding. With Jira or ServiceNow as the ticket system, automatic
tickets stay off until somebody turns them on. Without a saved policy, the first pass after
the update opens a ticket for every open finding.

## 0.111.0 — The scanner is turned on from the console

- **Added.** *Settings → Scanning agents*. **Turn on** starts the scanner on the VEYRS
  server: VEYRS downloads nuclei and its templates, creates the agent and keeps its token.
  No command and no file on the server, on Docker and on a native installation.
- **Added.** The same page lists every agent: allowed targets, what it may run, enable,
  disable, new token, delete, and *Scan now* for one target. An agent for another machine is created there too; until now
  that needed the API, although the documentation said otherwise.
- **Added.** *Settings → SATOM* has a button to turn the scanner on when there is none.
  Saving without one failed with *pick an enabled agent that declares nuclei*.
- **Added.** For a server without Internet, the page takes the two files by upload. nuclei
  is accepted only if it is the exact published file.
- **Added.** While the scanner is on, its templates are renewed every week (on Docker this
  needs the `workers` profile; *Update templates* does it at once).
- **Changed.** On Docker, SATOM sees the address of the server as the source of the scans,
  not an internal address of the container network.

The scanner is off until somebody turns it on, and it scans only its allowed targets.
Docker gains one container, `scanner`, idle meanwhile. The `agent` profile still works.

## 0.110.1 — A sync brings back what was deleted by mistake

- **Fixed.** An asset deleted in VEYRS did not come back with *Sync*: the run said
  *matched* and nothing appeared. A sync started by a person now creates it again, and
  the saved *Match to teams* rule gives it its team. The scheduled sync leaves deleted
  assets deleted. It is a new asset: findings and tickets of the old one stay closed.
- **Fixed.** An asset renamed in VEYRS got a duplicate when its device changed in
  NetBox. A record now keeps the asset it is linked to, links made by hand included.
- **Fixed.** Adding a field from the NetBox explorer emptied the filter the list was
  already syncing with, so the next sync read everything.
- **Changed.** *Match to teams* holds much less in memory on a large estate, shows how
  far it got in *Jobs*, and can be stopped there.
- **Changed.** Syncing a large source again takes about half the memory it did.
- **Changed.** An *Interrupted* job also names lack of memory as a possible cause.

## 0.110.0 — AI gateways with an address of their own

- **Added.** In *AI providers & policy*, an OpenAI or OpenAI-compatible provider has
  *Test connection*: it signs in when the provider needs it and asks the model one word.
  It replaces *Test sign-in*, which passed even when no call could work.
- **Added.** When the Base URL answers 404, the test looks for the right address on the
  same host and saves it. If the model ID is the wrong one, it lists those the gateway
  offers. A provider shared by another organization is only reported.
- **Fixed.** Base URL takes the full endpoint URL a gateway lists
  (`…/chat/completions`), or an address that already ends in `/v1`. VEYRS always added
  `/v1/chat/completions`, so a gateway with another path could not be used. Saved
  addresses keep working.
- **Changed.** The list of providers shows the Base URL.

## 0.109.0 — Sync one device from its own page

- **Added.** On the page of an asset, the card *Synced from …* has *Sync this device*:
  it reads that one device from its source now, NetBox included, and updates the asset
  and its CVEs. The other devices and the schedule of the source are not touched. It
  needs `importer:write`, and it is listed in the *Logs* of the source.
- **Fixed.** In that card, and in the *Device* panel of a ticket, a long field name was
  drawn over its value.
- **Changed.** *Last synced* shows the time, not only the day.

## 0.108.1 — The Documentation link opens the documentation installed with VEYRS

- **Fixed.** On an installation, *Documentation* sent you to GitHub: it needed Internet
  and showed the last release published there, not the version you run. The Docs Center
  of the installed version is now part of the installation, native and Docker, and the
  link opens it on the same address as the console, under `/docs-center/`.
- **Changed.** A native update replaces the GitHub address in the nginx site that the
  installer wrote. A `DOCS_URL` of your own is kept.

If the pages cannot be built during an update, the update goes on and the link keeps
opening GitHub. The Docker console image grows by about 27 MB.

## 0.108.0 — Accept the risk of a CVE, with its controls and its tickets

- **Added.** In *Findings* grouped by CVE, the CVE opens its own page. There,
  *Accept risk…* accepts it on every affected asset and *Re-score…* scores all of
  them again with the controls you tick.
- **Added.** *Accept risk…* asks for the compensating controls, from the same list
  as *Re-score…*, also on the page of one finding. The risk is scored with them.
  *Change the acceptance…* and *Withdraw the acceptance…* are there too.
- **Added.** *Assets with accepted risk* on the executive and technical dashboards:
  how many, with which controls, and which ones need a review.
- **Added.** The board of *Tickets* has a *Risk accepted* column, and *Hide accepted
  risk*. The ticket goes to *Done* when the asset is upgraded or removed, and back
  to *Open* when the acceptance ends.
- **Added.** With automatic tickets on, a pass every hour, after the CVE feeds, opens
  a ticket for each finding that qualifies and has none. The first pass after the
  update covers the existing backlog: preview the policy if you do not want that.
- **Changed.** Accepting a risk no longer cancels its ticket. A CVE accepted on every
  asset has no open risk score.
- **Changed.** Automatic tickets do not open again a ticket that a person cancelled.
- **Fixed.** An upgrade did not close a finding whose risk was accepted.
- **Fixed.** Findings and tickets of a deleted asset stayed open. The first hourly pass
  after the update also closes those of assets deleted before.
- **Fixed.** The page of a finding offered *Create ticket* when it already had one. It
  shows the ticket now.

Run `veyrs init-db` when you update: it adds `findings.accepted_controls`.

## 0.107.0 — Settings → Sync schedule: everything VEYRS reads on its own

- **Added.** *Settings → Platform → Sync schedule* lists every automatic read in one
  place: asset sources, NVD, EPSS, KEV and CWE, scanner and ITSM connectors, and
  the feeds, directories, clusters and connectors of the modules. Each row says
  how often, the last success, the next one and whether it failed or is late,
  with a link to change it and to its log.
- **Added.** Scanner connectors and ITSM connectors (Jira, ServiceNow) are read on
  a schedule: *Sync automatically*, from every hour to every week, or only by
  hand. The default is one day, **also for the connectors that already exist**: an
  enabled scanner connector with allowed scans starts to import them, which can
  create findings and tickets. Set *Only by hand* to keep the old behaviour. The
  ITSM read only updates the remote status shown in VEYRS. Run `veyrs init-db`
  when you update. In Docker it needs the `workers` profile.
- **Added.** *Edit* on a scanner connector: until now the console could not enable
  one after creating it.
- **Changed.** Refreshing the status of the tickets of an ITSM connector stops
  after five failures in a row at the start, instead of waiting for each one.
- **Changed.** A scanner sync in which every scan failed no longer counts as the
  last sync.
- **Fixed.** An asset source that had never synced and failed waited a whole
  interval before trying again; now it is an hour.
- **Fixed.** Two syncs of one scanner connector at the same time imported the same
  export twice.

## 0.106.0 — Asset sources sync on a schedule, and each has its log

- **Added.** *Sync automatically* on every asset source that VEYRS reads (NetBox,
  JSON API): from every hour to every week, or only by hand. The default is one
  day, also for the sources that already exist. Run `veyrs init-db` when you
  update. In Docker it needs the `workers` profile.
- **Added.** *Logs* on every asset source: each sync of that source, automatic or
  by hand, with who started it, what changed and why it failed.
- **Added.** The list shows the next sync, and says so when the last attempt
  failed or a sync is late.
- **Fixed.** After an upgrade recorded in NetBox, the version shown on the asset
  stayed at the old one when it came from a custom field that is not mapped or
  from the platform name.
- **Fixed.** Two syncs of one source at the same time could create an asset twice.

## 0.105.1 — IP blocking: names of the connections

- **Changed.** *Where* no longer repeats the type of a connection whose name
  already says it.
- **Fixed.** A renamed connection kept its old name in the lists of addresses.

## 0.105.0 — IP blocking: a site at Cloudflare or an address at the firewall

- **Added.** *Block destination IP* asks what to block: a site by its name, at
  Cloudflare, or an IP address, at the firewall. A name that does not go through
  Cloudflare shows *Not blocked*, with the reason.
- **Added.** OPNsense can be connected, for sources and destinations: VEYRS keeps
  the members of two aliases that your block rules use.
- **Added.** The never-block list takes sites as well.
- **Changed.** `ip_blocks.ip` holds up to 253 characters. Run `veyrs init-db`
  when you update.
- **Fixed.** A stored token no longer stays with a connection whose type changes.
- **Fixed.** The list of network destinations names the two Cloudflare hosts this
  module contacts.

## 0.104.1 — IP blocking: a custom date

- **Added.** *Custom date* when an address is added or edited: the block ends on
  that date and time. In the API, `until` instead of `hours`.

## 0.104.0 — IP blocking: edit an address, and blocks with no end

- **Added.** *Edit* on both pages: the reason and the end, which may also be
  earlier. The device takes the new end, and the list shows who edited it.
- **Added.** *No end*: the address stays blocked until somebody removes it. It
  has to be chosen; one day is still what the dialog proposes.
- **Changed.** `veyrs init-db` drops NOT NULL from a column whose model came to
  allow NULL. Run it when you update.
- **Fixed.** `veyrs init-db` could wait for itself, and fail after a minute,
  when it changed a table that has a partial index.

## 0.103.0 — IP blocking: manage the list of addresses

- **Changed.** *Block source IP* and *Block destination IP* are the same page:
  *Add IPs*, *Update*, *Export*, *Remove*, with the same columns and history.
- **Added.** Add up to 100 addresses at once, and remove the selected ones.
- **Added.** *Added by* and *Removed by* are columns, and the search finds an
  address by who added it.
- **Added.** Addresses can be added before a device is connected. They show *Not
  in force*, and the first connection that can enforce them takes them up.

## 0.102.3 — IP blocking: FortiGate or Cloudflare, one is enough

- **Changed.** *Connect FortiGate* and *Connect Cloudflare* are two buttons, each
  with only its own fields, and the pages say that one of the two is enough.
- **Changed.** The dialog that blocks a source also shows the option that is not
  connected, as optional.

## 0.102.2 — IP blocking: update the list on demand

- **Added.** *Update* on *Block source IP* and *Block destination IP*: applies
  what is pending, reads every connected device now and refreshes the list,
  instead of waiting for the next run of the job.
- **Changed.** *Connect one* only appears while nothing is connected.

## 0.102.1 — IP blocking: source and destination apart, and export

- **Changed.** *Network security* has two pages, *Block source IP* and *Block
  destination IP*, instead of one page with a filter.
- **Added.** Both lists have an *Export* menu (CSV, Excel, Word, JSON, PDF) with
  every row the filters select.

## 0.102.0 — Block and unblock addresses by hand

- **Added.** *Network security › IP blocking*, an optional module, off by
  default: see the blocked addresses, block one and unblock one, as the source
  or as the destination of the traffic, on FortiGate and at Cloudflare (source
  only). Every block has a reason and an end, and counts as *Blocked* only once
  the device confirms it. It needs neither Sentinel nor AI. See
  [IP blocking](functional/ip-blocking.md).
- **Added.** The built-in role *IP Blocker*, the only one besides the
  organization administrator that can use it. The connections and the
  never-block list stay with the administrator.
- **Changed.** Somebody whose role does not read dashboards starts on the first
  page they can read, instead of on "Access denied".

## 0.101.2 — What each role can do, where you choose it

- **Added.** An (i) beside each role in *Add user*, *Edit user*, the roles
  somebody gets in another organization and *Settings › Access › Roles*. It shows
  what the role can do, what it cannot, what it only reads and its permissions,
  for the roles you create too. Same text as the documentation.
- **Changed.** *Add user* lists the roles instead of a drop-down, and none is
  chosen for you: before, whoever did not look at it created an *Asset Owner*.
- **Fixed.** *Access › Roles* counted a permission twice when a role listed it
  twice, and showed 1 for the role that has them all.

## 0.101.1 — What each role can do, in the documentation

- **Added.** *Permissions and built-in roles* has a section for each of the
  fourteen roles: what it is for, what it can do, what it cannot, what it only
  reads, and its permissions. It is generated from the code. In the Docs Center
  an (i) beside each role, in every table of roles, shows that section on hover,
  click or keyboard.
- **Fixed.** Two role descriptions promised more than the role allows. *SOC
  Analyst* cannot propose a Sentinel action, and *Asset Owner* cannot accept a
  risk. The permissions did not change.
- **Fixed.** `init-db` refreshes the description of a built-in role even when
  its permissions are the same.

## 0.101.0 — Several organizations in one installation

- **Added.** *Settings › Platform › Organizations*, for platform administrators:
  create an organization with its first administrator, suspend it and open it
  again. Suspending signs everybody out, refuses every sign-in, API key and
  agent, and stops its scheduled work; nothing is deleted. Before, an
  organization could only be created with `veyrs bootstrap` on the host.
- **Added.** The same person can work in several organizations with one account.
  A platform administrator gives somebody of the main organization access to
  another one, with the roles they need there. They sign in once, with one
  password and one second factor, and choose the organization at the top of the
  page. Only one organization is open at a time.
- **Added.** A platform administrator decides, per organization and section,
  whether its settings are its own or those of the main organization: deadlines
  and escalation, risk profiles, upgrade paths, AI providers and policy, module
  settings, asset catalog, automatic tickets and the risk register switch. A
  shared section follows the main one and is read-only; the organization's own
  values are put aside and come back when sharing stops. Findings, inventory and
  users are never shared.
- **Added.** An asset source, scanner, agent, event source, XDR or ITSM connector
  can be assigned to another organization. It moves with its configuration and
  its credential and starts from zero there. What it had already brought in
  stays where it was, and the original no longer works.
- **Changed.** Every organization has its own audit trail of all of this, and the
  main one records it too.
- **Fixed.** Somebody with `user:write` but no administrator role could set the
  password or change the e-mail of an administrator, and so take over the
  account. It is now refused unless they hold every permission that account has.
- **Fixed.** Creating a risk profile, an escalation policy or an assignment rule
  and deleting an SLA policy left nothing in the audit log.

## 0.100.0 — Rows per page under every table

- **Added.** Every table with more than 10 rows has **Rows per page** at its foot:
  10, 25, 50, 100 or 200. The choice is kept in the browser and applies to every
  table. Lists that the server pages ask it for that many rows; tables that
  already hold all their rows show them a page at a time. *Findings* grouped uses
  it for the groups and for the findings inside each group. Export and print
  still cover every row of a table, not only the page on screen.
- **Fixed.** *SLA events*, *Workflow runs*, *Feed runs*, *AI audit* and *Import
  runs* stopped at their newest 40 or 50 rows, the findings of an asset at 25,
  the scanner jobs at 12 and *Users* and *Teams* at 100. They can now be read to
  the end (*Users* and *Teams* load up to 500, scanner jobs up to 200).
- **Changed.** The pages of *Recent changes*, *Cases*, *Alerts*, *Identity ›
  Principals* and the controls of a framework use the same foot as every other
  list, and their page is in the address bar.

## 0.99.0 — Edit many assets at once

- **Added.** Select assets on the *Assets* list and press **Edit selected…** to
  set exposure, data classification, criticality, environment, owner, team,
  business service and location on all of them, and to add or remove
  compensating controls and tags. Fields left at *Leave unchanged* are not
  touched. It replaces *Assign to team…* on that list. Open findings are
  re-scored when a risk input changes.
- **Added.** `POST /api/v1/assets/bulk-assign` takes those fields:
  `exposure`, `data_classification`, `criticality`, `environment`,
  `business_service_id`, `location`, `add_tags`, `remove_tags`, `add_controls`,
  `remove_controls`. The answer also lists `unchanged` assets, which no longer
  count as `changed`.
- **Fixed.** A bulk change of assets did not say in the audit log which assets
  it touched or what they had before. Each changed asset now has its own
  `asset.update` entry with the old and the new values.

## 0.98.6 — A longer SLA deadline clears the breach

- **Fixed.** When a finding's SLA is recomputed and its new deadline is in the
  future, `sla_breached` and the escalation level are cleared. Before, a finding
  that was already overdue kept counting as breached after its policy was
  extended, and never breached or escalated again at the new deadline. Past
  breaches stay in the SLA event log; tickets follow on the next hourly tick.

## 0.98.5 — Search in Settings

- **Added.** A search box at the top of the Settings menu. It finds pages, their
  tabs and what is on them: *NVD API key* leads to *Threat intel feeds ›
  Schedule*, *mfa* to *Password policy*. Enter opens the first result, Escape
  clears. Pages switched off on this installation are not listed.

## 0.98.4 — Saving an SLA policy logs only the deadlines that moved

- **Fixed.** Saving an SLA policy re-applies it to every open finding and wrote
  one `set` SLA event for each, even when nothing changed. The event is now
  written only when the finding's policy or deadline changes. The same holds
  when a risk acceptance ends. Deadlines are computed as before.

## 0.98.3 — Each compensating control says when it applies

- **Added.** An (i) next to every compensating control, in the asset editor,
  *Settings › Asset catalog* and the Re-score dialog of a finding: what it is,
  when it counts and examples (`description`, `applies`, `example` in
  `GET /api/v1/assets/catalog`). *Network segmentation* now says that firewall
  rules count when they limit who can connect, and that being on the internal
  network does not (that is Exposure = Internal).
- **Fixed.** Help panels stay inside the window and next to their (i). In a
  dialog one that opened upwards covered its icon, and on a scrolled *Asset
  catalog* it could land off screen (since 0.97.5). The documentation's line
  references to `console.css` were stale since 0.97.2.

## 0.98.2 — Re-score dialog: plain Recompute button, controls in a grid

- **Fixed.** In the CVSS calculator of a finding, *Recompute only* looked like
  the primary action next to *Save re-score* (an empty button class falls back
  to primary). The compensating controls now sit in a grid instead of one long
  column, and the live preview shows base, environmental and severity on one
  row.

## 0.98.1 — Tier examples behind an (i) on Settings › Asset catalog

- **Changed.** Each classification and exposure tier's examples are a field of
  their own (`example` in `GET /api/v1/assets/catalog`). *Settings › Asset
  catalog* keeps only the definition in the editable box and shows the
  examples behind an (i) next to the tier name, on hover, keyboard focus or
  tap. The asset editor's and the asset page's (i) show both.

## 0.98.0 — Re-score opens the CVSS calculator of the finding

- **Added — environmental re-score.** *Finding → More → Re-score…* opens a
  calculator on the finding's own base vector, in its own version (CVSS 3.x
  stays 3.x, 4.0 stays 4.0; the two are never converted). Only the
  Environmental metrics are edited (CR/IR/AR and the modified base metrics),
  prefilled from the asset: segmentation or "not reachable" lower the attack
  vector, a WAF/IPS raises the attack complexity (3.x) or attack requirements
  (4.0), MFA raises the privileges required, data classification sets CR/IR
  and criticality sets AR. A reason is mandatory. Controls can be added to the
  finding on top of the asset's own. The risk engine then scores the
  environmental number in the technical group, reads the modified attack
  vector and privileges in the exposure group, and does not credit a control
  whose metric is already modified in the vector (counted once).
- **Added — ✦ Propose with AI.** The inventory suggestion first, then the
  model (capability `risk_explanation`, so `risk:read` is enough) for the
  metrics the facts support, each with a one-line rationale. Nothing is
  applied until the analyst saves; the proposal is stored next to the decision
  and every metric where the analyst chose differently is recorded.
- **Added — exception to the KEV floor.** A known-exploited finding still never
  drops below the KEV floor of its risk profile, unless whoever re-scores it
  (`risk:write`) approves a dated exception with its own reason (at most 366
  days). The maintenance tick marks a lapsed exception and re-scores the
  finding, so the floor applies again on the day after.
- **Added — Compensating controls report** (`#/env-rescores`, menu entry under
  *Recent changes*; CSV download): base and environmental CVSS, risk, asset and
  finding controls, reason, author, where the analyst overrode the AI, and
  every KEV-floor exception with approver and end date.
- API: `GET/PUT/DELETE /findings/{id}/environmental`,
  `POST /findings/{id}/environmental/preview`,
  `POST /findings/{id}/environmental/propose`,
  `GET /findings-environmental/report?format=json|csv`. New nullable column
  `findings.environmental` (JSONB).

## 0.97.5 — Tier definitions behind an (i)

- **Changed.** In the asset editor the classification and exposure choices
  show only the tier name; the definitions and examples sit behind an (i)
  next to each label, shown on hover, keyboard focus or tap. The asset page
  carries the same (i) on its *Data classification* and *Exposure* rows. A
  help panel that would run off the bottom of the window opens upwards.

## 0.97.4 — Tier definitions readable in full

- **Fixed.** *Settings › Asset catalog* showed each tier's definition in a
  one-line field that cut it off; it is now a two-line text area.

## 0.97.3 — Built-in definitions for classification and exposure

- **Added.** Each data classification and exposure tier ships a definition
  with an example, shown in the asset editor next to the choice and in
  *Settings › Asset catalog*. A tenant's own text replaces it; clearing that
  text brings the built-in definition back (see the user manual, §5).

## 0.97.2 — SLA policies are edited in the console

- **Added.** *Settings → SLA & Policies → SLA policies*: a click on a policy
  opens it for editing, and *New SLA policy* uses the same form. Every value of
  a policy is a field: the three deadlines (fix, triage, verify, in hours or
  days), the warning point, business hours, the escalation ladder, priority,
  enabled, description, and the conditions (severity, exposure, asset
  criticality, environment as checkboxes; KEV; minimum CVSS, EPSS and VEYRS
  risk). Condition keys the form does not show (`asset_type`, `max_*`) and
  values outside the shipped lists are kept on save. Users with `sla:admin` can
  delete a policy other than the fallback. The list now shows triage, fix and
  verify deadlines, the warning point and the escalation ladder.
- **Fixed.** Until now the console could only create a policy from a JSON
  conditions field. Changing a deadline needed the API.

## 0.97.1 — Control names in capitals

- **Fixed.** The asset editor and Settings › Asset catalog wrote the
  compensating controls WAF, IPS, EDR and MFA as "Waf", "Ips", "Edr", "Mfa".

## 0.97.0 — Edit an asset's business context on the asset

- **Added — Edit on the asset page.** Owner (the person responsible for the
  device), team, business service, criticality, data classification,
  exposure, environment, location, compensating controls and tags, in one
  dialog. Every picker offers what the tenant set up: people, teams, business
  services and the asset catalog. Only changed fields are sent, so the audit
  entry names what moved; risk-relevant changes re-score the open findings as
  before (`PATCH /api/v1/assets/{id}`).
- **Added — Settings › Asset catalog** (`GET/PUT /api/v1/assets/catalog`;
  read `asset:read`, write `settings:write`, audited `asset.catalog.update`).
  A description per data classification and exposure tier (shown next to the
  choice in the editor), the tag list the editor offers, and the compensating
  controls with the reduction the risk engine gives each. Business services
  keep their own page.
- **Not changed, on purpose — the tiers.** Classification and exposure stay
  the four built-in values: each is a weight in the risk engine and
  `internet` drives the KEV floor and every internet-facing count, so a new
  value would score at a silent fallback. A new tier is refused (422).
- **Fixed — the asset page showed ids.** Owner and business service are shown
  by name (`business_service_name` on the asset detail); empty controls say
  that exposure risk gets no reduction.

## 0.96.0 — New installs and updates give the API its own database role

- **Security (SEC-08, R-05 fixed).** The non-owner database role of 0.94.0 is
  now the default instead of an operator step:
  - `install.sh` step 6b creates `<owner>_api`, adds its `pg_hba.conf` lines
    where the distribution needs them, writes `.env.api` only after the role
    has logged in, appends `VEYRS_API_DB_ROLE` to `.env` and grants it
    (`veyrs api-role --apply`). The step runs on every update too
    (`veyrs-setup.sh` and the console's Software update call `install.sh`), so
    an existing install with a local database is moved off the owner role by
    its next update. An existing `.env.api` keeps its password.
  - Docker: `VEYRS_DB_API_PASSWORD` (generated on install, added to an older
    `docker/.env` on its next `up`, bundled database only); `init.sh` creates
    or re-passwords the role as `postgres` before init-db, and `entrypoint.sh`
    switches `api`, `jobs`, `ingest-worker` and `soar-worker`
    (`VEYRS_DB_CONNECT_AS=api`) to it once it can connect
    (`veyrs.services.db_roles`).
  - Not automatic where the installer holds no login that may create roles:
    `--skip-postgres` and `compose.external-db.yaml`
    ([hardening, SEC-08](security/hardening.md#sec-08-the-apis-database-role)).
- **Changed.** `init-db` reports a missing API role instead of failing (a
  restore onto a fresh database server; re-running the installer creates it).
  `scripts/backup.sh` also keeps `.env.api`.

## 0.95.0 — Advisories raise tickets and register their CVE

Finished from the 0.88.0 work that was never merged (branch
`wip/0.88.0-advisory-tickets`), rebased onto 0.94.1.

- **Added — every finding an advisory raises gets its remediation ticket.**
  Create and *Check the inventory again* open (or reuse) the ticket of each
  affected asset's open finding, whatever the auto-ticket policy says: a
  person entered the advisory. In external ticketing mode a TLP:AMBER,
  AMBER+STRICT or RED advisory raises no issue outside VEYRS and says so.
- **Changed — an advisory registers a CVE that VEYRS does not know yet.** A
  stub CVE row (identifier only, source `vendor-advisory`, state `RESERVED`,
  like the KEV feed's stubs) replaces the provisional `advisory:<CVE>`
  vulnerability. When NVD publishes the CVE it fills that same row, and
  correlation keys on the same CVE, so it adopts the advisory's finding and
  ticket instead of raising a second pair. Before, the hourly NVD sync could
  correlate the CVE before the relink and leave two open findings per asset.
  Findings of older advisories follow the CVE on their next check.

## 0.94.1 — Backup failures reach a person

- **Added — operations.** `infrastructure/backup/veyrs-alert-telegram.py`, a
  Telegram channel for `veyrs-alert.sh`: installed as `/etc/veyrs/alert-hook`
  with its token and chat ids in `/etc/veyrs/alert-telegram.env` (0600), it
  sends the failed unit and its last journal lines; `--test` sends one test
  message. Standard library only. Until now a failed `veyrs-pgdump`,
  `veyrs-pgverify` or `veyrs-replcheck` only wrote a `crit` journal line when
  no mailer or hook was configured.
- **Fixed — repository.** `.env.api` (the SEC-08 URL, a secret) is ignored by
  git; 0.94.0 left it showing as untracked, one `git add -A` away from a commit.

## 0.94.0 — The API can connect as a role that owns no table (SEC-08)

- **Security.** Until now the API connected as the owner of every table, so one
  SQL injection could disable the audit trigger, drop a policy or set
  `veyrs.audit_prune` and read or delete every tenant's audit trail. The API
  and the workers can now connect as a separate role (`VEYRS_API_DB_ROLE`, URL
  in `/opt/veyrs/.env.api`, read by the API, jobs, ingest, SOAR, responder and
  diagnose units after `.env`). `init-db` and the new `veyrs api-role --apply`,
  run as the owner, grant it DML everywhere and only `SELECT, INSERT` on
  `audit_log`, `ai_audit_log` and `auth_events`, plus default privileges for
  tables created later (`backend/veyrs/services/db_roles.py`).
- **Changed — schema.** The audit prune policies are created `TO` the table
  owner and the append-only trigger's prune exit checks the owner
  (`schema_steps/step_auth.py`). Creating and dropping `security_events` day
  partitions goes through `SECURITY DEFINER` functions with a pinned
  `search_path` (`features/events/schema.py`, `partitions.drop_expired`).
- **Operations.** The owner keeps `init-db`, `sync-schema`, `veyrs maintenance`
  (the prune), backups and the updater. `install.sh` and the Docker stack still
  create only the owner role; the API logs a warning at start-up while it is
  the owner and `veyrs check` names the role. Procedure:
  [hardening, SEC-08](security/hardening.md#sec-08-the-apis-database-role).

## 0.93.6 — The NVD API key can be set in the console

- **Added — console.** Threat intel > Schedule has an **NVD API key** card
  (platform administrators only): paste the free key NVD e-mails you, save,
  remove. Stored encrypted in `installation_settings["nvd_api_key"]`
  (registered in secret storage), never returned, applied from the next NVD
  pull on every node without a restart, audited as `nvd_api_key.update`
  without the value. A console key wins over `VEYRS_NVD_API_KEY`, which still
  works when the console has none. API `GET` / `PUT /api/v1/admin/nvd-api-key`.
  Only the UUID shape NVD issues is accepted. Administration > Network access
  now points at the card.

## 0.93.5 — The console's Documentation link stays on the console host

- **Changed — console.** Documentation (login footer, account menu, footer)
  opened `/documentation`, which redirected to the Docs Center on the product
  site's host. The console vhost now serves the Docs Center itself under
  `/docs-center/` (the same build and files, same content policy) and
  `/documentation` is a same-host redirect to it
  (`infrastructure/nginx-veyrs-console.conf`). The product site keeps its own
  `/docs-center/`; the Docker and `install.sh` consoles are unchanged
  (`DOCS_URL`).

## 0.93.4 — The embedded product pages follow the Docs Center theme

- **Changed — Docs Center.** Capabilities, Architecture, Security and Download
  inside the Docs Center now switch to dark with the rest of it: in the dark
  theme the embedded pages use the Docs Center's dark palette, including the
  panels, callouts and body text that `web.css` hard-codes light
  (`site/build.py EMBED_DARK`, appended to `static/web-embed.css`). The navy
  bands are unchanged; the light theme is unchanged.

## 0.93.3 — The Docs Center's header stays in the Docs Center

- **Changed — Docs Center.** Capabilities, Architecture, Security and Download
  in the Docs Center's header no longer jump to the product site: the four
  pages are rendered inside the Docs Center under `/docs-center/product/`
  (`site/build.py build_product_pages`), from the product site's own builders,
  so the text is the same and has one source. The product stylesheet is
  scoped to the embedded pages at build time (`scope_css`, written as
  `static/web-embed.css`); those pages keep the product site's light design in
  both themes. Their documentation links stay in the same tab. When
  `VEYRS_SITE_LATEST_RELEASE=github` (the `scripts/publish-sites.sh` default)
  the Download page lists the latest release as on the product site.

## 0.93.2 — The documentation overview on the LAN site

- **Changed — product site.** The LAN build now carries `docs.html`, the
  documentation overview the public site has (the six featured cards, "Which
  document do I need?" and the core-document library, in all five locales).
  Its links open the Docs Center in a new tab; the two manuals stay in the
  Docs Center only, so there is still one copy of each (`manual.html` and
  `install.html` keep redirecting there). The footer's documentation column
  starts with "Documentation overview" in both builds. The header's
  Documentation entry still opens the Docs Center. The vhost no longer
  redirects `docs.html`.

## 0.93.1 — The download page names the latest release

- **Changed — download page.** `site/web/build_web.py --latest-release github`
  reads the latest release from the GitHub API at build time and lists it on
  `download.html`: version, publication date, release notes link and every
  asset with its size and direct link. The tag and each asset URL are checked
  against this repository before they are rendered. Without the flag, or when
  GitHub cannot be reached, the page keeps its generic `releases/latest`
  links. `scripts/publish-sites.sh` passes the flag
  (`VEYRS_SITE_LATEST_RELEASE=none` skips it). The site has no script (CSP
  `script-src 'none'`), so the list is as fresh as the last site build.

## 0.93.0 — One Docs Center, the audit findings fixed

- **Changed — one documentation site.** The Docs Center is served under the
  product site at `/docs-center/` (`site/build.py --base`, default
  `/docs-center`; `infrastructure/nginx-veyrs-web.conf` aliases its own
  docroot). The old documentation host redirects there permanently; the
  console's Documentation link and the units' `Documentation=` lines point at
  it. The LAN product site no longer carries its own copies of the manuals
  (`docs.html`, `manual.html`, `install.html` redirect to the Docs Center), has
  no "Open the console" button in its header or on the architecture page, and
  opens every documentation link in a new tab. The public site keeps its
  manuals on the GitHub mirror. Duplicated pages were folded into one home per
  topic; product facts on the site corrected (26 report formats, not 19;
  risk-acceptance expiry, who sets "verified", scheduled jobs, RLS scope).
- **Added — Developer documentation** (`/docs-center/dev/`): a reference
  generated from the code (every file, function, class, endpoint with the
  permissions its dependency tree checks, table with RLS, test with its result
  and line coverage), 16 analysis articles, a checked architecture diagram and
  per-function explanations by a local model (labelled as generated).
- **Security.** A console-chosen git source installs only a tag signed by a key
  the host lists, and the console can no longer set allowed signers (SEC-01).
  API keys die with their creator and never exceed the creator's current
  permissions; expiry capped at 365 days unless the organization allows none
  (SEC-03). Organization MFA applies to single sign-on without a provider
  second factor (SEC-04). A role editor grants only permissions they hold
  (SEC-06). Revoked tokens cannot queue background jobs (SEC-07). The ITSM
  inbound webhook refuses replays and no longer reveals which connectors exist
  (SEC-09). The agent lease token is accepted only in `X-Agent-Lease`
  (SEC-10). The Sentinel feed takes its token in `Authorization` and the legacy
  token-in-path URL is kept out of every shipped access log (SEC-11).
  Security-relevant changes fail with their audit row instead of committing
  without it (SEC-15). Outbound connectors connect to the address they checked
  (no DNS rebinding), OIDC endpoints pass the outbound guard, LDAP certificate
  checks are mandatory in production (SEC-16). A token naming another tenant is
  refused even for superusers (SEC-17). SSO routes use the strict sign-in rate
  limit (SEC-18). The intel-sync and digest units run as `veyrs` with the API's
  sandbox (SEC-05); the off-host dump copy can pin the target's host key
  (`REMOTE_KNOWN_HOSTS`, SEC-14); the Docs Center is served with CSP and HSTS
  (SEC-13). Hidden knowledge articles can no longer be edited, read by
  revision or published by id; assets can no longer reference another
  tenant's owner, team, department or business service; the trust-store probe
  obeys the outbound guard; team-restricted users get the estate-wide refusal
  on capitalised module routers.
- **Fixed — backups.** `scripts/backup.sh` refused every dump of a database
  with `security_events` partitions; `veyrs-pgverify` failed whenever a day
  partition appeared or disappeared, or rows were added, after the dump: it now
  checks the dump's own policies and every row created before the dump. `veyrs secrets
  status/migrate/rekey/gc` now cover every sealed value (module tokens,
  RADIUS/OIDC secrets, the web certificate key, installation secrets).
- **Fixed — scan agent (1.4.0).** A claim refused because active scanning is
  off is named (`X-Veyrs-Refusal: scanning-disabled`) and the agent backs off up
  to 15 minutes, logging only state changes.
- **Added.** Outbound webhooks (admin CRUD, HMAC-signed sender behind the
  outbound guard, retries, a `webhook` channel in the workflow notify step;
  not for the digest). Notification template overrides and asset groups
  (API). Engagement PATCH/DELETE, scan-test `dedupe_config`, import
  `dedupe_config` / `allow_empty`, and a warning on an identical re-upload.
- **Fixed — console and API.** Add intelligence source sent no slug (422);
  security-event configuration shown to holders of the wrong permission;
  finding History and SLA log read the wrong fields; a single-finding
  acceptance's `until` now expires in the hourly tick; ITSM links open the ITSM
  tab; colour literals replaced by tokens; unknown workflow trigger, ticket
  type or priority, non-UUID compliance link and invalid asset update are 422
  instead of being stored or 500; `rm` locale refused; rejecting a risk
  acceptance is audited; notification links are console addresses;
  `POST /tickets` returns its derived fields; `ticket.created` also fires for
  automatic tickets; CVSS help says 4,379 official vectors.
- **Fixed — operations.** Diagnostics knows `veyrs-docker-updater.path`; the
  external-database overlay redirects every service; the root updater reads
  `VEYRS_UPDATE_UPLOAD_DIR`; `veyrs unlock` on an ambiguous address prints the
  candidates; one broken module no longer disables init-db and the other
  recovery commands; the public export accepts generated documentation links
  and the publish harness uses a private temporary directory.
- **Changed.** CLI commands, timers and workers log JSON lines on stderr; six
  endpoints declare typed bodies (unknown keys are 422); SBOM vulnerabilities
  and versions, engagement tests, finding endpoints and GRC exceptions are
  paged; N+1 queries removed from the frameworks list, GRC exceptions and
  Sentinel incidents; test tooling moved to `requirements-dev.txt`; `certifi`
  and `starlette` declared; 13 unused functions removed; stale comments fixed.
- **Tests.** The 16 failures of the 2026-12-19 full run are fixed; new tests
  for every change above.
- **Not changed:** SEC-08 (the API's database role owns the tables) needs a
  role split, documented in `docs/security/hardening.md`.

## 0.92.2 — Nuclei scans of SATOM, measured end to end

- **Fixed — scans of SATOM stay under SATOM's API rate limit.** SATOM's nginx
  allows 50 requests per second per client on `/api/v1/`; nuclei's default of
  150 drew 28 HTTP 429 answers in the first end-to-end scan. Scans queued
  from Administration → SATOM now run nuclei with `rate_limit` 40
  (`SATOM_RATE_LIMIT` in `services/satom_link.py`); the re-scan drew none.
- **Translated — the "Nuclei scans of SATOM" card** in Spanish, German, French
  and Italian (28 strings).
- **Fixed — the public export refused the 0.92 tree.** The developer
  documentation links into pages the Docs Center generates (`dev-*.html`) and
  to its own pages as HTML: the export now keeps those labels as text and
  points sibling links at their Markdown source. The link guard no longer
  reads inline code as a link (a link whose label is code is still
  checked); a test-database example and a code comment that tripped the
  credential and address guards were reworded.
- Measured on environment A, quick profile, both SATOM nodes: 4,824 templates,
  11,472 requests, 98 % completed, 0 matches, 0 HTTP 429 after the fix. The
  remaining ~29 errors per run come from the templates themselves (I/O
  timeouts on slow template requests, templates that need another host or
  a parameter) and appear with or without the limit. SATOM's permission, the scanner
  address and the last scan were read back by SATOM through
  `POST /agents/self/satom`.

## 0.92.1 — The bell follows teams

- **Changed — who gets a notification in the bell.** A person in one or more
  teams now sees in-app notifications about their teams' work only (the
  notified team, or the team the finding or ticket is assigned to). A person
  in no team sees every team's. Administrators see their team's plus the
  notices addressed to administrators (approvals, fallback escalations,
  Sentinel). Notifications about no team (mentions, approvals, the daily
  digest) still reach exactly who they were addressed to.
- Email delivery is unchanged: the bell rule applies to in-app copies only.
- Team-less people only receive team notifications if they hold an
  organization-wide role, and get one copy per event even when the event is
  queued twice (assignee + team, SLA sweep + workflow).
- An organization with no team members keeps the old behaviour: the bell
  shows only what was addressed to you.
- The SLA escalation record still counts only the level's own targets as
  recipients, not the bell copies.

## 0.92.0 — Nuclei scans of SATOM, allowed by SATOM

- **Added — "Nuclei scans of SATOM" on Administration → SATOM.** Pick the
  scanner (an agent that declares nuclei), Quick or Full, and Off / Daily /
  Weekly, and save: VEYRS asks SATOM for permission. SATOM shows the request
  in Settings → Integrations → VEYRS and grants it with one click; until then
  nothing is scanned. With the permission and active scanning on, **Scan now**
  queues one nuclei job per SATOM node and the schedule repeats it. The card
  shows SATOM's answer, where the scans come from, the next scan and the last
  jobs. A permission SATOM revokes cancels the scans not yet started.
- Switching it on adds the SATOM addresses to the scanner's allowlist and
  authorises nuclei on it; switching it off, or turning the SATOM connection
  off, removes exactly what it added. API: `PUT /satom-link/nuclei`,
  `POST /satom-link/nuclei/scan`; SATOM reports its permission to
  `POST /agents/self/satom` with its pairing code (works with active scanning
  off). New module job `satom.nuclei` (every 5 minutes).
- **Added — managed local allowlist for the agent.** The agent also reads
  literal IP addresses from `/opt/veyrs/var/agent/managed-allow.d/*.txt`
  (`VEYRS_AGENT_MANAGED_ALLOW_DIR`) before every job; VEYRS writes the SATOM
  addresses there, so no file has to be edited on the VEYRS node. Networks
  and name patterns are not accepted there.
- The new card's texts are English in this release; the other console
  languages show them in English until their translations land.

## 0.91.0 — "About this section" help on every page

- **Added — an ⓘ beside the title of every section.** Hovering it, focusing
  it with the keyboard or tapping it shows three short paragraphs: what the
  section is for, what it holds, and what you can do there. It covers every
  menu entry and Settings page of the core and of every module, and each
  Administration tab on its own. Pages about a single record (a finding,
  an asset, a ticket) have none: the record is the subject there. Escape or
  a tap elsewhere closes a pinned panel; the icon is left out of print-outs.
  The texts were checked against each page's actual controls.
- The texts are English in this release; the other console languages show
  them in English until their translations land.

## 0.90.1 — XDR as context: host activity on finding and asset pages

- **Added — "Host activity" panel on the finding and asset pages** (XDR module
  on, `xdr:read`). It lists the signals the connected EDR or SIEM reported on
  the asset's host in the last 7 days, grouped by alert (severity, hits, last
  seen), names the XDR detections and chains that involve the host, and links
  to the entity timeline. The host is the asset's `hostname`, which must equal
  the SIEM agent name. Core: the asset page gained the `asset-detail` panel
  slot that finding and CVE pages already had.
- **Fixed — the entity timeline kept the oldest 1,000 signals.** On a host with
  more signals in the window it dropped the most recent ones; it now keeps the
  newest 1,000.

## 0.90.0 — Compliance follows the modules that are switched on

- **Changed — the GRC posture is computed from the modules switched on now.**
  Each automatic collector declares the modules it reads (Security events,
  Cases, Risk register, GRC). With one off the collector is unavailable,
  writes nothing, and its earlier evidence stops counting: it no longer
  shows as fresh on a control, in the posture, in the statement of
  applicability or as evidence an assessor can rely on (it stays in the
  history, marked "Module off"). Per framework the posture now reports the
  controls VEYRS can measure with the current modules, the controls a
  switched-off module would make measurable (per module), and the controls
  that need manual evidence; a banner names the modules that are off.
- **Fixed — the intelligence-feed collector ignored the feeds.** It counted
  only per-tenant threat sources, so an install whose NVD, KEV and EPSS sync
  ran every hour reported "no threat sources enabled". It now reads the last
  successful run of each core feed (plus any enabled threat source) in a
  7-day window. Same fix for the compliance signal `threat_feeds_active`.
- **Fixed — automatic signals changed control states.** The compliance
  engine lifted a `not_assessed` control to `partial` when a signal passed,
  while GRC never does: the same control read "partial" on one screen and
  "contradicting" on the other. Signals now only record evidence, which
  expires after 7 days (it had no expiry and counted as fresh for ever).
- **Fixed — compliance control endpoints did not check the framework's
  owner.** Implementation, links, evidence and chain loaded a control by id
  without checking that its framework is built-in or the caller's own.
- **Changed — with GRC on, a Compliance card opens the framework's GRC page**
  (assessments, evidence, statement of applicability). The coverage page
  stays for installs that run Compliance without GRC.

## 0.89.3 — Compliance cards keep their original spacing

- **Fixed — 0.89.2 widened the gaps inside Compliance cards** (title to
  description 28 px instead of 16, description to publisher 24 instead of
  12): margins do not collapse between grid items. The card paragraphs drop
  their top margin, so the spacing is the pre-0.89.2 one.

## 0.89.2 — Compliance cards line up across a row

- **Fixed — after 0.89.1 a two-line title pushed that card's description
  lower than its neighbours'.** Each Compliance card is now three subgrid rows
  (title, description, publisher): every part starts at the same height
  across a row of cards, and the title strips of a row share one height.

## 0.89.1 — Long card titles are no longer cut off

- **Fixed — a card title that wrapped was clipped by its header strip.** The
  strip had a fixed height (42 px; 54/40/32 px in the atlas, mono and
  sentinel styles), so a two- or three-line title ran out of it. It is now a
  minimum height: one-line titles look the same, longer ones grow the strip.
- **Fixed — Compliance cards squeezed the version into a narrow column** next
  to long names (the Swiss catalogues of 0.89.0). Name and version now wrap as
  one text, and the "v" is only added before a version that starts with a
  number ("v2022", but "SR 128 (1 October 2025)").

## 0.89.0 — Swiss federal frameworks in the GRC library

- **Added — four Swiss catalogues**, read from the official texts on
  2026-12-19 (`features/grc/catalog/swiss.py`):
  - **ISA / ISG** (SR 128, version of 1 October 2025): general measures
    (Art. 6-24), personnel screening, facility security, and the cyber-attack
    reporting duty for critical infrastructure (Art. 73b, 74a-74h: report to
    BACS within 24 hours; fine up to CHF 100,000 since 1 October 2025).
  - **CSO / CSV** (SR 128.51, in force 1 April 2025): exemptions, reportable
    attacks, report content, 14-day completion, 90-day coordinated
    vulnerability disclosure, BACS information sharing.
  - **Si001 v5.1** (5 July 2024, still current on SEPOS): every chapter 4
    requirement (O, P, T, I, S, A, Z) and the chapter 3 principles.
  - **FADP / DSG + DPO / DSV** (versions of 7 July 2025 / 1 December 2025):
    the data-security and accountability articles, DPO Art. 3 one control
    objective per row.
- **Added — "who it binds" on every Swiss row** (`meta.applies`), shown as a
  chip in Governance & compliance: e.g. Si001 S5.2 "Where IT systems are in
  scope", T7.1 "documented deviation allowed (*)", ISA Art. 74e
  "Critical-infrastructure operators".
- **Added — crosswalk**: Swiss rows join the existing concepts (VEYRS
  analysis), so Si001 T4 inherits the vulnerability-scan evidence collector
  and ISA Art. 74e sits next to NIS2 Art. 23. Library version 2026.12.1:
  the next evidence run installs the catalogues.

## 0.87.5 — Only built-in catalogues can be global frameworks

- **Fixed — Compliance listed eight "Tiny" frameworks** (controls T.1, T.2,
  X.1). They were test fixtures written into a production database before the
  suite refused non-`_test` databases; tenant cleanup cascades from
  organizations and never reached them, because a framework with no
  organization is global. Removed from environment A.
- **Changed — a framework with no organization must be built-in**: new
  constraint `ck_compliance_frameworks_global_is_builtin` (applied by
  `veyrs init-db`). A custom framework always belongs to a tenant, so it is
  deleted with it. The CSV-import tests now create tenant-owned frameworks.

## 0.87.4 — Audit Log heads the Reporting menu

- **Changed — Reporting lists Audit Log first**, then Compliance, Report
  catalogue and Schedule.

## 0.87.3 — Report catalogue cards line up

- **Fixed — the parts of the Report catalogue cards sat at different heights.**
  Descriptions, data sources and filter counts differ per report, so each
  card's filters and format buttons started wherever its text ended. Every
  card is now five subgrid rows (title, description, data sources, filters,
  formats): each part starts at the same height across a row of cards.

## 0.87.2 — The comments + sits next to Export

- **Fixed — the + of the Comments card sat in the middle of its header.**
  The 0.86.0 Export menu joins the same header row, and two
  `margin-left: auto` items split the free space between them; the + now
  sits right before Export.

## 0.87.1 — Section exports: every section, readable cells

- **Fixed — every titled section has its *Export* menu.** Cards whose
  content the export did not recognise (the Remediation SLA bars, empty
  widgets) had none, and a card that redraws its header after loading (some
  finding-page cards) lost it. Any element whose class ends in `-row` now
  counts as a chart row, so a new chart exports without being listed.
- **Fixed — exported cells keep the spaces the screen shows.** A risk score
  and its band read `100.0critical`, an SLA state `BreachedAug 12, 2026`;
  now `100.0 critical` and `Breached Aug 12, 2026`. A section with only text
  exports one line per paragraph.

## 0.87.0 — Ticket comments as a conversation: threads, rich text, @mentions

- **Changed — comments live in their own card with a + button.** The
  *Comment…* action in the page header was easy to miss; the Comments card
  now carries the + that opens the editor, and shows the count.
- **Added — a rich editor.** Bold, italic, strikethrough, code, bulleted and
  numbered lists and links, from a toolbar or Ctrl+B / Ctrl+I; Ctrl+Enter
  sends. The body is stored as a small Markdown subset (`**bold**`,
  `_italic_`, `~~strike~~`, `` `code` ``, `[text](https://…)`, `- ` / `1. `),
  so the API, e-mail and the history still read as text; the console escapes
  the body before it applies any formatting.
- **Added — replies.** Every comment has *Reply*; replies sit under the
  comment that opened the thread (one level: a reply to a reply joins the
  same thread). `POST /tickets/{id}/comments` takes `parent_id`; the detail
  returns it on each comment. New column `ticket_comments.parent_id` (run
  `sync-schema`).
- **Added — @mentions.** Typing `@` lists the organization's active users
  (`GET /api/v1/tickets/mentionable`, needs `ticket:write`, not `user:read`).
  A mention is stored as `@[Name](user:<uuid>)`; the person gets a
  `ticket.mentioned` notification (in-app and e-mail, mutable like any other
  event) once — editing a comment notifies only people newly mentioned. A
  mention of someone outside the organization is refused with 422. The
  ticket history records a `mentioned` event.

## 0.86.0 — Export any section where you are; schedule reports to your mailbox

- **Added — an *Export* menu on every section.** Each card with a chart, a
  table or a list of fields, and every list page (Findings, Assets,
  Vulnerabilities, Tickets...), exports to **CSV, Excel, Word, JSON or PDF**
  without leaving the page. The data formats carry the rows exactly as shown
  (a list: every row its filters select, up to 10,000); the PDF is the
  browser printing that section, so it is the screen, charts and colours
  included, not a re-drawn report. New route `POST /api/v1/exports/section`;
  every export is audited as `report.exported`.
- **Added — Word (`docx`) as a report format** for the report catalogue, the
  fixed-report API and scheduled reports.
- **Added — *Reporting → Schedule*.** Anyone with `report:read` schedules a
  report (daily, weekly or monthly, at a local time) delivered to their own
  mailbox; `report:write` may add colleagues and manages every schedule. The
  e-mail now carries the file as an attachment (up to 10 MB) and goes out when
  the report is generated, not at the next hourly tick. Schedules and their
  history moved here from the report catalogue.
- **Removed — the *Reporting → Reports* page** (fixed reports and the
  builder). Their API routes stay for API clients.
## 0.85.2 — Remediation SLA as bars per severity, not a ring

- **Changed — the Remediation SLA dashboard widget shows inside vs late
  instead of a ring.** A ring at 95 % with a 90 % target tick looks full
  whatever happens, and 0.84.4 only scaled it up. The widget now shows the
  percentage with its distance from the target ("5.8 pts over the 90 %
  target"), one bar split into on-time (green) and late (red) with the target
  marked, and one row per severity with its own bar, percentage and late
  count; each late count opens the late findings of that severity. In a
  quarter-width card (Executive) the per-severity rows are left out.
- `vm.sla` data gains `breached` and `by_severity` (`severity`, `total`,
  `breached`; findings without a severity are `unrated`) from one grouped
  query; `ratio`, `value`, `total` and `hint` are unchanged.

## 0.85.1 — Jobs sits at the foot of the sidebar, beside Settings

- **Changed — *Jobs* left the *Reporting* group.** It is now an icon link on
  the same row as *Settings*, at the foot of the sidebar (tooltip "Jobs"). In
  the collapsed icon rail it stacks under the Settings icon. Ctrl-K still
  finds it.

## 0.85.0 — Ticket Detail shows the device; external links fold away

- **Changed — the ticket *Detail* card spans the whole row in two columns:**
  the ticket on the left, the device on the right. The device column shows the
  asset (name, type, hostname, FQDN, IPs, operating system, location,
  environment, criticality, exposure, team, open findings, source, external
  ID) and then every field each asset source synced about it (NetBox, a
  scanner, an agent...), with the raw payload folded — the same view as the
  asset page. A group ticket lists its devices, one fold each, loaded when
  opened, so a group of any size stays light.
- **Changed — the *External links* card is gone.** When the ticket was pushed
  to Jira or ServiceNow, the links appear folded under *Next states*;
  otherwise nothing is shown.
- **Fixed — external links read the fields the API sends** (`remote_url`,
  `remote_key`, `remote_status`, `last_error`, connector named from
  `connector_id`). The remote key was never a link and *Synced* was always
  empty.

## 0.84.4 — Posture dashboard rows without holes; the SLA meter fills its card

- **Fixed — posture dashboards no longer leave holes in their rows.** Four S
  widgets in a three-per-row grid pushed the fourth next to a chart, where it
  stretched into a tall empty card, and the next M widget (Remediation SLA)
  sat alone with half of its row empty. Each row now fills its 12 columns: a
  run of S widgets shares its row evenly (four → quarters, two → halves) and
  the last card of a row that cannot take the next one widens to the end.
  Cards of a row share its height.
- **Fixed — the Remediation SLA meter scales with its card** (container query:
  ring 72–168 px, value 22–40 px) and sits centred, instead of a fixed 104 px
  ring in the corner of a half-width card.

## 0.84.3 — Exploitability timeline as ordered steps

- **Changed — the timeline under *Priority breakdown* (finding page), and on
  the CVE and finding intelligence pages, is a row of ordered steps instead
  of a proportional time axis.** A CVE's events cluster years apart, so the
  axis was mostly empty with overlapping dots readable only on hover, and its
  text grew with the card width. Each step now shows the event, its date and
  its source; the time between steps is printed on the line (*+11 days*,
  *+3 yrs*); same-day events share a step and consecutive EPSS readings are
  one step with the latest value and the range. Many steps scroll sideways.

## 0.84.2 — Sidebar: VuMa, and sub-items that fit their label

- **Changed — the *Posture dashboards* entry *Vulnerability management* is
  now called *VuMa* in the sidebar.** The dashboard keeps its full title.
- **Fixed — the hover and selected highlight of a sidebar sub-item covered
  only its first line.** Sub-items were a fixed height, so a label that wraps
  (*Natural-language search*, *Known-good behaviour*) spilled out of the
  highlight. They now grow with the label, in every console style.

## 0.84.1 — Posture dashboard charts drawn in colour again

- **Fixed — *Detected vs remediated* on the posture dashboards was a black
  shape.** It now uses the overview's chart: detected columns above the zero
  line, remediated below, with the legend, net figure and *Show data*.
- **Fixed — *Security events* drew an empty window as a dotted black line.**
  A window with no events now says so; when there are events the line has no
  unstyled dots.

## 0.84.0 — Tickets remember what you pick

- **New — your Tickets picks are saved.** Board or List, type, priority, team,
  *Show sub-tickets*, and in the List also the state and the sort, are saved
  on your account the moment you pick them (no button), and follow you to any
  browser. Every Tickets page opens with them: the *Tickets* menu entry, Board,
  List and *Remediation / Changes / Incidents* (those change only the type).
  Search text is not kept. *Clear filters* in the List clears them.
- **New — Team filter in the ticket List**, so the team you pick on the board
  carries over.
- **Changed — no "Save as my default" button on the ticket List**: it saves
  on its own now. (The button from 0.83.0 stays on every other list.)
- **Fixed — a default saved on the ticket List in 0.83.0 was never used**:
  `#/tickets` always opened the board.

## 0.83.1 — Findings filters and the layout toolbar on one row

- **Changed — one row.** The filter selects and the Grouped/List · Group by
  toolbar share one line (it wraps only when the screen is too narrow for both,
  below about 1500 px). *Expand all* / *Collapse all* are icon buttons with
  their name as tooltip, so the row fits a 1600 px screen; every control in it
  is 32 px high on the same centre line.

## 0.83.0 — Each person can save how a list opens

- **New — Save as my default.** On every list (Findings, Assets, Tickets,
  Vulnerabilities…) the button stores what is on screen — filters, Grouped or
  List, Group by and the sort order — in your profile
  (`preferences.list_defaults`, `PATCH /auth/me/preferences`, merged per list).
  Opening the list from the menu then shows it that way, on any browser. When
  the screen already matches your default the button reads *Remove my
  default*. *Clear filters*, *Clear all* and *Saved view: none* still show the
  bare list (`?clear=1`), and a link that carries its own filters opens as the
  link says. Bounded: 100 lists, 2000 characters each.

## 0.82.0 — Tickets open as a board

- **Changed — *Tickets* opens the kanban board.** `#/tickets` is now the board
  (columns = states, Jira-style); the table moved to *List* (`#/tickets?view=list`).
  A *Board | List* switch sits at the top of both, and the menu reads *Board*,
  *List*, *Remediation*, *Changes*, *Incidents* (the last three open the board on
  that type). Links with paging, sorting, a state or a saved view still open
  the table; old `#/ticket-board` links still open the board.
- **New — quick filters on the board:** search, type tabs, priority, team and
  *Show sub-tickets*. They narrow every column.
- **Changed — compact cards.** Title first, then chips (group *open/total*,
  due date in red when late), then the reference (coloured by type), a
  priority mark and the team's initials. *Move…* is the ⋯ in the corner.
  Each column scrolls on its own and fills the screen height.

## 0.81.0 — Findings: column filters in the grouped view, selects instead of chips

- **New — the grouped Findings view filters by column.** Severity, the name
  column (search), Risk, EPSS, CVSS, SLA, Owner and Age carry their filter in
  the header, as the List layout has since 0.78.0. Grouped is the default
  layout, so the filters were hidden for most readers until now. Below 1200 px
  the CVSS and Owner filters move back to the bar (their columns are hidden
  there), and below 768 px all of them do.
- **Changed — no more saved-view chips.** *Critical, internet-facing*, *Known
  exploited (KEV)*, *Past its SLA* and your own pinned views are now a
  *Saved view* select at the start of the filter bar, on every list that has
  saved views. Exposure and KEV are now selects in the Findings bar as well, so
  every one of those starter views can also be built from the selects.
- **New — Expand all / Collapse all** in the grouped view, for every grouping
  (CVE, asset, team, severity).

## 0.80.1 — Ticket board fits the screen

- **Fixed — board column heads.** In the *All* tab the Open column read the
  meaning of six states in a row; each head now explains its own state (the
  legend still lists every state). Columns are narrower (200 px minimum) so the
  six of them fit a 1600 px screen without scrolling sideways.

## 0.80.0 — Tickets grouped by vulnerability, closed by the evidence, on a board

- **New — remediation tickets are grouped.** A finding's ticket is now a
  sub-ticket of one parent per vulnerability and team ("Remediate CVE-… on N
  assets"); the parent carries the highest priority and the nearest deadline
  of its open sub-tickets. Resolving or cancelling the parent does the same to
  its open sub-tickets; the last sub-ticket closing resolves the parent; a
  sub-ticket reopened reopens it. `python -m veyrs group-tickets [--backfill]
  [--apply]` files the tickets created before this release (dry run default).
- **New — a sub-ticket closes on its own when its finding does, with the
  reason.** A re-import that no longer sees the finding, the installed version
  leaving the CVE's range (the reason names the new version), a verified
  change, or a person closing/verifying the finding resolve it; false
  positive, duplicate and accepted risk (also through a risk acceptance)
  cancel it. Logged on the ticket as `closed_by_finding`. Until now a finding
  closed by a scan left its ticket open forever.
- **Changed — automatic ticketing has no cap.** The per-hour budget
  (`max_per_run`) and the 2,000-row backfill ceiling are gone; every finding
  the policy covers gets its sub-ticket. A finding that gains an owner later
  (asset given a team) is evaluated again.
- **New — Tickets → Board** (`#/ticket-board`): one column per state (Open,
  In progress, On hold, Verifying, Done, Cancelled; Change has its approval
  columns), what each state means on the column and in a legend, the type as
  a tab, groups only unless *Show sub-tickets*. Drag a card, or use *Move…*;
  only the moves the ticket's lifecycle allows are offered.
- **New — comments can be edited and deleted.** Your own always; someone
  else's per the new setting (Automation → Tickets → *Ticket comments*):
  only the author (default), the author and ticket administrators, or anyone
  who can work tickets. The previous text stays in the ticket history
  (`comment_edited` / `comment_deleted`) and every add/edit/delete goes to the
  audit log. API: `PATCH`/`DELETE /tickets/{id}/comments/{comment_id}`,
  `GET`/`PUT /tickets/comment-policy`.
- **Fixed — the ticket page showed comments and history with no date and no
  author** (the console read field names the API never sent).
- **Fixed — ticket deadlines never followed their finding's SLA.**
  `sync_due_dates` existed but nothing called it; the SLA sweep now does, and
  refreshes every group in one query.
- `GET /tickets` takes `top_level` and `parent_id`, and returns `parent_id`,
  `is_group`, `children_total`, `children_open` and `allowed_transitions`.
  Ticket metrics no longer count group parents.
- Schema: four columns on `ticket_comments`, two indexes on `tickets`
  (`sync-schema`).

## 0.79.0 — Connect SATOM with a switch, its addresses and a pairing code

- **New — Administration → SATOM.** Tick *Enabled*, list the IP of each SATOM
  node and save: VEYRS shows a pairing code once, which SATOM (Settings →
  Integrations → VEYRS) uses to report its installed software — OS
  components, its Python packages and its browser assets — to
  `POST /agents/self/inventory`. The code is the token of an inventory-only
  agent with no tools, limited to the listed addresses; it works with active
  scanning off. Off disables the agent; on re-enables it with the same code;
  *New pairing code* retires the old one. API: `GET`/`PUT /satom-link`,
  `POST /satom-link/code`.
- **Fixed — an agent's inventory report left no trace on the agent.** It
  assigned `last_seen_at`, which is not a column, so nothing was stored. The
  last report (time, target, item count) is now kept in the agent's `meta`.

## 0.78.1 — A filter change keeps the layout

- **Fixed — filtering in the List layout jumped to Grouped.** Applying any
  filter rebuilt the address without `layout` (and `by`), so the list fell
  back to Grouped; with 0.78.0's header filters that hid the very control the
  user had typed in. Both now survive a filter change.

## 0.78.0 — Findings: a filter on every column (tester inbox SI-0043)

- **New — every Findings column filters from its header** (List layout):
  Title, Severity, Risk, CVSS, EPSS, KEV, State, Age, Owner and SLA. In the
  Grouped layout, which has no table header, the same filters sit in the bar
  under *More filters*.
- **New — numbers filter by comparison.** `GET /findings` and
  `GET /findings/groups` take `risk_score`, `cvss_score`, `epss_score` and
  `age_days` as a short expression: `9.8`, `>=7`, `<5`, `7-9` (also `≥`, `≤`,
  `7..9`, a comma as decimal mark). EPSS is typed as the percent the column
  shows (`>=10` = EPSS ≥ 0.10); Age is whole days since detection; a finding
  with no score never matches a comparison. A malformed expression is a 422
  that names the syntax. One parser for every list (`services/num_filter.py`);
  saved views may carry the four new filters. `kev` and `sla_breached` are now
  controls instead of "Also filtered by" chips.
- **Fixed — the finding page's More menu opened behind the Context card.**
  The entrance animation (`fill-mode: both`) left an identity transform on
  every view child, making each a stacking context, so a later card painted
  over the page head's menu. Now `backwards`: same entrance, nothing lingers.
  This applied to every dropdown on every screen, not only Findings.
- **Fixed — Grouped findings: column titles crowded the rows.** The sticky
  titles are taller with an opaque band under them, the open group's sticky
  row sits below that band with a shadow, and the columns shrink to a floor
  instead of spilling past the right edge below ~1400 px.

## 0.77.2 — FortiGate devices are matched as FortiOS

- **Fixed — a Fortinet device type maps to its firmware.** NetBox device types
  name the hardware ("FortiGate-101F", "FortiWeb-VM"); the CVE dictionary names
  the firmware (FortiOS, FortiWeb). FortiGate and FortiWiFi → FortiOS;
  FortiWeb, FortiAnalyzer, FortiManager, FortiMail, FortiADC and FortiProxy →
  themselves, whatever the model suffix. In 0.77.1 every "FortiGate-101F" kept
  0 findings. Other vendors are not mapped: their device type is used only when
  it is itself the software name.
- **Fixed — a hardware product is never taken for an OS.** The device type now
  counts only when some CVE calls one of its software/OS CPEs vulnerable; a
  model the dictionary knows only as hardware ("Catalyst 9300", `cpe:h`) is
  ignored instead of becoming the asset's operating system.

## 0.77.1 — NetBox devices reach CVE matching without editing the template

- **Fixed — a sync now installs the OS of records that did not change.** An
  unchanged record was counted and skipped *before* the OS step, so every
  device synced before 0.77.0 kept 0 findings until NetBox itself changed.
- **Added — the device type stands in for a missing platform.** An appliance
  with no NetBox *Platform* but a filled `os_version` custom field (a FortiWeb
  whose device type is "FortiWeb") is matched as that product — only when the
  CVE dictionary already cites the name, so a hardware model never becomes an
  invented product. The `os_version` custom field is read even when the
  template sent it to an extra column, and an asset with no OS of its own
  shows the one used.
- **Changed — the NetBox explorer proposes `os_version`** for
  `custom_fields.os_version` instead of an extra column.
- **Fixed — a finished sync job no longer looks stuck** on its last progress
  line ("matching CVEs to the synced OS: 550 of 563"): it ends with
  "matched N CVEs to the synced OS".

## 0.77.0 — The OS a CMDB reports is matched against CVEs, without duplicate findings

- **Added — NetBox (and every CMDB source) OS → CVE.** A promoted record's
  `operating_system` + `os_version` now become installed software on the asset
  (one row per asset and source, *detected by* `cmdb:<source>`), so CVE
  correlation reaches it. Before, the version sat on the asset and no CVE
  could ever match a NetBox-only device: every one showed 0 findings. The
  version is read the way the advisory matcher reads it (`v7.2.4,build1234`
  → `7.2.4`; `FortiOS 7.2.4` with no version field → `7.2.4`). When the OS
  moves the row is updated; when the source stops reporting it, removed.
  After every sync (and every promotion) the CVEs of the products that moved
  are re-matched and what no longer applies is closed. A name that does not
  resolve to a CVE product shows in `GET /assets/inventory/coverage`.
- **No duplicates.** A product a scanner or agent already reports on the asset
  is left to it (what was observed beats what was declared). A finding a
  scanner holds for a CVE on an asset is not doubled by the inventory, and a
  scanner import (Nessus, CSV...) adopts the inventory's finding for the same
  CVE on the same asset — re-keyed, with the scanner's port — instead of
  opening a second one. Before, Nessus (keyed by port) and correlation (no
  port) would have produced two findings for one remediation item.
- **Fixed — an upgrade of the last affected install never closed its
  finding.** `correlate_cve` returned early when the CVE hit nothing, before
  closing what it used to hit.
- Tests: `tests/test_cmdb_os_cve_0770.py` (5). The full suite was not run.

- **Fixed — open findings follow their asset's team.** A finding took its
  asset's team only when it was imported, so a team given to the asset later
  (Assets → Edit, bulk edit, a CMDB sync, team import, *Match to teams*) never
  reached the findings already on it: SLA escalation to the team, workflow
  "assignee" notifications, the ITSM ticket's team, Top teams and the
  compliance "findings with an owning team" signal read only the finding's own
  team. Now any change of an asset's team or owner re-runs the assignment for
  its open findings when the change is saved. Kept as they are: findings
  assigned by a rule, CODEOWNERS, a playbook or a person, and closed findings.
- **Added — `python -m veyrs reassign-findings [--org SLUG] [--apply]`** (dry
  run by default) catches up the findings left behind before this release.
- **Changed — a playbook's `set_field finding.assigned_team`** now records
  `assignment_reason = "playbook set_field"`, so an asset's later team change
  does not override it.

## 0.75.1 — Console layout: aligned Assets filters and Columns dialog, no overlapping cards

- **Fixed — Assets header filters.** In sortable columns the filter had no
  side padding, so neighbouring selects touched; the Team header (not
  sortable) put its label and select on a different line from the rest. Every
  label now sits on the same 36 px line and every filter is 30 px high, inside
  its column.
- **Fixed — Columns dialog.** One aligned row per synced field: checkbox,
  column name, synced key, asset count (right-aligned), under a header.
- **Fixed — CVSS calculator.** The score card was pushed 74 px down onto the
  *Load a vector* card (`.card` overrode its `position: sticky`, so `top: 74px`
  became an offset). The right column is now what sticks (desktop only).
- **Fixed — a form's actions row right after its field grid** (EASM scopes →
  Settings → *Save settings*) touched the inputs; it now has 14 px above it.
- **Fixed — card header strips in flex-column cards** (Event search →
  *Fields*) were squeezed to 20 px; header strips no longer shrink.
- Checked: every console route (186) at 1600, 1280 and 820 px for overlapping
  or touching cards and controls; only the ATT&CK matrix cells and the event
  field list are dense by design.

## 0.75.0 — Assets: a filter on every column, columns from synced data, assets matched to teams

- **Added — a filter in each column header of Assets.** Name, Type,
  Environment, Criticality, Exposure, Classification and Team are filtered
  from their own header (server-side, like the filter bar they replace). A
  filter that empties the list keeps the header, so it can be changed. New
  API filter `data_classification` on `GET /assets`.
- **Added — columns from synced data.** *Assets → Columns…* lists every field
  the asset sources synced (`extra.*` template targets, team/owner/status
  labels, serial, location...) with how many assets carry it; each one ticked
  becomes a column with its own header filter. API: `GET /assets/synced-fields`,
  `GET /assets?fields=extra.vmid,serial` (values under `synced` per row),
  `sf.<field>=text` (contains, case-insensitive; an unknown field is 422). The
  choice is kept per browser.
- **Added — the asset page shows everything each source synced.** One card
  per source record: the synced fields, and *Everything the source returned*
  (the record exactly as NetBox sent it). API: `GET /assets/{id}/synced`.
- **Added — Match assets to teams** (*Assets → Match to teams*, `team:write`).
  Pick a source and the synced field that names each device's team (a NetBox
  tenant, a site, a custom field); every distinct value pairs with the team of
  the same name or slug, or with the team chosen for it, or is left alone.
  The preview shows per value how many assets would be assigned, are already
  on that team, or keep a team set by hand (*Replace a team already set by
  hand* overrides). *Keep applying after every sync* saves the rule on the
  source (`asset_sources.team_match`, new column) and every completed sync
  re-applies it, so devices that arrive later get their team. API:
  `POST /teams/import/match-assets` (dry run by default; `keep` true/false
  saves/removes the rule; audited `teams.assets_matched`,
  `cmdb.source.team_match_saved` / `_removed`).

## 0.74.0 — A link to the job an action started; durations under a second

- **Added — an action still running after a second shows *Running as a job.
  Open in Jobs*.** The link opens that one job on the Jobs page (`#/jobs?id=`),
  where it can be followed and stopped; *All jobs* goes back to the list. The
  notice disappears when the job ends.
- **Fixed — every job read "0 s" under Duration.** Most jobs take about a tenth
  of a second and the page rounded down to whole seconds. Durations under a
  second now show in milliseconds, and under ten seconds with one decimal.
- **Changed — *Settings → Jobs* is now *Module jobs*.** It lists the optional
  modules' scheduled jobs, not the jobs your actions start (those are under
  *Reporting → Jobs*); two entries with the same name sent people to the wrong one.

## 0.73.1 — Imported teams are saved

- **Fixed — *Import teams* reported the teams it created and then saved
  nothing.** The import route never committed: the answer listed "5 create",
  the session was closed, and the database rolled the new teams back, so the
  Teams page stayed empty. *Assign assets to teams* had the same fault and
  never kept an assignment. Both routes now commit. The link to Teams under the
  result shows only when at least one team was created. Present since 0.27.0.

## 0.73.0 — The NetBox filter narrows the search; the sync reads the whole list

- **Changed — a filter typed in the NetBox explorer no longer limits the sync
  by itself.** When the records on screen were read with a filter, a choice
  appears above *Add ticked fields to what syncs*: *Only narrows this search:
  sync every record of the list* (the default) or *Also limits the sync: only
  the records it matches*. Before, the filter always went into the template, so
  a filter used only to look at a few rows made the sync update just those
  records. Ticked team records still become `id=` terms either way.
- **Fixed — a filter cleared in *What syncs* came back on Save.** Save re-adds
  the fields still ticked in the explorer, and with them the explorer's filter.
  Ticks are now cleared once their fields are added, so what *What syncs* shows
  is what is saved.

## 0.72.1 — The small Docker update works on hosts with a strict umask

- **Fixed — after a small (code-only) update on Docker the stack did not
  start.** `init` failed with `No module named veyrs.cli`, so the API and the
  console never came up. The release tarball holds files but no directory
  entries, so `update.sh` extracted the directories with the shell's umask; on a
  host with umask 077 they were 0700 and the images built from them could not be
  read by the service accounts (uid 10001, nginx). `update.sh` now makes the
  build tree world-readable before building, and `veyrs-setup.sh` does the same
  for the Docker release tree. Affected 0.66.0 to 0.72.0 small packages.

## 0.72.0 — Assign users to teams from the Users screen

- **New — Teams in *Add user* and *Edit user*.** Every team (imported or
  created here) is listed with *Member*, *Responsible* and the person's extra
  addresses for that team; Save adds, updates or removes the memberships
  through the same member routes as *Teams → Edit*. Ticking *Responsible* or
  typing an address makes the person a member. Needs `team:write`; without it
  the section is not shown.
- **New — the user list shows each person's teams** under the email, with
  "(responsible)" on the teams they lead. `GET /users` and `GET /users/{id}`
  return `teams: [{team_id, name, role_in_team, emails}]`.
- Membership is not *Scope…*: membership decides who owns a team's work and
  gets its notifications; *Scope…* limits what the person can see.

## 0.71.0 — Pick the teams to import; emails and responsibles per team

- **New — choose which records become teams.** In the NetBox explorer of
  *Import teams* (and of the source form, for a teams list) each record has a
  checkbox, plus one to select every record shown. The ticked records are
  stored as `id=` terms of the teams list's filter, so *Preview* and *Import*
  read exactly those; with none ticked, every record the filter matches is
  imported, as before. After an import, the result links to *Teams*.
- **New — a team has one or more emails.** `teams.emails` (JSONB); `email`
  stays its first address, so older clients keep working. The API accepts
  `emails` on create and update; `email` alone replaces only the first one.
- **New — responsibles and extra addresses per person.** *Teams → Edit* lists
  the members: tick *Responsible* for the team leads (`role_in_team = lead`),
  give each person extra addresses, add a person by the email or username of
  their VEYRS account, or remove one. Routes `GET /teams/{id}/members` and
  `PATCH /teams/{id}/members/{user_id}` (`role_in_team`, `emails`). The team
  list shows the responsibles.
- **Changed — team notifications also go to those addresses.** A notification
  aimed at a team on the email channel now also reaches the team's emails and
  the members' extra addresses (not twice to an address an account already
  gets; a person who muted the event is muted on their extra addresses too).
  Before, a team's email address was stored but never written to.

## 0.70.0 — The NetBox explorer in Import teams

- **New — Import teams browses NetBox like the source form.** The NetBox card
  under *Administration → Import teams* now has the same explorer as *By API
  selection*: Connect (with the saved source's connection), the API tree, a
  list's records with Filter and Reload, the selected record as a tree, and
  the Fields table where each ticked field gets a team attribute. *Preview*
  and *Import* take what is ticked and store it as the teams list of the
  source's NetBox template (only when it changed); the asset part of the
  template is left as it is. An asset list (devices, virtual machines) is
  refused there. Needs `importer:admin`; without it the card shows the
  stored teams list read-only, as before.
- **Fixed — the explorer no longer sends "do not verify TLS" when the screen
  has no TLS box.** It now leaves the choice to the saved source.

## 0.69.2 — An open console notices an update

- **New — the console tells a tab left open across an update to reload.**
  It re-reads `/healthz` every minute and whenever the tab comes back into
  view; when the version differs from the one the page loaded with, a banner
  says so with a *Reload* button. Before, such a tab kept running the old
  console against the new API: a fix (0.69.1, NetBox fields ticked then
  saved) looked as if it had not been deployed.

## 0.69.1 — Save keeps the NetBox fields you ticked

- **Fixed — ticked fields were lost on Save.** In *By API selection*, Save
  stored only what had been moved to *What syncs* with *Add ticked fields*;
  fields ticked in the open list without that click were dropped and the
  source kept syncing nothing. Save now takes the ticked fields of the open
  list itself (with the filter its records were read with). A ticked field
  with an invalid VEYRS field stops Save with the reason.
- **Changed — Save says when nothing is selected.** Saving a NetBox source
  with an empty *What syncs* now warns that it syncs nothing, instead of
  "Source saved."
- **Changed — the "no template" message** of Test and Sync names the steps
  in the form (*What to sync* → template or ticked fields → Save) instead of
  the retired *Edit → NetBox template* entry.

## 0.69.0 — The NetBox explorer in the source form works like netbox-explorer.py

- **Changed — *By API selection* follows the explorer's layout.** *Connect*
  (with *Sample rows*) sits on top and reports what it reached —
  `NetBox 4.6.7 · API 4.6 · <base URL>` — or why it could not, in the same
  line. The API tree on the left expands and collapses (▸ / ▾) like the
  explorer's. Opening a list puts its **Filter** (NetBox query syntax) and
  **Reload** right above its records, as the explorer's Records tab does;
  Enter reloads. Opening another list starts unfiltered.
- **Changed — the selected record is shown as a tree** (field, value, type)
  instead of raw JSON; the first record is selected when a list opens.
  Clicking a value ticks that field in the *Fields* table below.
- **Changed — the filter saved with ticked fields** is the one the records
  on screen were read with, not text typed and not yet reloaded.
- `POST /asset-sources/netbox-browse` with `path: ""` also answers
  `netbox_version` (from `/api/status/`; empty when NetBox hides it).

## 0.68.0 — Every change runs as a background job; the NetBox source form browses NetBox itself

- **New — every write made from the console runs as a background job.**
  The console sends each POST / PUT / PATCH / DELETE with
  `Prefer: respond-async` (RFC 7240); the API answers **202** at once with
  the job id, runs the same request (same route, permissions and audit) in
  the background and keeps its response. The console polls
  `GET /background-jobs/{id}` and reads `GET /background-jobs/{id}/result`
  (the original response, status code included), so every screen behaves
  as before while no request is held open: a long NetBox sync or import no
  longer occupies nginx or the browser connection. Requests without the
  preference (agents, API keys, scripts) are unchanged; `/auth/*` never
  becomes a job. New table `background_jobs` (tenant data, RLS), kept 14
  days.
- **New — Jobs page** (Reporting → Jobs): every job with its state
  (queued, running, succeeded, failed, stopped, interrupted), progress,
  duration and outcome; administrators (`settings:admin`) see everybody's.
  Refreshes itself while anything runs.
- **New — stop a job.** `POST /background-jobs/{id}/cancel` (audited
  `background_job.cancel`). The job stops at its next checkpoint (every
  NetBox page, every 250 staged records or imported findings) and nothing
  it did is saved: its transaction is rolled back. A step without a
  checkpoint (one long HTTP call) ends first. A job whose process stopped
  (restart, update) reads *interrupted* within a minute.
- **Changed — the NetBox source form**, in order: *Connection* (name,
  slug, base URL, sign-in method: API token, or username and password —
  only the chosen method's fields are shown), *Credentials*, *What to
  sync* and *Behaviour*. *What to sync* is either **By template** (the
  standard devices template — every device with the usual fields — or the
  file `netbox-explorer.py` saves) or **By API selection**: the explorer
  inside the form, working with the connection being typed (also before
  the source exists) — API tree, NetBox filter, sample rows, the records
  as JSON, every field path with how often it is filled and examples; tick
  fields and add them. Both fill the same *What syncs* table; **Save**
  stores it and starts the sync as a job. New route
  `POST /asset-sources/netbox-browse` (`importer:admin`).
- **Removed for NetBox sources — value translation and the promotion
  step.** A NetBox sync writes straight into the asset register and a
  record that matches no asset creates one (`auto_promote` and
  `promote_creates_assets` are always on, `value_maps` always empty for
  NetBox). Other drivers are unchanged.

## 0.67.0 — NetBox is read the way the explorer reads it; the template is the only way in

- **Fixed — a NetBox sync read the same ~200 devices on every page.** On
  a 22,746-device NetBox the result was "22746 seen · 200 changed · 1 did
  not · 22545 rejected" (the rejections: `duplicate external key within
  one export`), while `netbox-explorer.py` listed every device. The sync
  built its own `offset` pages narrowed with `fields=` / `exclude=` and
  shrank pages on 504. The NetBox read is rewritten as the explorer's
  (`services/netbox_reader.py`): first page `<list>?<filter>&limit=100`,
  then NetBox's own `next` link with only its scheme and host put back to
  the base URL; nothing else is added. 429/502/503/504 ask the same page
  again (2, 5, 15 s). A page holding only records already read now stops
  the run with an error instead of piling up duplicates, and nothing is
  marked absent.
- **Changed — a NetBox source syncs only what its NetBox template names.**
  No template, nothing synced (Test, Sync and the template plan say so).
  Removed with it: NetBox's built-in default mapping, *Field overrides*,
  *Which data to collect* and *Collections* for NetBox sources, the
  console's *Browse NetBox* tree (`POST /asset-sources/{id}/netbox-tree`)
  and the NetBox *Preview* button. Fields are picked in
  `netbox-explorer.py` (Template tab) and loaded under Edit → *NetBox
  template*. A source without a template keeps its staged records.
- **Changed — Import teams reads the teams list of the source's NetBox
  template**, the same way: list, filter and paths come from the
  template, every record, no cap (it stopped at 500 teams / 20 pages).
  Removed: the list search (`GET /teams/import/netbox-lists`), the
  filter and path inputs, *Browse the fields of this list* and *Open
  template file…* on that screen; `POST /teams/import` names only
  `source_id`. A template without a teams list answers 422.
- **Fixed — a stored v2 NetBox token (`nbt_…`) is sent as `Bearer`**, the
  explorer's rule; it was always sent as `Token`.
- **Changed — the sync result shows every counter** (unchanged, absent)
  and why rows were rejected; the run always stored the reasons.
- Tests: `tests/test_netbox_reader_0670.py` (10, 3/3 mutants caught);
  NetBox, asset-source and team-import tests adapted or removed with the
  features they pinned. Full suite not run.

## 0.66.0 — NetBox templates: pick the fields anywhere in NetBox, sync exactly those

- **Added — NetBox template** (kind `veyrs.netbox-template/1`), made in
  the new standalone **NetBox explorer** (`tools/netbox_explorer.py`,
  Python 3.8+ standard library, Tk GUI) or in Edit of a NetBox source.
  It holds, per asset collection (`dcim.devices`,
  `virtualization.virtual-machines`), a NetBox filter in NetBox's own
  syntax (`status=active&name__ic=web`) and which NetBox path fills each
  VEYRS field (`hostname` ← `name`, `extra.rack` ← `rack.name`,
  `extra.first_tag` ← `tags[0].name`), and the NetBox list teams are
  imported from (any list) with the path of the team name, slug,
  description and email. The token is never written into a template.
- **Applying a template** (Edit of a NetBox source → *NetBox template* →
  *Open template file…* / *Preview changes* / *Apply…*) makes it the whole
  field map of the source: only the fields it names are synced (plus
  `asset_type`, which is what the collection says), the sync asks NetBox
  only for those fields and only for the records the filter matches.
  The preview names the fields that stop being synced and counts how
  many NetBox records match each filter. Applying replaces the source's
  collections, field overrides and field allowlist; Save no longer
  touches them while a template governs. *Remove template…* goes back to
  NetBox's own schema.
- **A record a filter leaves out is out of scope, never absent.** A sync
  under a filter asks NetBox (ids only) which unseen records still exist
  and marks absent only the ones NetBox deleted; records of a collection
  the template no longer reads are left alone too. The preview counts
  them (`counts.out_of_scope`), the source keeps the last number in
  `sync_state.out_of_scope`.
- **Changed — Browse NetBox** takes a filter, reads up to 200 sample
  records, lists the fields INSIDE lists (`tags[0].name`) next to the list
  itself, says how many sample records fill each field, and has *Add ticked
  to template* on every list (devices/VMs as asset fields, any other list as
  the teams list).
- **Teams → Import from NetBox** takes a filter and the path of each team
  attribute, browses the fields of the chosen list, and can take all of it
  from the source's template or from a template file.
- API: `GET|PUT|DELETE /asset-sources/{source_id}/netbox-template`,
  `POST /asset-sources/{source_id}/netbox-template/plan` (all
  `importer:admin`; PUT/DELETE audited `cmdb.source.template_applied` /
  `cmdb.source.template_removed`); `netbox-tree` takes `query`;
  `POST /teams/import[/preview]` take `filter` and `fields`;
  `asset_sources.netbox_template` (JSONB, nullable) is new — run
  `sync-schema` (native) or update normally (Docker).

## 0.65.1 — The console applies the small update package on Docker

- **Fixed — Settings → Updates on Docker refused the small package**
  ("a Docker update needs veyrs-images-…: upload the whole …-update.tar
  package"). The console and the host's `veyrs-docker-updater` now accept a
  package that carries `PATCH_FROM` instead of the image bundle: the
  signature of the release is checked as before, and the installed
  `update.sh` builds the new images from the installed ones (it still
  refuses when the installed images predate `PATCH_FROM`, the Python
  packages change, or the images did not come from an offline bundle).
- A package with the image bundle is verified and loaded exactly as before.
- **To get here** from 0.65.0 or older, upload the FULL 0.65.1 package once:
  the installed console and host updater are the ones that decide, and the
  ones before 0.65.1 only take a package with images. From 0.65.1 on, the
  small package works from the console.

## 0.65.0 — Browse the NetBox API; fewer, lighter NetBox requests; code-only update package

- **Added — Browse NetBox** in Edit of a NetBox source (Settings → Data
  sources → Asset sources): *Show tree* reads NetBox's own REST API one
  level at a time (apps → endpoints). Opening an endpoint reads the number
  of sample records you ask for (1–50) and lists every field they carry
  (`site.name`, `custom_fields.vmid`, …) with example values and what VEYRS
  already imports it as. Tick fields to see them side by side across the
  sample records. On devices and virtual machines, *Use the ticked fields*
  adds them as field overrides (`extra.<name>` → path) and ticks the
  collection; Save keeps them. Other endpoints (sites, prefixes, racks, …)
  can be looked at, not imported as assets.
- API: `POST /asset-sources/{source_id}/netbox-tree` `{path, limit}`
  (`importer:admin`; `""` = apps, `dcim` = endpoints, `dcim/devices` =
  sample records with their field paths). Reads only, below `/api/`.
- **Changed — a NetBox sync asks only for the fields it uses**
  (`?fields=`, NetBox 4.0+; older releases ignore it): the keys VEYRS maps by
  default plus whatever the field overrides reach. NetBox renders and
  queries far less per page. The first sync after the update reports the
  records as *changed* once (the stored raw copy is smaller).
- **Changed — a NetBox that refuses a page is waited out, not hammered.**
  HTTP 429, 502 and 503 wait (`Retry-After` when sent, otherwise 2 s, 5 s,
  15 s) and ask the same page again; only 504 (page slower than the proxy
  waits) shrinks the page (200 → 50 → 10) as before. The error after the
  last try names the record it stopped at and how many were read.
- Field overrides to a list (NetBox `tags`, say) keep its names,
  comma-joined, instead of nothing.
- **Added — code-only update package for Docker.** `update.sh` without an
  image bundle beside it, on a stack that runs offline images, builds the
  new images on the host from the installed ones and the signed source
  (no network). It refuses, changing nothing, when the release changes the
  Python packages; that needs the full package. The package drops from
  ~400 MB to ~10 MB.
- Tests: `tests/test_netbox_tree_0650.py`.

## 0.64.0 — Staged records of an asset source: read, filter and promote them

- **Fixed — a sync pointed to a “records view” that did not exist.** The
  console never called `GET /asset-sources/records` or
  `POST /asset-sources/promote`, so an import (a NetBox of 22,746 devices,
  for example) stayed in staging with no way into the asset register from
  the UI.
- **Added — Records** on every asset source (Settings → Data sources →
  Asset sources): the staged records with counts (promoted, not promoted
  yet, matching an asset, matching none, ignored, no longer reported), a
  drill-down by **site / location, tenant / owner, type and status** (each
  pick narrows the others), a server-side search (name, hostname, FQDN,
  serial, key, site, tenant, platform, status, type and IP address), 100
  rows a page.
- **Promote selected**, and **Promote all that match**: the current filter
  is promoted 500 records at a time with a progress line and a Stop button;
  running it again carries on with what is left. *Create an asset for each
  record that matches none* starts from the source setting *Promote creates
  assets*. Clear data on the source still removes the assets it created.
- API: `GET /asset-sources/records` takes `location`, `owner_label`,
  `asset_type`, `status_label` and a wider `q`; new
  `GET /asset-sources/records/facets` (total and drill-down counts) and
  `POST /asset-sources/{source_id}/promote-batch` (cursor `after_id`,
  `limit` ≤ 500; returns `next_after`, `remaining`, `done`).
- Tests: `tests/test_asset_records_0640.py` (6).

## 0.63.1 — Advisories read a bare major version

- **Fixed — an operating-system version of one number (Debian keeps `12`)
  read as *version unknown*** in Check the inventory, so such assets got no
  finding. The OS version field now accepts a bare major; a version inside
  the operating-system name still needs a dot (`FortiMail 7.4.3`).
- Tests: `tests/test_vendor_advisories_0630.py` (10).

## 0.63.0 — Vendor advisories by hand or pasted from an e-mail

- **Added — Intelligence → Vendor advisories** (also **Add advisory** on
  Findings and on Documents & Advisories). Paste a vendor advisory — a PSIRT
  e-mail, the text of a PDF, a web page — and **Read the text** fills a form:
  title, vendor reference (FG-IR, VMSA, cisco-sa, PAN-SA, JSA, CHKP), vendor,
  product, CVEs, CWEs, severity, CVSS vector, TLP, known-exploited, summary,
  solution and the affected-version table (`7.6.0 through 7.6.5`,
  `7.2 all versions`, `8.0.0`, `7.4.1 and above`, `before 7.4.8`, with the
  fixed version from “Upgrade to …”). Or fill it by hand. Every field stays
  editable; nothing is written until **Create**.
- The reading is **deterministic** (fixed rules, no AI model): text under TLP
  stays in the installation. It flags what to check — a published CVSS that
  is the temporal score (VEYRS ranks on the base score of the vector), an
  advisory that says “unauthenticated” in one place and “authenticated” in
  another, a missing version table.
- **Check the inventory** lists every asset running the product — matched on
  installed software, the operating system (`FortiMail 7.4.3,build0123`, or
  the OS version field) or, for review only, the hardware model — as
  *affected*, *not affected* or *version unknown*. Nothing is written.
- **Create** records the advisory and raises one finding per affected asset
  (scanner `veyrs-advisory`, recommendation with the fixed version). A CVE not
  yet in the VEYRS CVE database gets a provisional vulnerability with the
  advisory’s score; when NVD publishes it the nightly `relink-cves`
  maintenance moves the findings onto the CVE (NVD score, EPSS, KEV). Assets
  with an unknown version get no finding.
- **Check the inventory again** (advisory page) after the inventory changes:
  new affected assets get findings; an asset now running a version outside
  every range has its finding closed as an observed fix.
- **TLP:** findings from an AMBER, AMBER+STRICT or RED advisory are sent to AI
  only as `restricted` data — local models, never an external provider.
- API: `POST /advisories/parse`, `POST /advisories/preview`,
  `POST /advisories`, `GET /advisories`, `GET /advisories/{id}`,
  `POST /advisories/{id}/recheck`. Creating and rechecking need
  `finding:write` and are refused to team-scoped accounts (estate-wide);
  audited `advisory.create` / `advisory.recheck`. New table
  `vendor_advisories` (run `init-db`).
- Tests: `tests/test_vendor_advisories_0630.py`. `app.js?v=86`.

## 0.62.0 — Clear the data of an asset source; a slow NetBox no longer fails the sync

- **Fixed — Sync of a large NetBox failed with a 500 `internal_error`.** The
  sync held a database transaction open while it read the source. Every
  connection ends a transaction left idle for 60 seconds, so a NetBox that
  took longer than a minute to read was cut off and the sync crashed
  (`terminating connection due to idle-in-transaction timeout`), without even
  recording the failed run. The source is now read first, with no transaction
  open, and written afterwards; Preview follows the same rule.
- **Added — Clear data** on every asset source (Settings → Data intake →
  Asset sources). It keeps the configuration and removes what the source
  imported: **A** (default) its staged records and sync history only; **B**
  also the assets it created that no other source describes, deleted the way
  Assets → Delete does it (hidden and inactive, findings, tickets and history
  kept). The dialog shows the counts first and asks for the source slug. API
  `GET|POST /asset-sources/{id}/clear`; B needs `asset:delete`. Audited as
  `cmdb.source.cleared` (and `asset.delete` per asset).
- Tests: `tests/test_asset_source_clear_0620.py`. `app.js?v=85`.

## 0.61.0 — Import teams from any NetBox list

- **Added — search NetBox for the list that holds your teams.** Settings →
  Import teams offered four fixed NetBox lists (tenants, sites, contact groups,
  device roles). **Search NetBox for another list** now finds any list the
  NetBox publishes — `contact` finds contacts, contact groups and contact
  roles; plugins are included — and Preview / Import read the one selected.
  The search reads NetBox's own API index (`GET /teams/import/netbox-lists
  ?source_id=&q=`), so nothing is offered that this NetBox does not have; API
  tokens (`users.tokens`), `users.config`, `core`, `status` and `schema` are
  never offered. A row without `name` uses NetBox's `display`; a contact's
  e-mail becomes the team's e-mail and its title the description.
- **Fixed — team import from a NetBox source that signs in with a username
  and password.** Since 0.54.0 an asset source may use a username + password
  instead of a token; the team importer still demanded a token and refused
  such a source. It now signs in the same way as the asset driver (short-lived
  read-only token, removed afterwards).
- **Fixed — an unreachable NetBox crashed the team importer with a 500**
  ("internal server error"). Preview, Import and the search now answer 502
  `could not reach <host>: …`, the same wording as the asset sources.
- **Changed — a list NetBox does not have is a 422 naming the list**
  (`TeamImportInvalid`), not a 502 that reads as "NetBox is down".
- Tests: `tests/test_team_import_any_netbox_list_0610.py`. Console strings in
  the five languages; `app.js?v=84`.

## 0.60.0 — NetBox at scale: Test only connects, previews per section, one sign-in method

- **Fixed — Test read the whole source.** Since 0.55.0 the Test button of an
  asset source ran the full preview: on a 22,746-device NetBox that is 114
  pages of about 3 s, past the 300 s request limit of the console, so Test
  answered 504 and nothing could be checked. Test now signs in and reads ONE
  record of each section (`NetBoxDriver.probe`, `POST /asset-sources/{id}/test`)
  and shows the size of each section (the NetBox `count`), how it signed in
  and a sample record — in seconds, whatever the size of the estate.
- **Changed — the preview reads at most 2,000 records per section**
  (`PREVIEW_ROWS`) instead of everything, and can read **one section**:
  `POST /asset-sources/{id}/preview {"collections": ["dcim.devices"]}`; the
  console shows one Preview button per section (devices, virtual machines).
  When the read stopped early the response says `complete: false`, counts
  cover what was read and nothing is reported absent; importing from such a
  preview always imports the ticked records only.
- **Changed — every NetBox device / VM read sends `exclude=config_context`.**
  It is the costliest field NetBox renders and VEYRS reads nothing from it:
  3.0 s → 1.1 s per 200-row page on the tester NetBox. Staged NetBox records
  show as *changed* once on the next sync (their raw body is smaller).
- **Added — a gateway timeout from NetBox is retried smaller.** A 502/503/504
  page is asked again at the same offset with 50, then 10 rows; at 10 the
  error says NetBox did not answer in time and that the timeout to raise is on
  the NetBox side.
- **Changed — the NetBox source form asks for ONE sign-in method:** API token
  or username and password. The other pair is disabled and emptied, and saving
  stores only the chosen method (it replaces what was stored before).
- **Changed — Import teams says what a team is in NetBox.** NetBox has no team
  object; the card lists which NetBox list each choice reads (Tenants
  `/api/tenancy/tenants/`, Sites, Contact groups, Device roles) and the
  preview title names the list.
- Not in this release: Sync still runs inside the request (a background sync
  with progress and log is the next round); with `exclude=config_context` a
  22,746-device read is about 2 minutes, inside the 300 s limit.
- Tests: `tests/test_netbox_test_preview_0600.py`. Full suite not run.

## 0.59.0 — The NVD history loads by itself; refresh every feed from the console

- **Fixed — an installation could keep a partial NVD corpus for ever.** The
  first NVD pull reached back only 90 days of modifications; the rest arrived
  only with a hand-typed `veyrs sync-nvd --full`. An installation whose first
  runs failed (no route out, a proxy not configured yet) or that never ran
  `--full` kept findings on older CVEs without CVSS, EPSS or KEV, while the
  tick looked green. Now an installation without the history loads it from
  2002 on its next NVD pull, whatever started it (`services/nvd_backfill`,
  `installation_settings["nvd_backfill"]`). The load is **resumable**: its
  cursor moves per stored 120-day window, so an interrupted load continues
  instead of starting over, and NVD stays due on every tick until it is
  complete. Installations that already hold the history (150,000+ CVEs
  published over a year ago) are recognised and not reloaded; environment A
  is one. `--full` restarts the load from 2002.
- **Added — Settings → Network access → Threat intelligence feeds (run time) →
  Refresh all feeds now** (platform administrators; API
  `GET|POST|DELETE /admin/intel-refresh`, audited `intel.refresh_requested` /
  `intel.refresh_cancelled`). Queues CWE, NVD, EPSS and KEV in the fixed
  order, whatever the schedule, with an option to reload the whole NVD history.
  The card shows the history load (up to which date, percentage), the refresh
  per feed, and each feed last success and last run; it re-reads every 5 s
  while a refresh is queued or running, and can cancel it. A request nobody
  picked up after three minutes says why (no worker, or the old hourly timer).
  CLI: `veyrs intel-refresh request [--full-nvd] | status | run-requested`.
- **Changed — the intelligence worker wakes every minute** (host
  `veyrs-intel-sync.timer` `OnCalendar=minutely`; Docker `tick.sh intel 60 5`).
  A minute runs a queued console refresh and otherwise exits at once; the
  hourly work (due feeds, intel sources, SLA sweep, maintenance) runs when
  `veyrs intel-refresh hourly-due` says the last tick started 55+ minutes ago.
  The refresh runs in this worker, not the API or the module jobs runner: EPSS
  takes over an hour on a production database and the jobs runner is a
  15-minute oneshot on host installs. **Host installs must reinstall the timer**
  (the deploy script does not); one still on the hourly unit keeps working and
  a console refresh waits for its next hour.
- **Added — one process per feed at a time.** `veyrs sync-<feed>` and the
  console refresh take a per-feed PostgreSQL advisory lock; a second one prints
  `already running in another process; skipped` instead of doubling the load on
  NVD and the database. A refresh step that keeps dying is given up after three
  attempts.
- **Fixed — Threat intel feeds → Schedule** pointed at "feed buttons on the
  other tabs" that never existed; it now points at the new button.
- Console `app.js?v=82`; new strings translated (de, es, fr, it). Docs:
  `docs/integrations/threat-intel.md` (history load, tick, console refresh),
  Docker manual, system manual, technical requirements, disaster recovery.
- Tests: `tests/test_intel_refresh_0590.py` (17; 4/4 mutants caught);
  cadence guards in `test_container_stack.py` and `test_installer_timers.py`
  updated. Full suite not run.

## 0.58.0 — Outbound proxy set in the console

- **Added — Settings → Administration → Platform → Outbound proxy**
  (`#/admin?tab=proxy`, API `/admin/outbound-proxy`, platform administrators
  only, every change and test audited). Address, optional user name and
  password (sealed locally, never returned), a bypass list of host names,
  domains, IP addresses and **CIDR ranges**, and "always reach private
  addresses directly" (on by default). Stored in
  `installation_settings["outbound_proxy"]`; every API worker and worker
  container picks a change up within 30 s, without a restart.
- **Fixed — behind a proxy-only firewall the feeds never ran on Docker.** The
  containers do not inherit the host proxy variables, so the `intel` worker
  failed with `Network is unreachable` / `timed out` while `curl` on the host
  worked. Every outbound HTTP client now routes through
  `services/outbound_proxy.py` (`client_kwargs` for clients, `proxy_for` for
  one-shot calls): feeds, intel-plus sources, update check, connectors, cloud
  and identity collectors, TIP, SBOM/OSV, XDR, Sentinel, vault, AI providers,
  OIDC and Telegram. Each request is decided per host (httpx `NO_PROXY` has no
  CIDR support). With the setting off nothing changes: environment proxies
  still apply.
- **Added — Test.** Fetches an address from the answering node through the
  saved setting or the unsaved form and reports route, HTTP status and time
  (407 = the proxy wants credentials).
- Guard: `test_every_module_that_opens_an_http_connection_goes_through_outbound_proxy`.
- Console `app.js?v=81`; new strings translated (de, es, fr, it). Docs:
  `docs/functional/outbound-proxy.md`.
- Tests: `tests/test_outbound_proxy.py` (21, including real requests through a
  local stand-in proxy and direct).

## 0.57.0 — A Docker install serves its web certificate over HTTPS

- **Fixed — on Docker, an installed web certificate was never served.** The
  installer is a root timer on host installs (`veyrs-tls-sync`); a Docker
  stack had nothing in its place, the API has no Docker socket, and the
  console stack listened on plain HTTP only. Settings → Web certificate stored
  the certificate and then showed **Installing…** forever, while
  `https://<name>` did not answer.
- **Added — the `tls` compose service** (default profile, api image, uid
  10001, no ports, no root): every 30 s `veyrs tls-sync --container` renders
  the active certificate into the new `veyrs-tls` volume (key 0640, group 101 =
  the console; `init` gives the volume `10001:101` with the setgid bit), then
  connects to `console:8443` and reports the node **docker-console**.
- **Added — the console container loads it only after testing it**
  (`docker/console-tls-watch.sh`, run by the nginx image entrypoint): the set
  is copied into the console's own tmpfs, `nginx -t`, then reload; a refused
  set is rolled back and never loaded. nginx includes only that tmpfs copy, so
  a restart always comes up (plain HTTP first, then the tested set). nginx
  listens on 8443 inside the container.
- **Added — publish HTTPS on the host.** `docker/compose.https.yaml` maps
  `VEYRS_HTTPS_BIND` → `console:8443` and is added by `veyrs-docker.sh` and
  `veyrs-setup.sh` only when that variable is set (no new port on an existing
  install by surprise). From the console: **HTTPS on this host → Publish
  HTTPS** (`POST /admin/web-certificate/publish`, platform administrators,
  audited) queues a request for the root `veyrs-docker-updater`, which refuses
  a port already in use, writes `veyrs.env` (optionally the https public URL),
  recreates the stack without pulling or building, and restores the previous
  setting if the console does not come back. `SETUP_HTTPS_BIND` sets it at
  install time; `veyrs-docker status` reports it.
- **Fixed — the page no longer waits forever.** With no node reporting it says
  **Not served: nothing installs it**; **Serving HTTPS** now also requires the
  node to report `applied`, so a certificate served on an unpublished port is
  **Not published on the host**, not "serving". New Docker node states
  *Loading* and *Not published*. Redirect HTTP → HTTPS on Docker goes to the
  published port and spares the container health check.
- Console `app.js?v=80`; new strings translated (de, es, fr, it).
- Tests: `tests/test_docker_web_tls.py` (38, including the watcher against a
  real nginx and the host updater with stubbed docker/ss/curl).

## 0.56.2 — The console can apply a Docker update (not only queue it)

- **Fixed — found by the 0.56.1 bench, before any package was published.** The
  api image has no `ssh-keygen` and no copy of the release key, so the
  console's advisory signature check answered `cannot_verify` and, since it
  required `signed`, the Apply button could never appear on a Docker install.
  On Docker that state now reads **checked by the host**: the root
  `veyrs-docker-updater` verifies with the INSTALLED key before anything runs
  and refuses a bad signature (benched). An incomplete copy is still refused
  in the console. Native installs are unchanged.

## 0.56.1 — Later Docker updates are no longer refused as "external database"

- **Fixed — found by the 0.56.0 bench, before any package was published.**
  `update.sh` (scripts/veyrs-offline-update.sh) read ANY entry in
  `VEYRS_COMPOSE_OVERLAYS` as an external database. Since 0.56.0 the list
  carries `compose.updates.yaml`, so every Docker update after 0.56.0 (from the
  console or with update.sh) stopped with "this stack uses an EXTERNAL
  database". Only `compose.external-db.yaml` means external now, as in
  `veyrs-docker.sh` and `veyrs-setup.sh`. Guarded by
  `test_no_script_reads_any_overlay_as_an_external_database`.

## 0.56.0 — Docker installs update from the console

- **Added — the Software update page applies an update on a Docker install.**
  Upload the `veyrs-<v>-update.tar` package (it now keeps its images on
  Docker) and apply it. The API still has no Docker socket and no root: it
  only queues a request into `/opt/veyrs-docker/updates/`, bind-mounted by the
  new overlay `docker/compose.updates.yaml`. The new root service
  `veyrs-docker-updater` (a path unit on the host) claims it, copies only
  release files, verifies them with the INSTALLED release key, and runs the
  installed offline updater: backup first, `veyrs-setup.sh --images`,
  `/healthz` must report the target. Its steps show under Recent updates.
- **Security — the image bundle needs a signed checksum.** The images are not
  covered by `SHA256SUMS`, so a console update also requires
  `veyrs-images-<v>-amd64.tar.gz.sha256.sig`, signed with the release key, and
  refuses the run without it.
- `veyrs-setup.sh` installs and removes the units with the Docker stack, and
  no longer reads "any compose overlay" as "external database".
- The first update to 0.56.0 is still done with `update.sh`: the host service
  does not exist before it.

## 0.55.2 — The console accepts the offline update package

- **Fixed — Software update refused `veyrs-<v>-update.tar`** with "is not a
  VEYRS release file name". That package (built for `update.sh`) is what the
  downloads hub ships, but Install from a local copy only took the loose
  release files. It is now accepted as it is: the server copies out only the
  files named like release assets (SHA256SUMS, SHA256SUMS.sig,
  veyrs-setup.sh, veyrs-<v>-src.tar.gz and wheels), at the top of the archive
  or under its one top directory, and skips update.sh, README.txt and the
  Docker image bundle. A link, device, absolute path or `..` refuses the whole
  package. The signature check is unchanged: a tampered package reports
  `hash_mismatch` exactly as loose files do.
- The refusal for any other name now says which names are accepted.
- Console `app.js?v=77`; one new sentence, translated (de, es, fr, it).

## 0.55.1 — An unreachable asset source is an error you can read

- **Fixed — a source whose host does not answer returned HTTP 500.** A
  network failure (no route, connection refused, timeout, TLS handshake)
  escaped the drivers as a raw httpx exception, so Test, Preview and Sync
  answered "internal server error" and the source recorded no `last_error`.
  Every driver call now goes through `cmdb.fetch_records`, which turns it into
  a 502 `could not reach <host>: <reason>` (kept in `last_error` by Sync).
  Found by running the 0.55.0 preview against environment A.

## 0.55.0 — Preview an asset-source import, then choose fields and records

- **Added — Test now previews the import.** Configure → Asset sources → Test
  reads the whole source (it used to read one page and print one raw record)
  and lists every record with its state against what is already staged
  (new / changed / unchanged), the VEYRS asset it would link to, and, per
  field, how many records carry a value. Nothing is written.
  `POST /asset-sources/{id}/preview`.
- **Added — import only what you ticked.** In the preview, choose the fields
  and the records (filter by text or state), then **Import selected**.
  `POST /asset-sources/{id}/sync` takes an optional body
  `{external_keys, include_fields, save_include_fields}`. A partial import
  never marks anything absent; the chosen fields apply to that run only
  unless "Save these fields" is ticked (needs `importer:admin`). No body =
  the old full sync.
- Importing still writes **staging** records only; the asset register changes
  on promotion (unless the source has auto-promote, which the preview says).
- A record left out is only skipped for that run: the next full **Sync**
  stages it again. To keep a host out for good, mark its staged record
  *ignored*.
- Console `app.js?v=76`; the new strings are translated (de, es, fr, it) and
  three stale catalog keys of the old Test card are removed.

## 0.54.0 — NetBox asset sources sign in with a username and password

- **Added — a NetBox asset source accepts a username and password** as an
  alternative to an API token (Configure → Asset sources → New NetBox). NetBox
  has no per-request password authentication, so on every run VEYRS exchanges
  the pair at `/api/users/tokens/provision/` for a token that is read-only
  (`write_enabled: false`) and expires within 30 minutes, uses it for the
  reads, then deletes it (best effort: deleting needs `users.delete_token`;
  the expiry is the guarantee). NetBox 4.5+ v2 tokens are sent as
  `Bearer nbt_<key>.<token>`; an installation without `API_TOKEN_PEPPERS`
  gets a v1 token instead. A stored token still wins over a stored pair.
- Requires NetBox 3.0 or later, and an account NetBox can check a password
  for (local or LDAP). Accounts that only sign in through SSO have none: use a
  token for them. The console says so under the credential inputs.
- Saving credentials still replaces every stored value: switching a source
  from a token to a username and password removes the token.

## 0.53.0 — Late CVEs stop forking findings; every import is reviewed first

- **Fixed — a CVE that reached the database after its import forked the
  finding.** A record naming a CVE VEYRS did not have yet hung off a
  provisional (scanner-native) vulnerability; once the CVE arrived the next
  import keyed it on the CVE and created a second finding (Nessus/Qualys/
  Greenbone/CSV/JSON, and SCA reports whose id is a GHSA). The import now also
  tries the key the record had under the provisional vulnerability
  (`Identity.provisional_keys`) and re-keys the finding it finds.
- **Fixed — those findings never received NVD/EPSS/KEV data**, on any
  scanner. They move to the CVE when it arrives: every `veyrs maintenance`
  tick (step `relink-cves`), or by hand with `veyrs dedupe relink-cves
  [--apply]`; on an import, a finding still on a provisional vulnerability
  follows the CVE (event `relinked`). The provisional row is kept, because the
  next import still finds hash-based keys through it.
- **Titles that differ only in case or spacing** reuse the same scanner-native
  vulnerability when the record has no plugin id. Stored identifiers are
  unchanged, so no existing finding is re-keyed.
- **Import review** (Settings → Data intake → Scanner import; Findings →
  Import scan results). The upload is a dry run that lists every row that
  would create a finding, flags the ones that look like an open finding
  already on the same asset (same plugin, same CVE or same title, same port or
  one side without a port) and marks rows identified by title only. Untick
  rows, then Import: the API takes `skip_records` (row numbers) and
  `review_hash` (the preview's `content_hash`; another file → 409). A skipped
  row flagged as a duplicate counts as a sighting of the existing finding, so
  absence-closure does not close it. Dry runs return `review` (up to 2,000
  rows, `review_truncated`) and `content_hash`. Imports without
  `skip_records` (agents, connectors, scripts) behave as before.

## 0.52.0 — Change the organization slug, choose the two-factor methods

- **Organization slug can be changed** (Settings → Platform → Organization →
  Sign-in identifier; `PUT /organization/slug`, `settings:admin`, audited
  `organization.slug_changed`). The name and locale were already editable. The
  old slug stays valid as an alias (`organizations.settings.previous_slugs`,
  up to 5): sign-in, forgotten password, directory just-in-time accounts, the
  SSO start URL, the Sentinel blocklist URL and SOAR inbound webhooks resolve
  it (`services/org_slug.find`; an exact slug always wins over an alias). A
  new slug may not be another organization's slug or alias.
- **Fixed — a second organization on the next `docker compose up`.** The
  Docker initialiser (and `install.sh` on a re-run) decided "no administrator
  yet" by looking for the `.env` slug + e-mail. After a slug rename, or after
  the administrator's e-mail was changed (My account since 0.44.0, Users →
  Edit since 0.51.0), the next start bootstrapped a new organization with a
  superuser holding the `.env` password. Bootstrap now runs only on a database
  with no accounts at all; `cli bootstrap` also resolves previous slugs.
- **Two-factor methods per organization** (Settings → Access → Password
  policy → Methods people may set up; `PUT /mfa-policy` takes `methods`):
  authenticator app, e-mail code, Telegram code, each on or off. Switching one
  off stops new set-ups with it (409 `mfa_method_disabled`); accounts already
  using it keep signing in with it, so nobody is locked out. At least one
  method this installation can deliver must stay on. The card shows how many
  accounts use each method; the set-up screen says when a method is off by the
  organization rather than not configured.

## 0.51.0 — Edit users, two-factor per account, CSV import in reach

Tester inbox SI-0018, SI-0019, SI-0020.

- **Users can be edited (SI-0018).** Settings → Access → Users → Edit: e-mail,
  username, full name, job title, roles, active, two-factor requirement, and a
  new password for a local account. `PATCH /users/{id}` existed; the console
  never called it. New `POST /users/{id}/password` (`user:write`): the
  password policy applies, sessions end, the next sign-in asks for a password
  of the person's own unless unticked; directory and SSO accounts are refused;
  audited `user.password_set` without the value. `PATCH /users/{id}` takes
  `email` (lower-cased, 409 on a clash).
- **Fixed:** changing a user's roles re-granted them estate-wide, silently
  undoing a team scope. The scope is now kept.
- An administrator cannot deactivate their own account or change their own
  roles (422, as for delete and scope).
- **Two-factor for one account (SI-0020).** `users.mfa_required` (added by
  `init-db`): set in Add user ("Require two-factor sign-in for this account")
  or later in Edit. Without a factor yet, the next sign-in opens only the
  set-up screen, exactly like the organization policy; open password-only
  sessions stop at their next refresh. The organization-wide switch moved to
  Access → Password policy (it was at the foot of Organization).
- **CSV import (SI-0019).** Findings has an "Import scan results" button.
  The CSV delimiter is read from the header line (Excel in a German, French
  or Swiss locale writes `;`); sniffing the first 4 KB guessed `,` when a
  quoted multi-line Plugin Output filled the sample. Plugin Output, See Also,
  First Discovered, Last Observed, Exploit and Patch Publication Date are kept
  as the finding's evidence (never part of its identity).

## 0.50.7 — Held e-mail expires too

- **Fixed:** notification e-mail held by `VEYRS_NOTIFY_EMAIL_ENABLED=false` (or by a missing `VEYRS_SMTP_HOST`) never expired, so the queue grew without bound (8,500 rows, 52 days, in one installation). Dispatch now expires pending e-mail older than `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS` whether e-mail is held or not. Nothing that would have been sent is lost: those rows were expired the moment e-mail was switched on anyway. In-app notifications are never expired.
- Diagnostics: the held-e-mail note says the queue is capped at that window.

## 0.50.6 — Sorted lists send their order

- Found in the live check of 0.50.5: Vulnerabilities, Assets, Tickets and the
  Audit log showed sortable headers but `listView()` forwarded `order` only
  for Findings, so the list stayed in its default order. Every list with
  sortable columns now sends it (only a value one of its columns names).

## 0.50.5 — Every table in the Findings format

Owner request: "every table, including the ones in Settings, like Findings".
Audited live first (every menu page and every tab: 614 views, 409 tables).

- **One format, applied in one place.** `fitTables()` runs on every change to
  the page, so module tables are covered too: sticky header while the table
  fits (before: only 15 of 82 tables on the menu pages had it); a table wider
  than its column scrolls sideways as a named, focusable region (Import runs
  and Jobs were cut off on the right).
- **Tables in panels** run to the panel's edges instead of a box inside a box
  (48 tables, most of Settings).
- **Sortable columns everywhere.** Vulnerabilities, Assets, Tickets and the
  Audit log now sort on the server like Findings (`order` on `/vulnerabilities`,
  `/assets`, `/tickets`, `/audit`; severity, priority, criticality and
  exposure by rank). Tables that hold all their rows sort in the browser
  (numbers and dates high to low first, words A to Z, empty cells last). A
  page of a paged list is never sorted in the browser.
- Not changed on purpose: the grouped Findings view (CVE / asset / team
  groups) stays Findings-only; key/value panels without a header row and
  single-row tables have nothing to sort.

## 0.50.4 — Sidebar: the same accordion as Settings

Owner request.

- On every page only the sidebar group holding the current link is open, its
  header lit, and inside it only the page holding the link shows its
  sub-pages (Dashboards still always does). Opening another group or page
  folds the others; clicking the open one folds it. The next navigation
  follows the page again. Replaces the 0.44.0 rule (groups open, closed ones
  remembered): open state is no longer stored, and the old keys
  (`veyrs.nav.open.*`, `veyrs.nav.closed.groups`) are removed once.

## 0.50.3 — Settings menu: an accordion that follows the page

Owner request.

- Only the group that holds the active link is open, and its heading is lit;
  opening another group folds the rest. The per-browser memory of opened
  groups (`veyrs.cfg.open`, 0.49.0) is gone and its key is removed.

## 0.50.2 — Diagnostics: an unreadable commit is unknown, not different

- On a1 `.git/refs/heads/release` was 0700 (git run with a restrictive
  umask): the collector, which reads the commit as the service account, got
  nothing, and the judge reported "the app nodes run different code". An
  unreadable ref is now *unknown*: never replaced by the older value in
  `packed-refs`, not counted as a difference (the version still is), and
  reported as its own warning with the fix (`chmod -R go+rX .git/refs`).
- The version-mismatch action no longer names an environment-A script.

## 0.50.1 — Diagnostics wording, from the first live run

- Held notification e-mail is described as it behaves: nothing expires while
  `VEYRS_NOTIFY_EMAIL_ENABLED=false` holds it, so the queue only grows (A:
  8,481 pending); expiry by `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS` happens once
  e-mail is switched on. The check now names the oldest message's age.
- Counts read as "Label: N", so one agent or one failure is not "1 agents".

## 0.50.0 — Diagnostics: what runs, what should, what to do

Owner request: VEYRS diagnoses itself, without needing the AI model.

- **Settings → Platform → Diagnostics** (`GET /system/diagnostics`,
  `veyrs diagnose`): every app node's units judged against what its role
  should run, then the database (standby attached, slot lag, connections),
  module jobs, the hourly tick and feed freshness, the notification queue,
  scan agents and the default AI provider's reachability. Each finding has a
  severity, what was seen and the command that fixes it. Deterministic: no
  model is asked, nothing is changed. Platform administrators only.
- **`veyrs-diagnose.timer`** on every app node (every minute, as the service
  account, sandboxed): writes the node's report to the new global table
  `diagnostic_nodes`. `install.sh` installs and enables it. A node silent for
  5 minutes is reported as not reporting; a retired one can be forgotten
  (audited `diagnostics.forget_node`).
- **`VEYRS_NODE_ROLE`** (`primary` default, `secondary`): a secondary keeps
  the singletons (agent, intelligence tick, digest, module jobs and workers)
  disabled until it is promoted; the scan agent running on a secondary is a
  failure. Set it on every node of a pair. `VEYRS_DIAGNOSTICS_CONSOLE_DOCROOT`
  (default `/var/www/veyrs-console`, empty = no check) is compared with the
  checkout.
- Guard: `tests/test_diagnostics.py` fails when a unit is shipped in
  `infrastructure/systemd/` without a Diagnostics rule.
## 0.49.0 — Settings, account submenus, content that adapts

Owner requests.

- **Configure is now Settings**: the sidebar entry, its page (`#/settings`),
  the menu title, breadcrumbs and every "Configure → …" hint in the console,
  the modules and the docs. `#/configure` redirects; a module registering
  into the old group key `configure` still lands in Settings. Translations
  moved with the keys (de Einstellungen, es Ajustes, fr Paramètres,
  it Impostazioni).
- **Settings menu groups fold.** Each group (Data intake, Intelligence & AI,
  Policies & automation, Access, Platform, module groups) is a heading
  button; a group starts folded unless it holds the page on screen or was
  opened in this browser (`veyrs.cfg.open`). The icon rail still shows all.
- **Content adapts to the window.** The 1760 px centred column is gone
  (`--pad` = the gutter): page head, tabs and content share one width, and
  the Settings menu sits against the sidebar instead of floating mid-screen
  on wide monitors.
- **Account menu: Style, Appearance and Language are submenus.** One row
  each with the current value; the submenu opens beside the menu (below it on
  a phone). Keyboard: ArrowRight / Enter / Space open it on the checked
  choice, ArrowLeft / Escape return to the row, Tab closes everything.

## 0.48.0 — the account in the corner, four console styles, findings grouped

Owner requests.

- **Account menu, top right.** The account left the sidebar foot: one menu
  button beside the notifications holds My account, the console **style**,
  **light / dark / system**, the **language**, Documentation and Sign out
  (menu-button pattern; arrows, Home, End, Escape, Tab). The sidebar ends with
  Configure.
- **Four console styles**: *Current* (Midnight / Porcelain), *Atlas* (executive,
  airy: brand navy sidebar, separate cards), *Mono* (minimal, typographic:
  neutral greys, outlines, big numerals) and *Sentinel* (SOC mission control:
  dense, square, cyan signal, mono numerals). Each has its own light and dark
  palette, scoped to `:root[data-style]` in `console.css`; Horizon, the fourth
  sample, was not kept.
- **Style and appearance are stored on the account**:
  `PATCH /auth/me/preferences` accepts `ui_style` (`current|atlas|mono|sentinel`)
  and `ui_appearance` (`light|dark|system`), closed lists, 422 otherwise. The
  account's value wins at sign-in; an account with none adopts what the browser
  was using, so nothing changes on screen at the first sign-in. The language
  was already stored on the account (`PUT /auth/me/locale`) and is now also in
  the menu.
- **Romansh withdrawn**: the `rm` catalogs (console and API), the language
  entry, the CLI choice and the AI instruction are gone; `rm` is a 422 like any
  unknown code and an account stored as `rm` reads as English.
- **Findings, grouped** (the default layout of the Findings page; *List* keeps
  the flat table and its pager): one row per CVE, asset, owning team or
  severity with its roll-up under the matching column (worst severity, top
  risk, EPSS, CVSS, overdue count, owners, oldest), opened in place; the open
  group's header stays pinned while its rows scroll; a row opens an inline
  panel (risk factors, ownership, SLA) with the link to the finding. Bulk
  selection and every filter, saved view and queue work as in the list. Each
  style draws it its own way.
- **API, additive**: `GET /findings/groups?by=cve|asset|team|severity&order=
  risk|epss|cvss|sla|oldest|count` with every `GET /findings` filter (one shared
  WHERE clause, `_filtered_findings`); `GET /findings` gains
  `vulnerability_id`, orders `epss`, `cvss`, `oldest`, and `cve_id` /
  `asset_name` on each row.

## 0.47.1 — API display text in the six languages

- **Server-side localization of API display text** (`veyrs.i18n.localize`,
  `veyrs.i18n_catalogs`): module names, domain headings, descriptions,
  resource notes and job descriptions (`/admin/modules`, `/system/modules`,
  `/system/jobs`, the 409 dependency messages), dashboard widget titles,
  descriptions, column headings and "module off" reasons, built-in dashboard
  names, SOAR step types and fields, Sentinel's catalog, controls, scoring
  factors, modes and settings form, remediation platforms, event field
  descriptions, network requirements and workflow actions follow the
  request's language (stored account language, else `Accept-Language`, else
  English). Keys, codes and identifiers never change; the English answer is
  unchanged. 823 new API strings, translated into de, es, fr, it, rm.
- **`scripts/i18n-extract-api.py [--check]`** builds `backend/veyrs/i18n/en.json`
  from every `gettext()`/`N_()` literal and every display catalog; the test
  suite fails when it is stale.
- **Console extractor**: a single lower-case word set in `<em>`, `<strong>`,
  `<b>` or `<i>` (`is <em>not</em> undone`) is now extracted (47 new core
  strings, translated); `<code>` stays untranslated.
- Reference data stays English by design (framework controls, ATT&CK, CWE/CVE
  text, starter rules, hunting templates, starter playbooks and workflows,
  built-in role names): docs/functional/i18n.md.

## 0.47.0 — platform expansion

VEYRS becomes a platform of switchable modules. A module that is off answers
404 `module_disabled`, runs no job, starts no unit and loads no console script;
its data and tables stay (Configure → Platform → Modules, `veyrs modules`).

**Default on:** `intel_plus` and `dashboards` (an upgrade starts using them at
once: intel_plus fetches its eight enabled sources on the next ticks, OSV being
the largest download; dashboards adds the widget and report catalogue).
**Off by default:** `events`, `detection`, `cases`, `sentinel`, `tip`,
`hunting`, `ueba`, `easm`, `attack_paths`, `bizservices`, `sbom`, `cloud`,
`identity`, `secrets_exposure`, `soar`, `remediation_plus`, `changes`, `grc`,
`xdr`. **Built-in sections now switchable** (on by default, behaviour unchanged
until switched off): `ai`, `compliance`, `risk_register`, `reports`, `agents`,
`cmdb`, `knowledge`.

- **Platform core** (ADR 0010, 0011): module registry, dependencies and the
  admin API, the module jobs tick (`veyrs-jobs.timer`, `job_runs`/`job_state`),
  the unit reconciler (`veyrs-modules-sync.timer`), console module loader
  (`registerModule`: nav, routes, Configure pages, panels on finding/CVE pages,
  extra finding states, `VEYRS.download`), console in six languages (en, de, es,
  fr, it, rm; English catalogs extracted from the sources; a Language card on
  My account). Built on the 0.46.0 console redesign: its theme manager (Light /
  Dark / System, `theme-boot.js`) is the only one, and `VEYRS.setTheme` is its
  setter; `VEYRS` also exposes the redesign's `pager`, `statePage`, `fmtAgo`.
- **Security events** (`events`, ADR 0012): partitioned event store
  (PostgreSQL, ClickHouse optional), syslog/HTTP ingest through Redis Streams,
  parsers, VQL, risk-based alerting (RBA), maintenance windows, trusted networks.
- **Intelligence+** (`intel_plus`, ADR 0013): GHSA, OSV, Exploit-DB,
  Metasploit, VulnCheck KEV, MSRC, CERT advisories; CVE history and
  exploitability timeline; extended finding lifecycle; risk engine with slots
  (a fact counts once), factor weights and a full score breakdown.
- **Sentinel** (`sentinel`, ADR 0014): SATOM's Sentinel ported, 13 controls,
  responder as its own system user, SATOM delegation.
- **Detection and cases** (`detection`, `cases`, ADR 0015): VQL / Sigma /
  statistical / sequence / correlation rules with reviewed immutable versions,
  alerts, ATT&CK coverage, case management with evidence chain of custody.
- **Exposure** (`easm`, `attack_paths`, `bizservices`, ADR 0016): external
  attack surface from the scan agent, potential-path attack graph, business
  service health.
- **TIP, hunting, UEBA** (`tip`, `hunting`, `ueba`, ADR 0017).
- **Extended coverage** (ADR 0018): appsec scanner formats and OWASP/ASVS/CWE
  mapping, code ownership (core); `sbom`, `cloud`, `identity`,
  `secrets_exposure` modules.
- **SOAR, remediation intelligence, change management** (`soar`,
  `remediation_plus`, `changes`, ADR 0019).
- **GRC, posture dashboards and reports, XDR** (`grc`, `dashboards`, `xdr`,
  ADR 0020).
- **Integration:** one priority factor per fact (incident: sentinel; TIP
  exploitation: tip; internet exposure: easm under the built-in `exposure`
  name, counted once), the registry refuses duplicates; Sentinel emits the SOAR
  events `sentinel.incident` / `sentinel.action_ineffective`; SOAR updates
  cases and adds tasks through the cases contract; one shared MITRE ATT&CK
  catalogue (`veyrs.data.attack`, v20.1); summaries for dashboards and GRC
  (alerts, cases, external surface); SBOM reads OSV advisories from
  intel_plus per covered ecosystem. The core compliance signal `no_overdue_kev`
  no longer passes on an unscanned estate (scan coverage required, as in GRC).
- **Deploy:** `install.sh` installs `veyrs-jobs.timer` and
  `veyrs-modules-sync.timer` (enabled), the module units
  `veyrs-ingest-syslog`, `veyrs-ingest-worker`, `veyrs-soar-worker` (installed,
  started only while their module is on) and the Sentinel responder
  (`veyrs-responder` user, `/etc/veyrs-responder`); the Docker stack gains
  `jobs`, `ingest-worker` and `soar-worker` in the workers profile. Schema:
  233 tables (137 in module packages), created by `init-db`.
  Console `app.js?v=61`, `console.css?v=31`, `theme-boot.js?v=2`.

## 0.46.0 - Console redesign: appearance modes, data visualization, adaptive layout

Console only; no API, schema or backend behaviour changes. Design record: `docs/DESIGN_SYSTEM.md` section 00.

- **Light, Dark and System appearance**, System by default. The choice is in the sidebar theme menu, on My account (Appearance) and in the command palette. It applies instantly, persists, follows the operating system live in System mode, and no longer flashes dark for light users (`theme-boot.js`, a new head script).
- **Charts drawn at real size**: axis text and line widths no longer scale with the screen. Detected vs remediated is now per-period columns on one scale; the CVSS and EPSS histograms read low to high (they were drawn backwards, against their captions); risk-trend ticks are round numbers; the Open-findings sparkline plots the backlog. Every chart has a value-first tooltip, line charts a crosshair, and charts are keyboard-navigable.
- **Severity colours split** into chart-mark and text tokens and re-validated for colour-blind separation in both themes; light-theme severity no longer renders olive or brown. A fixed categorical series palette replaces the severity and status hues that charts had borrowed. The KEV tile is critical on both dashboards.
- **Adaptive layout**: phone drawer that is out of the tab order when closed (scrim, Esc, focus management); icon rail by default on tablets; tablet dashboards in two columns; no orphaned KPI tile; the donut legend no longer overflows at 1200–1330 px; content centred on ultrawide screens with full-width bars; 44 px touch targets on touch screens; full-screen dialogs on phones.
- **Lists**: a single pager that stops at the end; Intel CVE, KEV and Notifications are paged (they stopped at 50 rows); server-side column sorting where the API supports it; labelled filters that apply on change; sticky table headers; readable "Also filtered by" chips; Overdue tickets marked; "No title in feed" instead of a repeated identifier.
- **Dialogs** keep the user's input when the server refuses a request and show the error inside the dialog; fields are validated before submit; labels are linked to their fields; dialogs no longer grow past the screen. Document upload works again (it read the file after the dialog had closed).
- **Finding detail**: "Why this score" is rendered from the engine's data instead of raw JSON; secondary actions are in a More menu; the vulnerability row names the CVE.
- **Accessibility**: CVSS metrics are radio groups; navigation carets are hidden from screen readers and the current page carries `aria-current`; the notification count is announced; form field borders meet 3:1; forced-colors mode keeps chart marks and active markers; error toasts are alerts and stay until dismissed; 403/404/error pages have a heading and a next step.
- **Search**: the top-bar search opens the command palette with the typed text; its first row is "All results for …"; saved views of every list appear.

## 0.45.0 - Password rotation for local accounts

The 0.44.0 maximum age existed but could not make anybody rotate a password. Now it can:

- **A session no longer outlives the password.** `/auth/refresh` refuses to renew the
  session of a local account whose password expired (audited `password_expired`); every
  renewal used to grant 14 more days, so a console left open never met the sign-in check.
  The person is sent to sign in, which opens the change-password screen.
- **Every clock starts when the age is switched on.** Saving a policy with a maximum age
  stamps `password_changed_at` on local accounts that had none (accounts older than 0.44.0),
  so the first expiry lands `max_age_days` after the save, never at once.
- **Warning before the deadline:** new policy field `warn_days` (default 14, 0-90, fewer than
  the maximum age). Inside it the topbar shows "Password expires in N days" (linking to My
  account) and the sign-in says so; My account shows when the password was last changed and
  when it expires. `/auth/me` carries `password_changed_at`, `password_expires_at`,
  `password_days_left`, `password_warn`, `password_change_reason`.
- **Change required by an administrator:** new column `users.password_must_change`. Set by
  *Require change* on the Users list (`POST /users/{id}/require-password-change`, `user:write`,
  local accounts only, ends the account's sessions now, audited
  `user.password_change_required`) and by *Ask for a new password at the first sign-in* when an
  administrator creates an account (`require_password_change` in `POST /users`, default false in
  the API, checked in the console). The next sign-in opens only the change screen, which says
  why; setting one's own password clears it.
- **Who is affected:** the Password policy page counts local accounts and how many are expiring,
  expired or asked to change; the Users list has a Password column (`UserOut.password_state`,
  `password_expires_at`, `password_changed_at`, `password_must_change`).
- Schema: `users.password_must_change BOOLEAN NOT NULL DEFAULT false` (`sync-schema` adds it).

## 0.44.3 - Triage queue removed

- The Triage queue (`#/triage`) is gone: menu entry, route, icon, its keyboard
  shortcuts, its command-palette entries, its styles and the links to it. Findings are
  worked on the Findings list (bulk Create tickets / Assign) and on each finding page
  (Create ticket, Accept risk, Transition).
- What only the queue did for saved views moved to the Findings list: the three starter
  views are seeded on first visit there, and a view of your own can be renamed or deleted
  from the list head (the rename path of the save dialog had no caller before). Saved
  views in the command palette open the Findings list with their filters.
- The daily digest e-mail linked to the queue; it now links to the never-triaged
  findings, highest risk first (`#/findings?state=new&order=risk`).
- An old `#/triage` bookmark lands on "not found".

## 0.44.2 - Getting Started removed

- The Getting Started page (`#/guide`) is gone: menu entry, route, icon, its own
  styles and the triage explainer's link to it. The pipeline-chain styles stay:
  the Vulnerability scanner page uses them. An old `#/guide` bookmark now lands
  on "not found".

## 0.44.1 - Dashboards menu always expanded

- The Dashboards entry of the menu always shows Executive, Technical and SLA, on
  every page, with no caret to collapse it (NAV item flag `open: true`).

## 0.44.0 - Password policy, password reset by e-mail, repository set from the console

### Accounts
- **Password policy** per organization (*Configure → Access → Password policy*,
  `GET`/`PUT /password-policy`): minimum length above the installation floor,
  optional character classes, no name / user name / e-mail in the password,
  reuse history, maximum age (an expired password opens only the
  change-password screen) and whether self-service reset is allowed. Every rule
  is explained on the page; defaults follow NIST SP 800-63B (no expiry, no
  composition rules). New columns `users.password_changed_at`,
  `users.password_history` (`init-db` / `sync-schema` adds them).
- **Forgotten password**: *Forgot your password?* on the sign-in screen; an
  8-digit, single-use code by e-mail, valid 15 minutes; the request never
  reveals whether an account exists. Local accounts only.
- **My account**: the e-mail address can be changed, proved by a code sent to
  the new address (the old one is told); fields have room between them; the
  password rules shown are the organization's.
- A wrong current password on My account no longer signs the console out (any
  401 used to be treated as an ended session).

### Software update
- The git repository can be set in the console by a platform administrator
  (URL, sealed token, allowed signers; audited), so a customer can update from
  their own vetted copy. `https://` and `ssh://` only; re-checked by the root
  updater, which reads it through `veyrs update-git-source`.
  `VEYRS_UPDATE_GIT_URL` in `.env` still wins and locks the field.

### Console
- Dashboards first in the menu, and the console opens on them.
- Menu groups start expanded (a group you close stays closed; new key
  `veyrs.nav.closed.groups`).
- The dashboard time range sits on the same line and height as Scope and Export.
- Explanations run wider (fewer lines); the footer is centred and carries the
  organization name, which left the logo; the Configure page names it too.
- Administration → Platform lists Organization before Secret storage, as the
  menu does.

## 0.43.0 - Updates from a git repository; configuration moved to Configure

### Software update
- **Update method** (Configure → Software update): *Signed packages only*,
  *Git repository only* or *Both* (the default until chosen). Stored
  installation-wide (`installation_settings`, key `update.methods`), changed
  with `PUT /admin/updates/methods` by a platform administrator, audited
  `software.update.method_changed`. A source the method excludes is shown but
  not applicable, in the page and in `POST /admin/updates/apply`.
- **From the git repository**: a new `git` source. The repository is set in
  `.env` only (`VEYRS_UPDATE_GIT_URL`, `VEYRS_UPDATE_GIT_TOKEN`,
  `VEYRS_UPDATE_GIT_CA_FILE`, `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS`): the console
  chooses whether to use it, never where it points, because the root updater
  runs what it fetches. The API lists the `vX.Y.Z` tags (`git ls-remote`,
  cached an hour). `scripts/veyrs-updater.sh` clones the tag, checks the
  declared version, the tree and (with signers) the tag signature, drops the
  clone's `.git` so the install stays native, backs up and runs the tree's
  installer. The token travels in an HTTP header through `GIT_CONFIG_*`; URL
  credentials are redacted from every step and message.

### Console
- Footer on every page with the running version (from `/healthz`) and a link
  to the documentation.
- The **Knowledge Base** opens from the top bar, beside the search; it left
  the Intelligence menu.
- **Configure → Threat intel feeds** (`#/feeds`): Sources, Feed runs and
  Schedule moved out of Threat Intel, which keeps CVE, CISA KEV and News.
- **Configure → AI providers & policy** (`#/aiconfig`): Providers, Policy and
  AI audit moved out of the AI Assistant, which keeps Ask and Natural-language
  search. The policy page now says what the policy is and what each field
  does, and edits every field the API accepts (local ceiling, secret and
  personal-data removal, prompt-injection blocking, daily call limit were not
  editable before). Natural-language search explains itself and offers example
  questions.
- Old links (`#/intel?tab=sources|runs|schedule`, `#/ai?tab=policy|providers|audit`)
  redirect to the new pages.
- Configure is grouped by purpose, in the menu and in the hub: **Data intake**,
  **Intelligence & AI**, **Policies & automation** (with the risk register
  switch), **Access**, **Platform**. The old "Operations" heading is gone.

### Tests
- `tests/test_update_methods.py` (methods, tags, API, and the root updater
  cloning from a real local repository, signed and unsigned tags, redaction)
  and `tests/test_console_config_reorg_0430.py`.
- `tests/test_phase42_console_screens.py::test_both_tabs_are_in_the_sidebar`
  had been failing since 0.42.0 (it matched whole NAV lines; the rows gained
  `ico:`). It now matches the entry.

## 0.42.5 - Updates without the wheels when the Python packages do not change

### Software update
- A release copied to the host without `veyrs-<v>-wheels-x86_64.tar.gz`
  (Software update > Upload, or `source=local`) is no longer refused with
  "copy every file of the release". After the signature check, and before the
  backup or any change, the updater resolves the new `requirements.txt`
  against the installed virtualenv with `pip --dry-run --no-index`: when every
  pinned package is already there the update goes ahead without the wheels;
  otherwise it is refused and names the file to add. The wheels are 96 MB of
  a 104 MB release; the source tarball is 7 MB.
- `install.sh` with no wheelhouse no longer goes to PyPI when the virtualenv
  already holds every pinned version (`venv_has_every_package`): it installs
  with `--no-index` and skips the pip self-upgrade, so an offline host updates
  with the source tarball alone. A new install, or a release that changes a
  package, still needs the wheels or PyPI.
- `scripts/veyrs-offline-update.sh`: the host-side offline update, shipped as
  `update.sh` in the small `veyrs-<v>-update.tar` (signed release without the
  wheels). It checks the package question before the backup, backs up the
  database and the tree first, runs `veyrs-setup.sh` with no questions and
  checks `/healthz`. The wheels file and, for Docker, the image bundle are
  taken when they are beside it.

## 0.42.4 - Console updates back up a local database without configuration

### Software update
- A native install whose database is on the same host no longer needs
  `VEYRS_UPDATE_PRE_HOOK`: when no hook, `BACKUP_DSN` or
  `VEYRS_UPDATE_SKIP_BACKUP` is set, the updater runs `scripts/backup.sh`
  before installing (a superuser dump through peer authentication, checked for
  one data section per table). No installer ever wrote the hook, so until now
  every fresh native install refused console updates with "no pre-update
  backup". The API's "can apply" check makes the same decision
  (`services/updates.default_backup_hook`).
- Explicit settings still win: a hook of your own, `BACKUP_DSN`, or
  `VEYRS_UPDATE_SKIP_BACKUP=1`. A remote database with none of them is still
  refused, with a message that says why.
- The `.env` written by `install.sh` explains the backup arrangement.

## 0.42.3 - AI providers that sign in with an expiring token

### AI providers
- **Sign-in with a renewable token** (Configure > AI > Providers > Add provider > Authentication), for gateways that take no static API key: a technical user signs in, or a client authenticates, and the gateway returns a token valid for a limited time. Two modes next to the existing **API key**, for the `openai` and `openai_compatible` kinds:
  - **Sign in with a user:** POST user name and password to a token URL (JSON or form body, field names configurable) and read the token from the answer (`access_token`, `token`, `id_token`, or a dotted path you name).
  - **OAuth 2.0 client credentials** (RFC 6749 section 4.4): client ID and secret as HTTP Basic, optional scope.
- **Session lifetime: Auto.** Leave it empty when you do not know how long a session lasts: VEYRS reads `expires_in`, then `expires_at` / `expiry` / `exp` (epoch seconds, milliseconds or ISO 8601), then the token's own `exp` claim when it is a JWT, and otherwise assumes 240 s (user sign-in) or 300 s (client credentials). A value you type is a maximum: when the server says less, the server wins. The token is renewed before it expires (10 % of the lifetime, at most 60 s, early), and when the gateway still answers 401 VEYRS signs in again and retries once; a second 401 is an error, not a loop.
- **Test sign-in** button on each token provider (`POST /ai/providers/{id}/test`, `ai:admin`): signs in now and shows the lifetime and where it came from. A failed sign-in is reported as a result (`ok: false` and the HTTP status), never with the password, the secret or the token, and is recorded in the audit trail (`ai.provider.sign_in_tested`).
- The password or client secret is sealed in the new column `ai_providers.auth_secret_enc`, which `veyrs secrets status / migrate / rekey` cover like every other credential; a token mode never also stores a static key. New nullable columns `auth_mode`, `auth_config`, `auth_secret_enc` (`veyrs sync-schema` adds them).
- **Add provider in the console sent no `slug` and no `is_external`**, so the API refused every provider added from the dialog with 422. The dialog now derives the slug from the name, asks whether the endpoint is external, offers the OpenAI-compatible kind, and shows the Enabled column from the right field.
- Tests: `tests/test_ai_token_auth.py` (lifetime from each source and the ceiling, renewal timing, request shapes for both modes, 401 renew-and-retry once, no retry on other errors, static keys unchanged, validation, sealed storage, the Test endpoint). Not yet tested against a real customer gateway.

## 0.42.2 - Platform administration is a role

### Who can open the installation-wide pages
- **An installation could have nobody able to open Software update, Installed software, Network access, Trust store or Web certificate.** Those pages, the global intelligence feeds, the built-in compliance frameworks and the unattributed sign-in events required `users.is_superuser`, a flag set only by the installer's first account or by `veyrs platform-admin` on the host. Any other administrator, including one added from the console, got 403, and the console offered no way out.
- **Now a platform administrator is** an account with `is_superuser` (unchanged), or an account holding the new permission `platform:admin` **in the organization VEYRS was installed for** (the oldest active organization; organizations are only created on the host). Organization Administrators carry it through their wildcard; the new built-in role **Platform Administrator** (`platform-admin`) carries only it, for people who should update or re-certify the installation without administering the tenant. Administrators of any other organization of a multi-tenant installation, API keys and enrolment-only sessions still get 403 (`security/platform.py`, one gate: `api/v1/updates.platform_admin`).
- The 403 on those pages now says who has access and where to grant it. The built-in role is created by `init-db`, which every update runs.

### Users
- **"Invite user" is now "Add user".** It never sent an invitation: it creates the account with the password you type, active at once. The dialog now says so.

- Tests: `tests/test_platform_admin_role.py` (home-organization administrator opens the pages; another tenant's administrator does not; the role alone opens them and nothing else; the role is worthless outside the home organization; an administrator adds a platform administrator from the console; API keys and enrolment sessions never qualify; home is the oldest active organization). `tests/conftest.py` seeds a home organization on an empty test database so fixture tenants are never home by accident.

## 0.42.1 - Offline update, and the product site redesign

### Install and update on a host with no repositories
- **`install.sh` step 1 no longer stops an offline host.** It ran the package manager's refresh (`zypper refresh`, `apt-get update`, `dnf makecache`) first and died when that failed, so no release could update a machine without reachable repositories, although an update needs no new package. Now, when the refresh or the install fails, step 1 reads the package database (`rpm -q --whatprovides`, `dpkg-query`): if every required package is already installed it warns and continues; if one is missing it stops and names it. With the release wheelhouse beside the source tarball (`veyrs-<ver>-wheels-x86_64.tar.gz`) a native update now needs no network at all. Docker installs were already able to update offline with `--images`.
- **Image builds on SUSE:** the public export's binary guard admitted the console fonts only when `file --mime-type` said `font/woff2`. `file` before 5.33 (openSUSE Leap 15 / SLES 15 ship 5.32) answers `application/octet-stream`, so `publish-images.sh` refused to build on the SUSE image builder. The fonts are now also admitted by their `wOF2` signature, in `frontend/console/fonts/` only; any other octet-stream is still refused (`tests/test_export_binary_guard.py`).
- **Container images could not be built since 0.35.5:** `public-export.sh` renumbers every private IPv4 literal, and it rewrote the four block definitions in `scripts/ip-guard.sh`'s own allowlist (the RFC 1918 blocks and the CGNAT block) to `198.19.x`. The exported guard, which `publish-images.sh` runs on every image, then refused the CGNAT definition in `net_guard.py`. The guard now compares those definitions by octets, so the export leaves it unchanged (`tests/test_ip_guard_survives_export.py`).
- **`veyrs-docker backup` refused every good dump on a Docker host:** it counted the dump's TABLE DATA entries with the HOST's `pg_restore`, hid its error, and a Docker host normally has no PostgreSQL client, so the count was 0 and the dump was declared truncated (measured on openSUSE Leap 15.6: 89 tables in the container, 0 on the host). The dump is now listed by the postgres container's `pg_restore` (`tests/test_docker_backup_verify.py`).
- **Docker installs older than 0.41.0 could not be updated:** 0.41.0 made `VEYRS_REDIS_PASSWORD` required in `compose.yaml`, and `veyrs-setup.sh` reused an existing `veyrs.env` as it was, so the update stopped at "validate compose configuration" (measured: 0.35.6 to 0.42.1). The reuse path now adds a Redis password when it is missing; database and signing secrets are never generated for an existing install (`tests/test_setup_docker_env_upgrade.py`).
- Tests: `tests/test_installer_offline_packages.py` runs the real step-1 code against fake `rpm` and `dpkg-query` (offline with every package, offline with one missing, refresh fine but install failing, online as before, presence read from the package database only).

### Product site redesign (site only; no runtime change)
- **New design** for the product site (`site/web/build_web.py`): executive home page (value statement, console call to action, an illustrative decision-queue panel marked as such, standards and compliance strip, severity-versus-risk comparison, the five-step chain, capabilities, principles, security and trust, deployment options, closing call to action), deep-navy hero and page heads on light content, inline SVG icons instead of emoji, an HTML topology diagram, sticky "On this page" rail on the manuals. Design decisions in `site/design-system/veyrs-web/MASTER.md`.
- **Five languages:** English at the root, Spanish, German, French and Italian under `/es/`, `/de/`, `/fr/`, `/it/`, from `site/web/i18n/<lang>.json`; `<html lang>`, `canonical`, `hreflang` with `x-default`, translated titles and descriptions, and a keyboard-accessible language switcher that keeps the reader on the same page. The two manuals stay in English in every locale, under a localized notice.
- **Navigation:** five entries (Capabilities, Architecture, Security, Download, Documentation) plus the language switcher and "Open the console". "Manual", "Install" and "Docs" are now reached through the **Documentation** hub, which explains which document to read and links the user manual, installation, architecture and availability, security, the API reference and the full documentation. Every previous URL still exists. The Docs Center header follows the new navigation.
- **Fonts self-hosted:** the console's Inter and JetBrains Mono are copied to `assets/fonts/` at build time; the product-site vhost's CSP is now `style-src 'self'; font-src 'self'` (`--webfonts google` keeps Google Fonts for a host whose CSP still requires it). Still no JavaScript.
- **Facts corrected on the pages:** the native API service runs as the unprivileged `veyrs` account (the download page still called it root), the current lockout and two-factor model, the parser list (Burp was named but has no parser; Bandit, CodeQL/SARIF, Gitleaks, Checkov, npm audit and pip-audit were missing), the release assets (wheels, not an image bundle), the Network access menu path (Configure → Platform). The report-format count is read from the parser registries at build time. Unverifiable counters (CVE totals, test counts) were removed.
- **Links:** documentation links inside the rendered manuals go to the Docs Center on the LAN build (to the public mirror in the public build); the API guide, installation guide and ADR index have explicit targets for both builds.
- Tests: `tests/test_site_i18n.py` (key completeness, tags, code spans and placeholders kept, untranslated values, every page in every locale, the hreflang set, the switcher, no broken relative link or anchor in either build, no LAN host in the public build, no inline script or style, self-hosted fonts, the vhost CSP); `tests/test_site_render.py` now walks every locale.

## 0.42.0 - Web certificate, and a one-level Configure menu

### Added
- **Web certificate** (Configure > Platform > Web certificate, platform administrators only). The certificate VEYRS itself presents on HTTPS, obtained one of two ways that the page offers side by side:
  - **A. Request it here, sign it with your CA:** VEYRS generates the private key (RSA 2048/3072/4096 or ECDSA P-256/P-384) and a CSR with every name in the SAN; you download the CSR, have it signed by your corporate or public CA, and upload what it returns. The key never leaves VEYRS.
  - **B. Upload a certificate and its private key:** PEM pair (encrypted keys with their passphrase) or PKCS#12 `.pfx`/`.p12`.
  Either way the certificate is checked before it can be installed (server certificate, `serverAuth`, names, validity, key and signature, chain of trust against the public roots plus the trust store) and refused with the reason when a check fails. The private key is sealed like every other credential and no response returns it.
- **Installation on every app node** by a root timer, `veyrs-tls-sync.timer` (every 30 s, installed by `install.sh`): writes `/etc/veyrs/tls`, tests nginx's configuration and rolls back without reloading when it is refused, reloads, connects to its own port 443, compares the fingerprint and reports. The page shows each node ("Serving HTTPS", "Error" with the reason, "Not reporting"). Roll back to a previous certificate, stop serving HTTPS, and an optional HTTP to HTTPS redirect that spares `/healthz`, `/readyz` and `/metrics`.
- `include /etc/veyrs/tls/nginx/*.conf;` in the console, Docs Center and product-site vhosts (a no-op until a certificate is installed). New tables `web_certificates`, `web_tls_nodes`, `installation_settings` (installation-wide); `veyrs init-db` creates them.

### Changed
- **Configure menu: one level, no tree.** Administration no longer expands into twenty indented text items: its sections **Access**, **Data intake** and **Platform** are menu groups of their own and every entry is a row with its own icon, like Data sources or Automation. Each of those pages has its own title and description (it used to read "Administration" on all twenty), the breadcrumb names the section (Configure / Platform / Trust store) and the Configure overview shows one card per section. Data sources, SLA & Policies and Automation show their tabs in the page again. The current entry is scrolled into view in a long menu.

### Fixed
- An `add_header` inside the console's `location /static/` dropped the server's CSP, HSTS and X-Frame-Options for every static file; every location now keeps them (guarded for all vhosts).

## 0.41.0 - Audit fix round

Fixes the findings of the documentation audit ([risks and debt](audit/risks-and-debt.md), [security risk register](security/risk-register.md), inconsistencies (page retired in 0.91.x)) on top of 0.40.0. The final status of every row is in those registers: 75 fixed, 9 partially fixed, 2 accepted, 1 not a bug, 5 open for an owner decision.

### Security
- **Dependencies (R-01):** the 10 vulnerable pins are upgraded (pypdf, python-multipart, starlette 1.3.1 with fastapi 0.134.0, pillow, certifi, dnspython, pyasn1, pytest); python-jose, ecdsa and rsa are replaced by PyJWT with the same algorithm allow-lists. OSV: 0 advisories in 55 pins.
- **Supply chain (R-21, partial):** `requirements.txt` carries sha256 hashes and every installer uses `--require-hashes`; `scripts/sbom.sh` writes a CycloneDX SBOM; `scripts/osv-check.py` exits 1 on any advisory. There is no CI definition yet.
- **Sessions (R-08, R-15):** access tokens carry `users.token_version` and end on logout, password change, MFA reset, deactivation and deletion; each sign-in starts its own refresh family and reuse revokes only that family.
- **Lockout and rate limits (R-13, R-14, R-24, R-25):** per-source exponential back-off, an account lock only from failures spread over several sources, `VEYRS_LOCKOUT_EXEMPT_NETWORKS`, `veyrs unlock`; password and MFA endpoints charge the budget; the limiter keys only verified identities and retries Redis every 30 s.
- **MFA and SSO (R-07, R-10, R-11, R-12, R-26):** per-organization `require_mfa` (`PUT /api/v1/mfa-policy`) with enrolment-only tokens and a console card; OIDC needs `email_verified`, binds the flow to the browser with an HttpOnly cookie and refuses locked users; the delivered-code guess counter is an atomic `INCR`.
- **Audit trails (R-05, partial):** a trigger makes `audit_log`, `ai_audit_log` and `auth_events` append-only (retention deletes excepted); `auth_events` gets FORCE RLS and `GET /api/v1/auth-events`.
- **Tenancy (R-23):** the production API refuses a superuser or BYPASSRLS role; an ORM hook flags statements run with no tenant bound.
- **API (R-03, R-04, R-17, TD-03, TD-04, TD-23, TD-24):** global search honours team scope; `X-Correlation-ID` is validated; OpenAPI is off in production unless `VEYRS_EXPOSE_OPENAPI=true`; built-in compliance frameworks and the global CVE/EPSS/KEV feeds are platform-administrator only; `PATCH /organization` refuses `settings` and `is_active`; `http_json` pagination stays on the configured origin.
- **Outbound guard (R-09, partial):** `services/net_guard.py` checks every connector, scanner, ITSM and AI-provider URL (metadata and link-local always refused; loopback and private ranges configurable).
- **Deployment (R-06, R-19 partial, R-22, R-27, R-28):** the API service runs as an unprivileged `veyrs` account; the container stack defaults to production; Redis requires a generated password; every nginx location keeps the security headers; the test database URL moves from `.env` to `.env.test`.
- `assert_production_safe` refuses an unset `VEYRS_SECRET_KEY` (R-18); HKDF uses `cryptography` (R-20). R-02 verified not a bug (no secret objects in the history). R-16 accepted.

### Fixed
- **Finding identity (TD-01, TD-33):** the SCA dedupe key uses the resolved CVE; duplicate vulnerability and RACI rows are refused by NULLS NOT DISTINCT keys.
- **Closure (TD-02, TD-28, ADR 0009):** absences count only on assets the run covered; automation never re-closes remediated or verification findings.
- **Importers (TD-05, TD-25, TD-32, TD-46, TD-52):** asset index built once per run; nmap XML parser; soft-deleted import assets revived; ticket counter race; SQL inventory coverage.
- **SLA and notifications (TD-07, TD-08, TD-14, TD-16, TD-17):** escalation targets resolve to people and levels count from the deadline; the hourly tick dispatches notifications, reaps agent leases and expires risk acceptances.
- **Workflows (TD-18, TD-29):** `finding.state_changed`, `finding.risk_changed` and `intel.kev_added` fire; `manual` and `schedule` and the `webhook` and `slack` notify channels were removed from the builder (nothing implements them); states come from `FindingState`.
- **API (TD-06, TD-20, TD-22, TD-30, TD-47, TD-48, TD-51, TD-53, TD-56, TD-62, TD-63):** risk simulate, AI threat summary, partial knowledge update, pagination metadata, password minimum from the setting, ServiceNow deep links, 409 on unique violations, upload cap, `--org` on CLI commands.
- **Agent (TD-26, TD-49):** a watchdog extends the lease and enforces the timeout; the lease token travels in `X-Agent-Lease`.
- **Console (TD-13, TD-21, TD-40, TD-60):** keyboard-operable rows, tabs and skip link, 4.5:1 contrast, natural-language search payload, Configure rail `aria-label`.
- **Operations (TD-09, TD-10, TD-34, TD-35, TD-36, TD-41, TD-43, TD-44, TD-64):** backup refuses a truncated dump, database pool sizes are settings, atomic docs build and `publish-sites.sh`, test Redis isolation.
- **Code comments and generators (IC-C02 to IC-C34):** stale comments corrected; `/intel/health` also reports CWE; the digest triage link uses `public_base_url`; the asset-source test fetches one page; `scripts/gen-schema-doc.py` reads the sealed-column registry, lists named, unique and partial indexes and prints `TIMESTAMPTZ`; installer and backup scripts no longer carry false table counts or claims.

### Changed
- `POST /intel/feeds/nvd|epss|kev` and `POST /intel/articles` answer **200** (they answered 202 but ran synchronously). Clients that accept any 2xx are unaffected.
- GET requests no longer write (knowledge views use `POST /knowledge/{id}/view`); unhandled errors use the error envelope.
- Feed ingestion needs a platform administrator (a user token; API keys are refused). `/api/v1/openapi.json` needs `VEYRS_EXPOSE_OPENAPI=true` in production. Connectors pointing at loopback need `VEYRS_OUTBOUND_ALLOW_LOOPBACK=true`.
- `cors_origins`, `public_base_url` and `smtp_from` default to empty; production refuses an unset `public_base_url` and an `smtp_host` without `smtp_from`.
- The agent lease query parameter is accepted for one more release and logged as deprecated.

### Added
- CLI: `veyrs unlock`, `dedupe rehash`, `dedupe merge-duplicates`, `recompute-escalation`, `maintenance`, `tick`, `prune` (with retention settings), `seed-defaults`; `--org` for `mfa-setup`, `mfa-reset` and `platform-admin`.
- Versioned idempotent schema steps applied by `init-db` (`backend/veyrs/schema_steps`, TD-38 partial); new indexes for dashboards and search, and trigram indexes once pg_trgm is installed (TD-54).
- `GET /api/v1/auth-events`, `PUT /api/v1/mfa-policy`, `tick` health in `GET /intel/health`.
- Scripts: `migrate-service-user.sh`, `install.sh --with-backup-timers`, `publish-sites.sh`, `ci.sh`, `check-docs-refs.py`, `freeze-deps.sh`, `sbom.sh`, `osv-check.py`; ADR 0009 (closure per covered asset).
- Settings: `VEYRS_LOCKOUT_EXEMPT_NETWORKS`, `VEYRS_EXPOSE_OPENAPI`, `VEYRS_OUTBOUND_ALLOW_LOOPBACK`, `VEYRS_OUTBOUND_ALLOW_PRIVATE`, `VEYRS_DB_POOL_SIZE`, `VEYRS_DB_MAX_OVERFLOW`, `VEYRS_RETENTION_*_DAYS`, `VEYRS_REDIS_PASSWORD`; see the settings table in the system manual.

### Operator actions on upgrade
1. Run `veyrs init-db` (schema steps, the audit trigger, `auth_events` policies). The NULLS NOT DISTINCT step refuses while duplicates exist: run `veyrs dedupe merge-duplicates` (dry run first, then `--apply`) and repeat.
2. Run `veyrs dedupe rehash` (dry run, then `--apply`) to move old finding keys to key revision 2.
3. Run `veyrs recompute-escalation` (review), then `--apply` (silent).
4. Run `veyrs prune` as a dry run before the first tick: the tick now prunes by retention and the first run deletes everything past the defaults.
5. Run `veyrs seed-defaults --org <slug>` for existing tenants that lack risk profiles.
6. On existing nodes run `scripts/migrate-service-user.sh` to move the API service to the `veyrs` account (it rolls itself back if `/healthz` fails; `--rollback` undoes it).
7. Move the test database URL from `.env` to `.env.test`.
8. Reinstall dependencies with `pip install --require-hashes -r requirements.txt` (the installers do it).
9. Update the execution agent client so it sends `X-Agent-Lease`.
10. Optional: have a database superuser install the `pg_trgm` extension, then run `veyrs init-db` again to create the trigram search indexes.
11. Define a `ciso` role (or `EscalationPolicy.targets`), or level-4 escalations fall back to organization administrators. Check that feed pushers use a platform-administrator token and that clients of `/api/v1/openapi.json` and loopback connectors set the new settings.

### Tests
- Targeted runs only; the full suite was not run for this entry.
- New files: `tests/test_fix_api.py`, `tests/test_fix_auth.py`, `tests/test_fix_deploy.py`, `tests/test_fix_deps.py`, `tests/test_fix_ingest.py`, `tests/test_fix_sla.py`, plus the contrast guard (`tests/test_console_contrast.py`) and the docs-reference guard; `tests/test_schema_steps.py` applies every schema step twice.

## 0.41.0 documentation - Documentation reengineering (no runtime change)

### Added
- **Documentation rebuilt against the code (0.39.1).** New domains under `docs/`: `executive/`, `architecture/` (C4, dependencies, data flows, sequences, deployment), `functional/` (21 feature areas), `api/` (guide + generated per-tag reference + `openapi.json`), `database/` (ER diagrams for all 89 tables, lifecycle, queries, backup), `operations/`, `troubleshooting/`, `security/` (architecture, authentication, authorization, hardening, risk register), `integrations/`, `testing/`, `frontend/`, `design/`, `reference/` (configuration, permissions, inventory, traceability, coverage, glossary), `audit/` (audit report, inconsistencies, undocumented features, risks and debt) and `internal/` (environment notes, excluded from the public export). Every hand-written document carries front matter (purpose, scope, version, verified date, status, sources, related). The legacy manuals keep their paths and were corrected against the code.
- **`scripts/gen-reference-docs.py`** generates the API reference, configuration, RBAC matrix and inventory from `create_app()`, the settings and the models; `--check` is guarded by `tests/test_docs_reference_is_current.py`. Traceability and coverage are regenerated from the docs and checked for presence only.
- **Diagrams as code:** Mermaid blocks in the Markdown are the editable source; `scripts/render-diagrams.py` pre-renders them to `docs/diagrams/rendered/<hash>.svg` (needs node + mermaid-cli on a dev machine, never on the nodes); `tests/test_docs_diagrams.py` fails when a block has no SVG.
- **`scripts/check-docs-links.py`** checks every internal link and anchor of a built portal.

### Changed
- **Docs Center redesigned** (`site/build.py`, `site/static/`), design system from the UI UX Pro Max skill persisted in `site/design-system/veyrs-docs/` (MASTER + portal overrides): domain dashboard home, hierarchical sidebar, breadcrumbs, search with `/` shortcut, per-page table of contents with scroll-spy, document metadata header, status badges, callouts, build-time syntax highlighting, copy buttons, light and dark themes. Still zero third-party dependencies; legacy URLs (`/<NAME>.html`, `/adr/…`) unchanged. Fonts are copied at build time from `frontend/console/fonts/`. `tests/test_docs_center.py` rewritten for the new contract (the 0.38.2 "product-site palette, no dark variant" rules are superseded by the owner's request).
- `scripts/public-export.sh` excludes `docs/internal/*`. `scripts/gen-schema-doc.py` writes front matter.

## 0.40.0 - TLS trust store

### Added
- **Trust store** (Configure → Administration → Platform → Trust store; `GET/POST /admin/trust-store`, `GET/PATCH/DELETE /admin/trust-store/{id}`, `POST /admin/trust-store/probe`). Import a company root or a whole chain (PEM paste, or a PEM/DER file); only CA certificates are accepted, a server certificate in the paste is skipped with the reason; re-importing updates in place (fingerprint is the identity). Enable / disable / remove, decoded view, expiry state, and an "incomplete chain" warning for an intermediate whose issuer is neither in the store nor a public root. "Test a server" connects from the API node and names the cause of a failure (untrusted issuer, host-name mismatch, expired, self-signed). Platform administrators only; every change and every test is audited.
- **Every outbound TLS client uses it:** asset sources (CMDB), scanner connectors, ITSM + Confluence, directory (LDAPS / StartTLS via `ca_certs_data`), OIDC discovery + token exchange, SMTP STARTTLS (notifications and e-mail 2FA), Telegram, AI providers, the secret vault (when no `VEYRS_VAULT_CA_FILE` is pinned), the update check and the intelligence feeds. The CAs are ADDED to the public roots (system + certifi), never substituted; with no private CA httpx keeps its own default. A connector's "verify TLS: off" stays off. A store that cannot be read falls back to the public roots, never to no verification.
- New installation-wide table `trusted_cas` (in `GLOBAL_TABLES`, no RLS: it is installation configuration, not tenant data). Nothing is written to disk: each node builds its context in memory from the database and re-reads it every 30 s, so both app nodes agree without a copy step and the API's `ProtectSystem=strict` sandbox needs no new path.

### Tests
- New `tests/test_trust_store.py`: import/reject/idempotency, chain gaps, the context carries the public roots plus the CA, disabled CA leaves, unreadable store never disables verification, a real TLS handshake against a local server signed by a throwaway CA (before/after import, self-signed), probe input validation, platform-admin-only API with audit, and a static guard that every module importing httpx/smtplib/ldap3 references the trust store.
- Targeted only; full suite not run.

## 0.39.1 - Configure menu folds; readable policies; release export unblocked

### Changed
- **Configure menu is narrower (216 px) and folds to an icon rail** (button at its top, remembered per browser). Folded, wide tables get the full width and the page's own tab bar (and Administration's section switch) comes back, so no sub-view is stranded.
- **Dates never wrap inside a cell.** `fmtDate`/`fmtDay` use no-break spaces; "Sep / 07, / 2026, / 02:05 PM" stacked four lines high in narrow columns (Import runs).
- **Policies read as text, not JSON.** Escalation ladders render as `L1 4 h → Team › L2 8 h → Team Manager …`; SLA "Applies when", assignment "Match" and risk-profile "Weights" as key/value chips. The exact JSON stays in the tooltip.
- **Asset criticality no longer uses severity colours.** A neutral pill with a four-step level mark (`critPill`) in the asset list, asset detail, finding detail and the CVE exposure table. Criticality is a business rating; red "critical" assets read as incidents. Risk bands keep severity hues (they are a risk severity).

### Fixed
- **The public release export was blocked since 0.37.0, for two reasons.** (1) The binary guard refused the console's self-hosted `.woff2` fonts: now allowed, only under `frontend/console/fonts/`. (2) `install.sh` lost its executable bit in `cfa2566`: every documented `sudo ./install.sh` failed with "Permission denied", and `publish-github.sh` refused the tree ("install.sh missing"). Restored to 100755. Also, `tests/test_console_docs_link.py` (0.38.1) carried an internal host name that the topology guard refused; it now compares against the vhost's own `server_name`s. `test_phase52_release_signing::test_the_offline_publish_harness_passes` passes again.

### Tests
- New `tests/test_console_readability_0391.py` (4), `tests/test_executable_bits.py` (5); `tests/test_console_configure_frame.py` +1 (rail).
- Targeted only; full suite not run.

## 0.39.0 - Console: Configure is a page of its own

### Changed
- **Configure has its own page with its own menu** (owner request). The sidebar now shows Configure as a single entry at its foot instead of a tree of five pages and 30+ sub-views. It opens `#/configure`: an overview with one card per area (Vulnerability scanner, Data sources, SLA & Policies, Automation, Administration). Every Configure page renders inside the same frame: a menu on the left (Overview, the pages, and the current page's sub-views with Administration's Access / Data intake / Platform headings), the page on the right. Breadcrumbs start with a link back to Configure. Below 900 px the menu folds behind a button naming the current page.
- Inside the frame a page's own tab bar (and Administration's section switch) is hidden when the menu already lists every one of its tabs; the page head loses its full-width band and becomes the body's header. Built from the NAV group, so menu, breadcrumbs and routes read one source; the sidebar and the frame share one visibility filter (`navShown`: scanning mode, risk register, ticketing mode). Errors and 403s land inside the frame, so the menu stays. `console.css?v=20`, `app.js?v=46`.

### Tests
- New `tests/test_console_configure_frame.py` (9): among them, every tab a page hides has a menu entry. `tests/test_console_nav_pin_bottom.py`: the pinned group renders through `navSolo`.
- Targeted only; full suite not run. Known failure carried from 0.37.0: `test_phase52_release_signing::test_the_offline_publish_harness_passes`.

## 0.38.3 - Docs text readable in dark mode; Configure stays at the foot of the menu

### Fixed
- **Docs Center text was white on white for anyone whose system runs in dark mode.** The pages still loaded `veyrs-tokens.css`, whose `prefers-color-scheme: dark` block redefines `--text` and `--border`, the same names the 0.38.2 stylesheet took from the product site. The docs pages no longer link the tokens (the product site never did); `veyrs.css` declares `color-scheme: light` and its own focus ring. The file stays in `/static/` for the console.
- **Configure moved back under Reporting whenever it was open.** 0.38.2 pushed it down with `margin-top: auto` inside the menu, which only held while it was closed; on a Configure page the group is forced open and is taller than the free space. It now has its own block, `#nav-pinned`, between the menu and the account bar: the gap stays above it, and when open it grows upwards to at most 45% of the window and scrolls inside. `console.css?v=19`, `app.js?v=45`.

### Tests
- `tests/test_console_nav_pin_bottom.py` rewritten for the separate block (5); `tests/test_docs_center.py`: `test_docs_pages_do_not_load_the_tokens_stylesheet`.
- Targeted only; full suite not run. Known failure carried from 0.37.0: `test_phase52_release_signing::test_the_offline_publish_harness_passes`.

## 0.38.2 - Docs Center in the product site's style; Configure at the foot of the console menu

### Changed
- **Docs Center (`site/build.py`, `site/static/veyrs.css`) now looks like the product site.** At the owner's request it drops its own dark theme and wears the product site's chrome: the same navy navigation bar with the same links (read from `build_web.NAV` at build time, Docs active, Console button), the same dark gradient band at the top of every page carrying the document title and its category, a white reading surface, the product site's cards, code blocks, tables and navy footer. The docs sidebar (now with the search box) and the on-this-page rail stay. On a phone the bar folds behind ☰ like the product site, and the document list opens inline from *Browse documents*. New `--site-url` / `--console-url` options; defaults are environment A.
- **Console: Configure sits at the foot of the menu**, just above the account bar and behind a hairline, apart from the daily groups. Expanded, it follows the other groups and the menu scrolls. `console.css?v=18`, `app.js?v=44`.

### Tests
- `tests/test_docs_center.py`: the dark-palette guard becomes `test_stylesheet_uses_the_product_site_palette` (every product-site variable must have the same value in `veyrs.css`); new `test_docs_chrome_is_the_product_site_chrome` and `test_the_documents_title_moves_into_the_band`.
- New `tests/test_console_nav_pin_bottom.py` (3).
- Targeted only; full suite not run. Known failure carried from 0.37.0: `test_phase52_release_signing::test_the_offline_publish_harness_passes` (export guard vs. the console's `.woff2` fonts).

## 0.38.1 - Console: the Documentation link works

### Fixed
- **The Documentation link reloaded the console.** Both console links (shell foot and login page) pointed at `/`, which on the console vhost is the console itself. The link dates from when the console and docs shared a host. They now open `/documentation` in a new tab, and every console vhost redirects it: A's `infrastructure/nginx-veyrs-console.conf` to the Docs Center (`veyrs-a`), the Docker `docker/console.conf` and the vhost `install.sh` generates to the repository docs (`install.sh` honours `DOCS_URL`). The Docs Center cannot be mounted under a prefix on the console host because its links are root-absolute.

### Tests
- New `tests/test_console_docs_link.py` (7). Targeted console guards run; full suite not run.
- Known failure, not from this change: `test_phase52_release_signing::test_the_offline_publish_harness_passes`. Since 0.37.0 (`cfa2566`) the console ships six self-hosted `.woff2` fonts and the public-export binary guard refuses them, so the GitHub export is blocked until the guard allows them.

## 0.38.0 - Console redesign: "Midnight Ops"

**Why.** After 0.37.0 the owner confirmed seeing the new build (access log: their browser loaded `app.js?v=42`) and still judged it "just as ugly". Both earlier rounds had stayed inside the old visual rules, so they could only polish. This release replaces the presentation layer, with the owner's explicit authorisation and palette (midnight, graphite, cool blue, subtle gold, two separately designed themes).

### Changed
- **Two themes, designed separately:** *Midnight* (default) and *Porcelain*. Full token sets for both in `console.css`; the light theme has its own light sidebar and darker semantic hues.
- **Shell:** new sidebar (categories as rows with drawn icons and chevrons, tree lines, gold active marker, user and theme/docs/sign-out at the foot), translucent 48 px top bar with breadcrumbs, search and notifications.
- **Every page:** the page head is a full-width band with its tabs as the lower edge; panels are hairline with a header strip; every grid of stat cards in the console becomes a single divided strip; tables have quiet uppercase headers, tabular figures, no-wrap identifiers; pills are compact with a severity dot; new buttons, inputs, segmented controls, tabs, modals, toasts, skeletons, empty states.
- **Dashboards:** executive = KPI strip with deltas and sparklines, risk trend (smooth, gradient, labelled latest value), backlog composition donut with legend table, detected vs remediated as two smooth series, severity vs risk, an operations list, ranked assets/environments/products, all on a 12-column grid. Technical and SLA re-composed the same way (SLA by severity gains a compliance bar per row).
- **Login:** midnight hero with gold-ringed acronym key; form side follows the theme.

### Tests
- `tests/test_console_design_system.py`: the navy-light-chrome guard is replaced by `test_both_themes_are_designed_on_their_own` (both blocks define the full key set; light does not reuse the dark sidebar).
- New `tests/test_console_redesign_0380.py` (8): default theme, KPI strip + 12-column grid in all three dashboards, strips for every stat grid, series colours, a drawn icon per nav group, the monotone curve never overshooting (runs where `node` exists; verified on the build host). 5/5 mutants caught.
- Targeted: 467 passed, 1 skipped (the node test, on the API nodes). Full suite not run.

## 0.37.0 - Console redesign, second pass: self-hosted type, breadcrumbs, KPIs with history, time range

**Why this round.** After 0.36.0 the owner reported seeing no change. Two causes: the console's `index.html` was served with no `Cache-Control` at all, so browsers cached it heuristically (for days, given an old `Last-Modified`) and kept loading the previous `app.js?v=`; and 0.36.0's changes were mostly token-level and easy to miss.

### Fixed
- **Stale console after a deploy:** `location /` on every console vhost (A's `infrastructure/nginx-veyrs-console.conf`, the Docker `docker/console.conf`, and the vhost `install.sh` generates) now sends `Cache-Control: no-cache` via `expires -1`. Not `add_header`: inside a location that would drop every server-level security header, the CSP included.
- **0.36.0 regression:** the severity composition strip reused the `.stack` class, whose new 12 px height and `overflow: hidden` collapsed the console's six `.stack` layouts (CVSS score panel, automation severity pickers, several forms). The strip is now `.compo`.

### Changed
- **Type:** Inter and JetBrains Mono self-hosted (`frontend/console/fonts/`, Latin subsets, woff2, OFL 1.1 / Apache 2.0, ~127 KB). Before this, the console rendered in whatever the OS had (DejaVu on Linux). `install.sh` installs the folder; the Docker image already copies `frontend/console/`.
- **Shell:** breadcrumbs (group / page / sub-view / record) on the left of the topbar, search with icon and shortcut hint on the right, avatar initials, sign-out as an icon button, tab title per page.
- **Page head:** larger title, descriptions over ~180 characters fold to two lines behind *More*.
- **Dashboards:** time range 30 d / 90 d / 6 mo / 1 yr (the API's `days`, never offered before). Executive opens with four KPI tiles carrying the window's signed change and a sparkline from the payload's own series; a risk trend chart with axes, gridlines, real gaps for empty buckets and per-bucket hover; *Show data* tables under the trend and the detected/remediated chart; an *Exposure and operations* row of five tiles. SLA compliance gets a ring gauge against the 90 % target.
- **Components:** skeleton loaders instead of "Loading…", an icon on empty states, one styled chart tooltip, sentence-case pills with a severity dot, denser table header, row hover marker, tabular figures in every cell, filters as a toolbar, two-column KPIs on phones.
- **Accessibility (independent audit of this diff):** deltas say improved/worse in text, folded descriptions unfold when a link inside them takes focus, the tooltip closes on Esc, meters have an accessible name, sparklines list their values, pill contrast raised where it measured 4.2-4.3:1, forced-colours fallback for skeletons.

### Tests
- New `tests/test_console_redesign_0370.py` (10): one `.stack` definition with no size, `.compo` for the strip, `expires -1` and no `add_header` in `location /` of all three vhosts, fonts present/declared/installed, no font from another origin, dashboard ranges inside the API's 7-730, null buckets end a segment, every view gets crumbs/title/busy state. 5/5 mutants caught.
- Targeted: 460 passed across the console, vhost, installer, container and docs guards. The full suite was not run.

## 0.36.1 - The sidebar scrolls to the page you are on

Administration has 18 sub-entries; with its Platform block open, the
highlighted entry sat below the fold of a 900 px window and the menu looked
as if nothing were selected. `renderNav()` now scrolls the menu (never the
page) to bring the active entry into view. Found on the live 0.36.0 console.

## 0.36.0 - Console redesign: brand light theme, drawn icons, grouped administration

**The console's light theme was not the brand.** The 2026-08-23 reskin had
replaced the brand neutrals with warm greys, moved the sidebar off navy and
raised the radii to 12–14 px, so the two themes differed in shape as well as
colour and neither matched `BRAND.md`. DESIGN_SYSTEM §12 listed the drift; this
release closes every console item on that list.

- **Theme.** Light now takes the brand values from `veyrs-tokens.css` (canvas
  `#F5F7FA`, border `#D9E0EA`, ink `#0B1220`, secondary `#526070`, Deep Navy
  sidebar). Both themes share one sidebar treatment, the 3/5/8 px radii, the
  tab underline and the table header band. Active menu entry: a tint plus a
  2 px electric marker instead of a filled blue bar.
- **Icons.** One drawn SVG set (`ICONS` in `app.js`, 24-unit grid, 1.75 stroke,
  `currentColor`) replaces the Unicode glyphs and the two emoji in the menu and
  the shell. Drawn, not fetched: the console still loads nothing external.
- **Navigation.** Administration's 18 tabs are three sections — Access, Data
  intake, Platform — as a segmented control on the page and as labelled blocks
  in the sidebar. Threat Intel's feed pages sit under "Feeds", AI Assistant's
  policy/providers/audit under "Configure". The one-entry "Tools" group is gone;
  the CVSS Calculator sits under Intelligence. "Risk register" was a page tab
  with no menu entry; it now has one (Administration → Platform).
- **Dashboards.** Executive opens with a 100 % composition strip of open
  findings by severity, every segment labelled with count and share. SLA
  compliance carries a meter against the 90 % band. Stat tiles that need
  attention carry a 3 px tone edge as well as the coloured number. The SLA
  "By severity" table is ordered critical → informational (it followed the
  API's GROUP BY order, Low above Medium).
- **Colour discipline.** Severity colours mean severity only: running jobs are
  info blue; partner exposure, stale feeds, escalation levels, "update
  available", "not in lock" and "recommended" use `st-warn`; isolated assets,
  compensating controls, enabled feeds and patch steps use `st-ok`; internet
  exposure is an ink outline. `sevColour()` falls back to neutral, not to
  VEYRS blue (a CVSS 0.0 was painted in the identity colour). Every colour
  literal in `console.css` sits in a token block.
- **Spacing and layout.** 310 inline `style="margin…"` attributes on eleven
  different spacings became utility classes on the 4 px scale; breakpoints are
  640 / 900 / 1000 only. On a phone the topbar keeps a usable search field and
  truncates the user name instead of wrapping.
- **Accessibility.** Focused fields show a ring again (`--focus-ring` is a
  colour and was being used as a box-shadow). Dialogs close on Escape (topmost
  only), trap Tab and return focus to their opener; the toast stack is a live
  region. Light high/medium/warning pill text and dark links were below 4.5:1
  and are now 4.8–5.2:1; the dark KEV pill is 6.6:1. The theme toggle applies
  before it stores, so a private window no longer swallows the click.
  `veyrs-tokens.css` is cache-busted.
- **Guard.** `tests/test_console_design_system.py` (10 tests; 7/7 mutants
  killed): no colour literal outside token blocks, no radius above 8 px, navy
  chrome in light, no identity-colour severity fallback, every menu icon drawn,
  no glyph icons in the shell, Administration tabs/sections/sidebar agree, no
  one-entry menu group without a sub-menu.

No API, schema or backend behaviour changed. Not released to GitHub.

## 0.35.6 - One rule for the caller's address; dead code and stale assumptions removed

**The audit log and the rate limiter disagreed about who was calling.** Four
routers recorded the first `X-Forwarded-For` entry, four recorded
`request.client.host`, sign-in recorded the header again, and the rate limiter
read the header only when `VEYRS_TRUST_PROXY_HEADERS` was set. The first entry
of that header is whatever the caller sent (nginx appends to it), so the
recorded address could be forged, and behind a second proxy the same person
appeared under two addresses depending on the page they used.

- One rule: the caller's address is `request.client.host`, everywhere.
  uvicorn already resolves it through its trusted-proxy list, so nothing in
  the application reads `X-Forwarded-For` any more. `security.deps.audit_actor`
  replaces eight copies of `_actor`; `ratelimit.client_ip` and sign-in use the
  same value. `tests/test_client_address.py` guards it.
- `VEYRS_TRUST_PROXY_HEADERS` is gone (an old `.env` that still sets it keeps
  booting; the value is ignored). The trusted-proxy list is
  `VEYRS_FORWARDED_ALLOW_IPS`: the native unit now takes it from `.env`
  (default `127.0.0.1`), as the container always did. **Behind a second proxy**
  (a load balancer in front of the node's nginx) list both, comma-separated,
  or every user is recorded and rate-limited as that proxy.
- Container stack: `VEYRS_FRONT_PROXY_IPS` (empty by default) adds a front
  proxy on the Docker host to the list; the manual's TLS section says when it
  is safe to set.
- Removed, never read: the settings `VEYRS_TAGLINE`, `VEYRS_MAX_UPLOAD_MB`
  (upload limits are fixed per endpoint and now documented as such),
  `VEYRS_AI_LOCAL_BASE_URL` and `VEYRS_AI_LOCAL_MODEL` (AI providers live in
  the database; the Network access page no longer lists an endpoint nothing
  connects to).
- Removed, never referenced: twelve functions and classes in the backend, one
  in the console, a duplicate `_me` in the sign-in router, the obsolete
  `sync.sh`, the empty `workers/` directory, fourteen placeholder SVGs and
  the `veyrs-maintenance` units (they only ran `run-sla`, which the hourly
  intelligence tick already runs).
- `models.tenancy.settings_block` replaces eight identical copies of the
  per-organization settings reader.
- Corrected: the backup script's header no longer names hosts or a policy
  count and says plainly that an "off-host" copy on the database's own machine
  protects nothing; the product site no longer quotes a policy count; the
  scanner agent's examples no longer use a retired hostname; four directory
  READMEs describe what the directories contain.

Not run: the full test suite. Run: the targeted files for every surface
touched (listed in the release note).

## 0.35.5 - No address of ours in anything published

**The public tree, the release tarballs and the image bundles carried our
addresses.** The exporter mapped fleet hosts to `10.50.0.x` but let through
six addresses of our own LAN as "textbook examples", the LAN /24 itself and
every other private literal, and its guard only looked at two internal /24s.
The container images were worse: `publish-images.sh` built them from the
internal checkout, so every image bundle shipped `scripts/public-export.sh`
(the internal-to-public address map) and the un-rewritten backend.

- `public-export.sh`: fleet hosts now map into `198.18.50.x`; a second pass
  renumbers every other private literal (RFC1918, CGNAT) into
  `198.19.N.x`, one /24 per source /24 with the host octet kept, so a CIDR
  and the hosts inside it still agree. `198.18.0.0/15` is the RFC 2544
  benchmarking block. Kept: the RFC1918 block definitions and the Docker
  stack defaults (`172.29.0.0/16`, `172.31.250.0/24`).
- New `scripts/ip-guard.sh`: deny-by-default sweep over EVERY IPv4 literal
  (grep + awk). Allowed: documentation, benchmarking, loopback, link-local,
  multicast, reserved, netmasks, five public resolvers, `1.2.3.0/24`
  placeholders, the block definitions and the Docker defaults. Public
  addresses are findings too.
- `publish-github.sh` `verify_tree`: the same policy, implemented separately
  with Python's `ipaddress`, so one bug cannot blind both checks.
- `publish-images.sh`: the build context is the public export, never the
  checkout; after the build, the application directories of all three images
  are swept with `ip-guard.sh` and any finding aborts before the push.
- `test-publish-github.sh`: two new refusals -- a former "example" LAN
  address and a public address inside the tarball.

Tests: the 21 test files the renumbering touches, run on the exported tree
(the one known failure is `test_the_writable_path_is_the_tracked_var_directory`:
`var/` is excluded from the export by design), and
`scripts/test-publish-github.sh`. Full suite not run.

## 0.35.4 - Product site home page title

**The product site's home page was titled "VEYRS — VEYRS".** `page()` in
`site/web/build_web.py` appended " — VEYRS" to every page title, including the
one page titled with the brand itself. `page_title()` now keeps
`<Page> — VEYRS` for every other page and titles the home page
`VEYRS — Unified Cybersecurity Risk Management` (brand, then the tagline the
page already carries). Guard: `test_no_product_page_title_repeats_the_brand`
in `tests/test_site_render.py` builds the site and requires exactly one
"VEYRS" in every `<title>`; the 0.35.3 template fails it. Full suite not run.

## 0.35.3 - Console dialogs accepted by the API, CWE 5.0, native timers, superuser restore

**Five console dialogs answered every click with HTTP 422.** Their payloads had
drifted from the schemas of the routes they post to:

| Dialog | Sent | The API requires |
|---|---|---|
| Accept risk… (finding page) | `justification`, `until` as a JSON body | `reason` (10 characters minimum) and `until` in the query string |
| New SLA policy | `name`, `hours`, `priority`, `conditions` | `slug` and `remediate_within_hours` |
| New risk profile | no `slug`; weights keyed `cvss`, `epss`, `kev`, … | `slug`; the engine reads `technical`, `exploitability`, `business`, `exposure` |
| New team | no `slug` | `slug` |
| Invite user | `full_name: null` when left empty (marked optional) | `full_name`, 2 characters minimum |

The console now sends what the API accepts: the finding page's Accept risk uses
the query string and triages a `new` finding first, exactly like the Triage
queue; SLA policies, risk profiles and teams derive a slug from the name (as
workflows already did); Full name is required and checked before the call. The
SLA policy list now reads `remediate_within_hours` and `is_enabled` (it showed
"— h" and "Yes" for every row), and the sample conditions use keys the SLA
matcher reads (`exposure`, not `internet_exposed`). Guard:
`tests/test_console_dialog_payloads.py` parses each dialog's payload out of
`app.js` and compares it with the route's Pydantic schema (unknown keys,
missing required keys, `|| null` on a required field), then posts the same
shape over HTTP. Mutation: the 0.35.2 `app.js` fails 6 of its 9 tests.

**The other six console gaps listed in APP_FLOW are fixed too.** The Compliance
Coverage export asks for a framework and sends `framework_id`; Preview on a
report card shows the report data in a dialog (it linked to a route that
answered with the catalogue); the Dashboards gate is `report:read` and the Data
sources gate `importer:read` (`dashboard:read` and `integration:read` are not
permissions, so the command palette never offered those screens); the ITSM
connectors and Documentation tabs open without `importer:read`; the empty CVE
and KEV lists say how feeds actually run instead of naming a button that does
not exist; the risk-profile help text states the age penalty the engine
applies. The login form no longer pre-fills this deployment's organization
slug on every installation, and the hostname/IP placeholders are neutral
examples. `app.js?v=38`.

**The CWE feed failed on every tick from 2026-10-28.** MITRE's CWE 5.0 moved
the XML namespace from `http://cwe.mitre.org/cwe-7` to `cwe-8` and renamed
`<Categories>/<Category>` to `<Groupings>/<Grouping>`. The parser matched the
`cwe-7` literal only, so every element was unrecognised and `sync-cwe` raised
"CWE catalogue parsed to zero weaknesses"; `veyrs-intel-sync.service` ended
`failed` every hour (NVD, EPSS and KEV still ran). It now accepts any `cwe-N`
namespace and both element names; a grouping keeps the `Category` abstraction
older rows have. The live 5.0 catalogue parses to 1,477 entries (431
groupings). The error message now names the root element, so the next schema
change is diagnosable from the journal. Guard: two new tests in
`tests/test_phase25_cwe_catalog.py` with a fixture of the 5.0 shape; mutation:
pinning `cwe-7` again, or dropping `Grouping`, fails them.

**A native install now refreshes its intelligence.** `install.sh` installed
the API and the updater and only named the timers, so a host installed with it
scored against install-day CVE/EPSS/KEV data forever. Step 7 now installs and
enables `veyrs-intel-sync.timer` and `veyrs-digest.timer` (`--skip-timers`
opts out, with a warning), through `run` so `--dry-run` writes nothing. A
re-run, including the one the in-product updater does, leaves a timer the
operator disabled off, because on a multi-node install the intel timer is a
singleton. The repository's `integrations/systemd/veyrs-intel-sync.*` were a
daily 03:30 timer without `OOMPolicy=continue` while the nodes ran an hourly
tick with it; the repository now ships what production runs. Guard:
`tests/test_installer_timers.py` runs the real block under bash with stubs
(fresh install, re-run with a disabled timer, dry run, `--skip-timers`);
mutation: the 0.35.2 `install.sh` and a re-enabling variant both fail it.

**`scripts/restore.sh` restored as the application role.** With
`FORCE ROW LEVEL SECURITY` on the tenant tables, that drops the schema and
then has the data load refused. It now restores as a superuser: peer
authentication as `postgres` when the database is local, otherwise
`RESTORE_DSN` (checked to be a superuser before anything is stopped or
dropped), preserves ownership (no `--no-owner`), and fails with the API left
stopped if no organization came back. `scripts/backup.sh` refused nothing when
the database was remote and peer authentication reached a different, local
Postgres (environment A's primary application node has one); it now refuses
and asks for `BACKUP_DSN`. Guard: `tests/test_restore_as_superuser.py` runs
both scripts with every database tool stubbed; mutation: the 0.35.2 scripts
fail 5 of 6 and 1 of 6 respectively. No real restore was run.

**Environment A.** The secondary node's agent configuration pointed at the
retired `veyrs-app` host; it now names `veyrs-app-1` (the agent stays
disabled there). Stray console files in the primary's docs docroot removed.

**The Docker Compose manual's worked example had drifted since 0.35.2.** Its
§5.D copy of `docker/compose.yaml` and its `.env` listing lacked
`VEYRS_ENCRYPTION_KEY_PREVIOUS`, so `tests/test_docs_worked_example.py` failed
two tests at 0.35.2. Re-embedded.

Docs: APP_FLOW (gaps section, gates), INSTALL, SYSTEM_MANUAL, ARCHITECTURE,
USER_MANUAL, TECHNICAL_REQUIREMENTS, DOCKER_COMPOSE_MANUAL (and the matching
`docker/compose.yaml` comment), DISASTER_RECOVERY (restore as superuser,
`RESTORE_DSN`), IMPLEMENTATION_PLAN (P1-3, P1-8, P2-8 resolved),
`scripts/README.md`. Full suite not run; targeted tests listed in the
operations record.

## 0.35.2 - Encryption key rotation, key material out of the repository, Docs Center

**`VEYRS_ENCRYPTION_KEY` can now be rotated without losing a stored
credential.** `VEYRS_ENCRYPTION_KEY_PREVIOUS` (comma-separated) lists earlier
keys that decrypt but never encrypt (`MultiFernet`), and the new
`veyrs secrets rekey [--apply] [--org SLUG]` re-seals every local copy (`v1:`
values and the local half of `vm1:` mirror values) under the current key, with
the same guarantees as `secrets migrate`: dry run by default, compare-and-swap
per row, an unreadable row is reported and left alone, a second run converts
nothing, `vault:` values are not touched. Production refuses a previous-key
list that contains the current key. Procedure:
DISASTER_RECOVERY.md, "Planned key rotation". Guard:
`tests/test_secret_rekey.py`.

**Key material is no longer tracked.** The 2026-08-10 backup directory
(`var/backups/`, with its `env` and a full dump) was committed; it is now
untracked and `/var/` is in `.gitignore`. Both keys it carried were still the
live ones and have been rotated in environment A; the internal history was
rewritten to drop that directory and `.bootstrap-credentials`.

### Docs Center, project documents, design system, docs corrected against the code

**The documentation site is now the VEYRS Docs Center.** Requested: every VEYRS
document, including the colours and formats, in one documentation centre of its
own (not inside another product's). `site/build.py` now builds a home page with
one card per category (Start here, Requirements & architecture, Design & brand,
Install & operate, Security, Engineering, Decision records), a search page over
`search-index.json` (client-side, external script, no inline handlers), a search
box in the header, and colour swatches next to every `#RRGGBB` code on the docs
site only (the renderer shared with the product site is unchanged). The site
now wears the brand: the header mark is `veyrs-mark-gradient.png` and the
favicon `veyrs-favicon.png` instead of a placeholder shield drawn in a generic
blue to violet gradient, and `veyrs.css` uses the BRAND.md dark palette
(`#070D18` background, `#0080FF` links at 5.1:1). Guard:
`tests/test_docs_center.py` (every doc filed in a category, home and search
cover every page, brand mark and palette, swatches only on the docs site).

**New documents.** `TECHNICAL_REQUIREMENTS.md` (platform, sizing, ports, TLS,
configuration, authentication, backups, HA, non-functional limits),
`APP_FLOW.md` (sign-in, screen map, view to route to API to permission, the
core journeys), `TESTING_GUIDE.md` (`scripts/test.sh`, targeted runs, guardrail
tests, mutation proof, console verification in a headless browser),
`IMPLEMENTATION_PLAN.md` (delivery workflow, delivered phases, ADR register,
open work by priority; excluded from the public export) and `DESIGN_SYSTEM.md`
(stylesheet ownership, every token with contrast, theme selection, components,
value formats, CSP rules, known deviations). `BRAND.md`: the Logo section now
describes the real PNG set; the `.svg` files and the flat mark PNGs are marked
as placeholders not for UI; the token example uses variables that exist.

**Documents corrected against the code** (each change verified in the source):
SYSTEM_MANUAL (rate limiter fails open; intel-sync timer daily 03:30 on a host,
hourly in Docker; `install.sh` installs only the API and updater units;
`VEYRS_SECRET_KEY` is refused only by the container entrypoint;
`VEYRS_MAX_UPLOAD_MB` is not enforced and the real limits are listed),
ARCHITECTURE, SECURITY, THREAT_MODEL, DEPLOYMENT, HIGH_AVAILABILITY (`pg_dump`
as the app role fails under RLS), DISASTER_RECOVERY (documents are database
rows; the weekly restore check), DATABASE (PostgreSQL 15 or newer), INSTALL,
README, DEVELOPMENT and CONTRIBUTING (targeted tests by default, no Alembic,
UTF8 test database, 4,379 CVSS vectors), USER_GUIDE, USER_MANUAL, ADMIN_GUIDE,
API, INTEGRATIONS (absent findings move to `remediated` after 1 miss for
`ci_cd` and 2 for `scheduled` engagements), ADR index (0008 listed; status
note on 0008), `.env.example` (`VEYRS_`-prefixed names), and the placeholder
READMEs in `tests/`, `scripts/` and `migrations/`. Operator hostnames and
addresses in user-facing docs replaced with example values.

## 0.35.1 - 2026-11-01 - "Affecting you" lens, and the CVE page lists the affected assets

**Threat Intelligence → CVE / CISA KEV: a new default lens, "Affecting you".**
The previous default, "Your estate", matched a CVE to the estate by product
name and never compared versions. Heartbleed (CVE-2014-0160, OpenSSL 1.0.1 to
1.0.1f) was therefore listed for an organization running only OpenSSL 3.0,
with 0 under "Your assets". Measured on environment A: 2,786 CVEs under the
product lens, 299 with an open finding.
- "Affecting you" (default) lists CVEs with at least one open finding. A
  finding is where version applicability was decided (correlation per asset or
  a scanner), so no second version comparer was added.
- "Software you run" is the old lens, renamed and now labelled as
  "versions not compared". "Whole catalogue" is unchanged.
- API: `GET /intel/cve` and `GET /intel/kev` take `exposed=true`. The default
  of `affects_estate` is unchanged, so existing clients see the same results.
  `GET /intel/health` adds `counts.cve_exposed` and `counts.kev_exposed`.
- One definition: `services.intelligence.exposed_cve_ids`.

**CVE detail → Affected assets was always empty.** `/intel/cve/{id}/exposure`
returned `findings` with bare asset ids, while the console read `assets`, so
the table said "Not present in your inventory" under a stat card that counted
5 assets (CVE-2023-44487 on A). The route now returns `assets` (name, hostname,
criticality, exposure, state, risk, SLA, finding link) and `internet_facing`.
It counts every vulnerability row for the CVE, not only the first, and narrows
the findings to the caller's team scope, like every other finding read.
- Tests: `tests/test_phase59_cve_exposure.py`.

## 0.35.0 - 2026-10-29 - RADIUS sign-in with the server's own second factor, and single sign-on (OIDC)

**Administration → Single sign-on (OpenID Connect).** This is an option to
configure; nothing is on by default. It works with any OIDC provider:
Authentik, Entra ID, Okta, Keycloak, Google.
- The flow is authorization code with PKCE (S256), `state` and `nonce`. The ID
  token is verified against the provider's JWKS for signature, issuer,
  audience, expiry, nonce and `at_hash`.
- The browser comes back with a one-time handoff (60 s). The console swaps it
  for tokens with a POST, so tokens never appear in a URL.
- Accounts are matched by e-mail. A provider that says `email_verified: false`
  is refused. Just-in-time accounts are off unless turned on.
- Groups can map to roles. `require_mfa_amr` can refuse a sign-in the provider
  does not report as multi-factor.
- A platform superuser is never signed in through SSO.
- The client secret is encrypted and write-only. "Check the provider" tests
  discovery, the signing keys and PKCE support.
- The sign-in page shows the SSO button only when some organization has SSO
  on. `/auth/sso` answers a boolean, never which organizations.
- Routes: `/oidc` (GET/PUT/test, `settings:admin`), `/auth/sso`,
  `/auth/oidc/{org}/start`, `/auth/oidc/callback`, `/auth/oidc/exchange`.
- Tests: `tests/test_phase58_oidc.py` (12), with 7 mutants killed.


**Administration → RADIUS.** An organization can send sign-ins to its RADIUS
server: FortiAuthenticator, NPS with the MFA extension, Duo proxy, FreeRADIUS
and the like. People then use the same password and token as on the VPN.
- **Access-Challenge is the second factor.** When the server asks for a code,
  the sign-in screen shows the server's own message ("Enter FortiToken code")
  and sends the code back with the server's `State`. VEYRS then does not ask
  for its own second factor. Push approval works too: the server holds its
  answer, so set the timeout to 60 s.
- **Message-Authenticator is required on every answer** and sent first in every
  request. An answer without one, or with a wrong one or a wrong Response
  Authenticator, is discarded as if it never arrived (Blast-RADIUS,
  CVE-2024-3596). This is not a setting.
- Up to four servers, tried in order on timeout. The challenge goes back to the
  server that issued it.
- Optional role mapping from `Class` or `Filter-Id`, using the same grant
  machinery as the directory.
- No just-in-time accounts. A platform superuser is never delegated.
- The shared secret is encrypted and write-only, at least 16 characters.
- The challenge id is random, valid for 180 s, single use and bound to the
  account.
- `/radius` (GET/PUT, `settings:admin`, refused to team-scoped identities) and
  `/radius/test`: a real exchange with a test account, step by step,
  challenge included.
- The Network access page lists the configured RADIUS servers (UDP).
- Interoperability measured against FreeRADIUS 3.2.4 with
  `require_message_authenticator = yes`: accept, reject,
  challenge → code → accept with `Class`, wrong code → reject, and a wrong
  secret → no answer.

**Fixed:** since 0.34.0, a sign-in that went through VEYRS's own second factor
recorded `auth:<mfa method>` instead of how the password was checked, and
skipped the Argon2 re-hash of an outdated local hash. The password's method is
now kept separately.

## 0.34.1 - 2026-10-28 - The first Docker administrator can open the installation pages

Found by installing the **published** 0.34.0 SUSE offline bundle on a pristine
Leap 15.6. The first administrator of a fresh Docker install could sign in, but
Software update, Installed software and Network access all answered 403. The
Docker initialiser ran `veyrs bootstrap` without `--superuser`; the native
installer always passed it. Every Docker install since the Software update page
shipped (0.33.0) had nobody who could open it.

- `docker/init.sh` creates the first administrator as a platform administrator,
  like `install.sh`.
- New host command `veyrs platform-admin --email <account> [--revoke]`, for
  installs created before this release. It is audited, and it refuses to revoke
  the last platform administrator. Docker:
  `/usr/local/sbin/veyrs-docker cli platform-admin --email <account>`.
- The 403 on those pages now names the page's scope and the command, rather
  than "software updates".

## 0.34.0 - 2026-10-28 - Two-factor by e-mail and Telegram, updates from a local copy, installed software, network access

**Two-factor sign-in: authenticator app, e-mail or Telegram.** A new **My
account** page (click your name) turns on a second factor, shows the
authenticator QR code and hands out ten single-use recovery codes. It also
changes the password.
- E-mail and Telegram codes are sent only after the password is verified.
  They are six digits, hashed in Redis, valid for 300 s and usable once. Five
  wrong guesses burn a code. Sending is throttled to one code per 30 s and six
  per 15 minutes.
- No relay, no bot or no Redis means the sign-in fails closed.
- Recovery codes are stored as SHA-256 and each works once. They are also
  accepted to turn MFA off and to replace the codes.
- `POST /auth/mfa/activate` now answers **200 with the recovery codes**
  (it was 204). New: `GET /auth/mfa`, `POST /auth/mfa/send-code`,
  `POST /auth/mfa/recovery-codes`; `POST /auth/mfa/enroll` takes
  `{method, telegram_chat_id}` (no body still means the authenticator app).
- New host commands: `veyrs mfa-test`, `veyrs mfa-setup`, `veyrs mfa-reset`.
- New dependency `segno` 1.6.6 (pure Python, BSD). It draws the QR code on the
  server, so the console still loads no third-party script.
- New setting `VEYRS_NOTIFY_EMAIL_ENABLED`. Turning on a mail relay for
  sign-in codes no longer releases a backlog of old notification mail in the
  same hour (the reference installation had 5,471 queued).
- Docker: the SMTP settings moved from the `digest` service to the shared
  environment, because the API sends the codes. The Telegram settings are
  passed through too.

**Software update from a local copy.** The root updater installs from GitHub,
from files uploaded in the console (chunked, 8 MB per request, resumable), or
from `VEYRS_UPDATE_LOCAL_DIR` (a USB disk or a share).
- The request carries a keyword, never a path.
- Local files are copied into a root-only work directory, and links are
  refused. The copy is verified with the installed release key there, before
  anything is installed.
- The console shows each local copy as verified or not before anyone can
  apply it.

**Releases carry their Python packages.** A new signed asset,
`veyrs-<version>-wheels-x86_64.tar.gz`, holds every package of
`requirements.txt` as wheels for CPython 3.11, 3.12 and 3.13 on x86_64.
`publish-github.sh` checks that it resolves the lock offline for each of
them. With it, `veyrs-setup.sh --source` (`--wheels`, found automatically
beside the tarball) and the updater install with `pip --no-index`: no PyPI.


**Administration → Installed software.** One page answers "what does this node
run?":
- the OS, kernel and Python;
- PostgreSQL and Redis, as the servers report themselves;
- nginx, `pg_dump`, OpenSSL, OpenSSH, curl and git, each with the version
  the binary reports and the one the package manager records;
- the scan tools each registered agent declared (nuclei aborts under the
  API's `MemoryDenyWriteExecute`, so the API never runs a scanner);
- every Python package in the API's interpreter, compared with the lock.

A package that differs from its pin, is missing from the lock, or is pinned but
not installed is flagged as drift. Read-only, fixed argv, no shell, and a probe
that fails says "not found": it never invents a version. Platform
administrators only.

**Administration → Network access.** Every destination VEYRS contacts, in one
list a firewall team can work from:
- threat intelligence (NVD, EPSS, KEV, CWE);
- the update check and the root updater's download (`github.com` redirects to
  `release-assets.githubusercontent.com`: allow both);
- external AI providers, which are off by default;
- install-time destinations (PyPI, distribution mirrors, PGDG, Docker,
  GHCR, Docker Hub);
- the scan agent.

Each row has the setting that moves or disables it and what to do without it.
The run-time rows follow the live settings. The page also lists this
installation's own services and the organization's **enabled** connectors
(ticketing, scanners, asset sources, AI providers, directory), and gives a
run-time allowlist to copy.

**Guards.** `tests/test_phase53_system_inventory.py` scans the shipped code for
URL literals. A host with no row in `services/network_requirements.py` fails
the build, and so does a registry host the Download page does not name. The
console is held to loading nothing from the internet.

**Download page.** The Network table now names every install-time and run-time
host, including the GitHub download redirect and the AI providers. It points
to the console page for the full list.

## 0.33.2 - 2026-10-26 - EPSS history stops growing forever; a Download page

**`epss_history` grew without limit.** It keeps one row per CVE per scored day.
That is about 370,000 rows, roughly 80 MB, every day on a full corpus, and no
release ever deleted one. The reference database reached 2 GB of it in 27
scored days, on course for about 30 GB a year whatever the size of the estate.
Its 1,615 findings took almost nothing: of the 5.3 GB database, about 5.2 GB
was threat intelligence. Only about 1.4% of rows repeat the previous day's
value, so storing changes only would not have helped. A retention window is
the lever.

- New setting `VEYRS_EPSS_HISTORY_DAYS` (default **365**, `0` keeps
  everything). `sync-epss` trims the history after each successful ingest.
- The window counts back from the **newest** snapshot in the table, never from
  today. A feed that has been failing for a month does not also erase the
  history it cannot replace.
- One scored day is deleted per transaction. Lowering the retention on a long
  history is not one transaction of millions of rows, and not as much WAL held
  for a streaming standby.
- New command `veyrs prune-epss-history [--days N] [--dry-run]`.
- The space freed is reused by PostgreSQL, not returned to the filesystem.
  Returning it needs `VACUUM FULL`, which locks the table.
- The Docker stack passes it through `compose.yaml` (default 365): set it in
  `docker/.env`.
- New tests: `tests/test_epss_retention.py` (8). Four mutants killed: a
  today-based cutoff, an off-by-one, a dry run that deletes, and pruning before
  the ingest.

**Product site: a Download page.** It covers the signed release and how to
verify it, every privilege the native and Docker installs need (with the flag
that removes each one), and the network. It also has the installer's CPU, RAM
and disk gates, sizing per deployment shape, and what the reference deployment
measured. A guard reads the gates back out of `veyrs-setup.sh`, so the page
cannot drift from the installer.

**Disk sizing now agrees across the documents.** INSTALL.md said 40 GB and the
Docker manual "about 12 GB". Both now say 60 GB for a single node with the
default retention (30 GB with 90 days). They also say that the installer's
5 GB / 12 GB gates let an installation start; they do not size one.

**The architecture page claimed a topology it did not have.** It named
internal hosts and addresses and placed the standby on a different physical
host. The page now describes the design without internal names, and says what
a standby on the same host does not cover. The dependency count is computed
from `requirements.txt` (it said 52; there are 53). The policy count, which
changes with every release, was removed.

**The high-availability and deployment documents described a topology that
no longer existed.** They placed all four reference containers on a host that
is now off and quoted 61 RLS policies and 78 tables. They now record where
the containers run, that the standby shares the primary's physical host (so
losing that host loses primary, standby and the on-host dump copy together),
and the current counts: 89 tables, 72 policies.

Upgrade: run `init-db` or `sync-schema` as usual (no schema change in this
release), then restart `veyrs-api`. The first `sync-epss` after the upgrade
applies the retention.

## 0.33.1 - 2026-10-26 - the installer verifies releases on SUSE too

**The 0.33.0 installer stopped at step 1 on openSUSE Leap.** To check the new
release signature, `veyrs-setup.sh` installs `ssh-keygen` when it is missing.
On RHEL and SUSE it asked for it by file path (`zypper install
/usr/bin/ssh-keygen`). On Leap 15.6, zypper answered "No provider of
'/usr/bin/ssh-keygen' found", although `openssh-common` ships that very file.
The installer then exited with code 104 before downloading anything. dnf5 does
not load file lists by default either, so RHEL 10 would have failed the same
way. Found by running the **published** 0.33.0 installer on a pristine Leap
15.6 host.

- The installer now asks by package name: `openssh-client` on Debian/Ubuntu,
  `openssh-clients` on RHEL and SUSE, which pulls in the package that carries
  `ssh-keygen` on both.
- On the same pristine Leap 15.6 host, the corrected installer installed
  `ssh-keygen`, verified `SHA256SUMS.sig` against the embedded key, and passed
  the Docker-mode bench 18/18. The bench covers the full live-stack harness.
- New guard: `test_the_installer_asks_for_ssh_keygen_by_package_name_never_by_path`.
  It fails on the 0.33.0 line.

No application code changed; nothing to migrate.

## 0.33.0 - 2026-10-26 - fix plans, change attribution, a report builder, credentials off the host, signed releases

Five features ship together in this release. Each one answers a question VEYRS
already had the data for and did not answer.

### Fix plan: which version closes this, and how far away it is

**VEYRS could say "CVE-X affects Acme Widget 1.2.3" and stop there.** The
question that decides a maintenance window went unanswered: which single version
closes everything open on this installation? Is it a patch on my branch or a
jump to another major? Does the vendor make me stop somewhere on the way? The
usual mistake was picking the version that fixed the CVE in front of you, which
then walked straight into the next CVE's range.

- `GET /findings/{id}/fix-plan` and `GET /assets/{id}/fix-plan` compute the
  plan deterministically (no AI, no network) from data VEYRS already holds. A
  vulnerable CPE range that ends *excluding* V names V as a fixed version. An
  advisory's fixed version counts only when it names this vendor and product.
  The plan returns:
  - the **lowest** version that fixes **all** findings with a known fix, and its
    step (`patch` / `minor` / `major` / `unknown`);
  - the nearest fixing version on the installed branch;
  - which candidate version fixes which finding;
  - a coverage line ("N of M open findings have a known fixed version").
- **Never "fixed" on missing data.** A range ending *including* X gives "a
  version after X", never an invented candidate. Findings with no exact fix are
  listed under `no_fix_known`. A candidate fixes a CVE only if it sits outside
  every vulnerable range for the product. That decision is made by
  `correlation.match_covers`, the same function that now creates findings, so
  the plan and the finding cannot disagree.
- **Vendor upgrade paths are operator data.** A new tenant table,
  `upgrade_path_rules` (RLS forced), holds a from-range, a mandatory via
  version, a free-text prerequisite and a source URL. VEYRS seeds no rules.
  - The plan turns the rules into ordered hops. A rule pointing backwards is
    ignored and reported, and a path stops after 16 hops and says so.
  - Rules are managed under *SLA & Policies → Upgrade paths*. Writes need
    `sla:write` and an estate-wide grant, and are audited.
- Team scope applies to the plan itself (404, like the detail routes) **and** to
  the findings it lists. A finding routed to another team on a visible asset is
  neither shown nor allowed to steer the target.

### Why did this finding change?

**A finding that closed or came back now says why.** VEYRS made most of these
changes itself and wrote a row each time, but the row said `state_changed`,
`system`, and little else:
- a re-import closure did not name the runs that missed the finding, or who
  vouched that they covered it;
- a reopen did not name the import run that saw it again;
- a ticket resolved by a Jira webhook looked the same as one resolved by hand.

The cause was known at the moment of the change and thrown away.

- **Every code path that moves `Finding.state` now records its cause** in the
  `FindingEvent`:
  - re-import absence: scan test, consecutive absences, threshold, the import
    runs that missed it, and who vouched for coverage;
  - the import run that saw it again;
  - the operator route and note;
  - the ticket and, for ITSM inbound, the connector, remote issue, status and
    actor;
  - the workflow, run and trigger;
  - the risk acceptance, approver and expiry;
  - the CVE and installed version on a correlation close.
- `finding_events.from_state` / `to_state` are now written; nothing ever filled
  them before.
- An installed-version change is recorded on every finding linked to that
  installation, so a reopen can be compared with the version change before it.
- `GET /findings/{id}/attribution` returns each transition with a `cause`, an
  `actor` and `evidence` (ids plus a sentence). A **reopen** also gets a
  regression assessment: which scanner and run saw it again, how long after
  closure, and whether the installed version moved in between.
- `GET /findings/changes` lists closes and reopens across the estate the caller
  can see.
- Console: a "Why did this change?" panel on the finding detail, and
  *Work → Recent changes* (`#/changes`).
- Nothing is inferred and no AI is involved. A cause that was not recorded is
  `unknown` and names the missing fact ("not recorded before 0.33.0").

### Report builder

**Operators can ask their own tabular questions.** *Reports → Builder*
(`/api/v1/report-builder`) covers findings, assets, vulnerabilities, tickets and
the risk register:
- columns, or up to three group-by fields with count / distinct / avg / sum /
  min / max;
- filters, sort and a row limit;
- up to 5 000 rows on screen and 50 000 in a CSV/XLSX/JSON export, carrying the
  fixed reports' provenance header.

It is safe by construction:
- **No SQL from the client.** The spec is checked against a curated catalog,
  and an unknown name is a 422 that names it. Values are always bound
  parameters, and `contains` escapes `%` and `_`.
- **No new authority.** The builder needs `report:read` plus the entity's own
  read permission. The tenant predicate sits on top of RLS, and the list routes'
  team-scope filters apply, including inside derived counts. A restricted
  operator's export is narrowed to their slice, and its provenance says so.
- **Bounded.** Each statement runs under `SET LOCAL statement_timeout = 20s`,
  with caps on columns, filters, group-bys and `in` values.

**Saved reports** live in the new tenant table `report_queries` (RLS forced).
The owner edits a saved report. Sharing it needs `report:write`. The spec is
re-validated on every run.

**Exports no longer carry live formulas (CWE-1236).** Finding titles and asset
names come from scanners, CMDBs and ITSM tools VEYRS does not control. A title
of `=HYPERLINK(...)` used to run when the CSV was opened in a spreadsheet. The
shared renderer now prefixes an apostrophe to any string cell starting with
`=`, `+`, `-`, `@`, tab or CR. This covers every export, fixed reports included.

### Stored credentials can live in an external vault

Every third-party credential VEYRS replays was encrypted with a Fernet key in
`/opt/veyrs/.env`, on the same host as the database: ITSM, Confluence, scanner,
CMDB and AI keys, webhook secrets, the LDAP service-account password and TOTP
secrets. `VEYRS_SECRET_BACKEND` now chooses where they live:
- `local` (default): exactly as before; no vault is ever contacted.
- `mirror`: writes go to both places and the vault is read first. This is a
  migration step and takes nothing off the host yet.
- `vault`: HashiCorp Vault or OpenBao (KV v2) holds the only copy. The database
  keeps a `vault:<uuid>` reference, and every read lands in the vault's audit log.

How it behaves:
- **A credential that exists is never returned empty.** In vault mode a failed
  read raises, and the API answers 503 `secret_storage_unavailable`. The LDAP
  paths, which could bind with no password, now refuse instead.
- **Reads follow the stored value, not the mode**, so switching back to `local`
  never strands a `vault:` row.
- **Only the vault token is cached.** The vault's own settings come from the
  environment only. Its secret-id and token are read from 0600 files, and a
  world-readable file is refused.
- **Production refuses to boot** in mirror or vault mode with incomplete vault
  settings or a plain-http address.
- `veyrs secrets status | migrate --to local|mirror|vault [--apply] | gc [--apply]`:
  - Migration is a dry run by default. It binds every tenant, writes each row in
    its own savepoint, and skips unreadable rows rather than blanking them.
  - Migration never deletes vault entries, so `--to local` is a real rollback.
  - `gc` keeps vault entries younger than an hour.
- *Administration → Secret storage* shows the mode, the vault's health, and how
  many credentials are still on the host. It is read-only on purpose: migration
  is a platform operation run on the host.

### Signed releases, and the console can update a native install

**A release asset was only as trustworthy as the page it was downloaded from.**
The `.sha256` beside each asset proved integrity, not origin. From 0.33.0 every
release also carries:
- `SHA256SUMS`: the SHA-256 of every other asset;
- `SHA256SUMS.sig`: an OpenSSH signature over it (`ssh-keygen -Y`, namespace
  `veyrs-release`, principal `release@veyrs`, ed25519).

Every supported distribution already ships `ssh-keygen`, so no new tool is
needed. The public key is `release/allowed_signers` (fingerprint
`SHA256:vCrU73JeeT6UljR9SBARQvOPuqniSYRDcMRh5Yyxyho`). `veyrs-setup.sh` embeds
a copy, because a key fetched from the same place as the signature would prove
nothing; a test fails if the two copies differ.

- `scripts/publish-github.sh --release` signs, verifies the signature before
  uploading, and refuses to publish unsigned unless `--unsigned` is passed.
- `scripts/verify-release.sh DIR` checks the signature, then every hash. Its
  exit codes are 3 unsigned, 4 bad signature, 5 hash mismatch, 6 cannot verify.
- `veyrs-setup.sh` checks the signed `SHA256SUMS` before extracting. For 0.33.0
  and later, a missing or unverifiable signature is fatal unless
  `--allow-unsigned`. A signature that is present and wrong is always fatal.

**Administration → Software update** is for platform administrators. It shows
the installed and latest versions (`VEYRS_UPDATE_URL`, cached for an hour; empty
means no network), whether the release is signed, the install mode, and every
updater run with its steps.

On a **native** install, Apply queues the update; the API never updates itself.
The root `veyrs-updater.service`, started by `veyrs-updater.path`:
1. downloads the release and verifies it with the **installed** key (the
   signature is required, with no override);
2. runs `VEYRS_UPDATE_PRE_HOOK`, or refuses unless `VEYRS_UPDATE_SKIP_BACKUP=1`;
3. re-runs `veyrs-setup.sh` as an update;
4. requires `/healthz` to report the new version and `/readyz` to return 200.

A **git checkout** is always refused as "managed by git deploy". A **Docker**
install shows the host command instead.

### Also fixed

- **CSV/JSON imports that named a product failed as a whole run.** The importer
  built `AssetProduct(source=...)`, a column the model does not have. It now
  writes `detected_by`.

### Deploy

Run `veyrs init-db` once; it creates `upgrade_path_rules` and `report_queries`
with FORCE RLS. A fresh install has **89 tables, 72 of them with FORCE RLS**.
There are no new mandatory settings: every new variable defaults to the previous
behaviour. Native installs get `veyrs-updater.{path,service}` from `install.sh`.

### Tests

The full suite was **not** run (operator rule). The targeted runs were:
- the five new files: `test_phase48_secret_vault.py` (46),
  `test_phase49_fix_plan.py` (43), `test_phase50_report_builder.py` (57),
  `test_phase51_attribution.py` (20), `test_phase52_release_signing.py` (23) and
  `test_phase52_updates.py` (29);
- the guards for every surface they touch;
- the offline publish harness (77).

Each feature had at least five deliberate mutants of its core logic, and every
one made a test fail.

## 0.32.5 - 2026-10-07 - the intelligence feeds run again

**The hourly intel tick ran no feed from 0.21.0 to 0.32.4.** `intel-due
--quiet` prints one feed per line; `scripts/sync-intel.sh` matched the names
space-delimited. With two or more feeds due, which is the normal case and
always the case on a new install, nothing matched: the tick printed its `DUE`
lines, ran nothing, ran the SLA sweep and exited 0. A single due feed did
match, which is why a hand test passed. In production CWE, NVD, EPSS and KEV
had not refreshed since 2026-08-23 while the timer stayed green. The newlines
are now folded to spaces. `tests/test_sync_intel_script.py` (9 tests, 4 fail
on the old script) runs the real script against a stub interpreter.

**NVD could not load.** Behind the first defect: one NVD record carries a
Bugzilla buglist reference URL longer than `cve_references.url`
VARCHAR(1000). A live pull ingests a page per transaction, so that one row
rolled back the page and failed the run, and every later run reached the same
record and failed again.

- `cve_references.url` is `TEXT`. A URL has no length limit.
- `init-db` now **widens** a VARCHAR whose model is longer or TEXT, so an
  existing install gets the new column on update. It is the only retype the
  reconciler does: it cannot lose data, and PostgreSQL does it without
  rewriting the table. Narrowing or changing a type is still left to a human.
- A live pull writes each record in its own SAVEPOINT. A record the database
  still refuses is rolled back alone (its CVE row included), counted as
  `rejected`, named in `feed_runs.details.rejected_records`, and printed;
  `sync-nvd` then exits **3**, so the timer records the partial result instead
  of a green run. The upload path (`POST /api/v1/intel/feeds/nvd`) keeps its
  all-or-nothing contract.

**Tests.** `tests/test_nvd_rejects.py` (5, against PostgreSQL) and
`tests/test_widen_columns.py` (12, pure).

## 0.32.4 - 2026-10-07 - published container images, and a stack that runs without privileges

**Container images are now a release artefact.** Every release publishes, for
`linux/amd64`:

- `ghcr.io/visionebc/veyrs:<version>` (api, init, intel, digest),
  `ghcr.io/visionebc/veyrs-console:<version>` and
  `ghcr.io/visionebc/veyrs-agent:<version>`. They are public, carry OCI
  `version`/`revision` labels, and are built from the release commit;
- `veyrs-images-<version>-amd64.tar.gz` (+ `.sha256`) on the release page: api,
  console, postgres and redis in one archive, for a host with no registry
  access.

`docker/veyrs-docker.sh` gets `VEYRS_IMAGE_SOURCE` (`registry`, `build` or
`local`) and a `load FILE` verb that refuses a bundle without a matching
`.sha256`. `init` now writes `registry`, so a fresh stack pulls in about a
minute instead of compiling for 5–15. `up` always starts with
`--no-build --pull never`, so Compose can no longer quietly build an image it
did not find. `veyrs-setup.sh` asks *registry* or *build*, checks with the
registry that the version was published (and builds if it was not), and takes
`--images FILE` for a fully offline install. An install from before 0.32.4
keeps building on update unless told `SETUP_IMAGES=registry`.
`scripts/publish-images.sh` builds, verifies, pushes, re-reads every tag as an
**anonymous** client, writes the bundle and attaches it to the release.

**Permissions.** Every VEYRS container now runs with `cap_drop: ALL`,
`no-new-privileges` and a read-only root filesystem (tmpfs `/tmp`). Specific
defects fixed:

- the **console ran its nginx master as root** in the one container published
  on the host. It now runs entirely as uid 101 and listens on 8080 inside the
  container. `VEYRS_HTTP_BIND` (the host side) is unchanged;
- **`init` ran `init-db` and the bootstrap as root** while holding the database
  superuser password. It now uses root only to `chown` the data volume, then
  re-executes itself as uid 10001 (`setpriv`). Its capabilities are cut to
  CHOWN, DAC_OVERRIDE, FOWNER, SETUID and SETGID;
- `postgres` and `redis` get `no-new-privileges`;
- `veyrs-setup.sh --uninstall --purge` did not remove pulled images (it
  matched only locally built names).

**Reproducible inputs.** Every base image is pinned by digest. `python:3.11-slim`
had moved from Debian 12 to 13 under the Dockerfile with no line of it
changing. The console moved off **nginx 1.27**, a mainline branch that ended in
April 2025, to **1.28** (stable). The bundled PostgreSQL stays on **bookworm**
on purpose: glibc collation changed in Debian 13, and moving an existing volume
across would leave text indexes mis-ordered.

**Tests.** `tests/test_container_images.py` adds 20 static guards (19 of 19
mutants killed). `scripts/test-docker-stack.sh` gains section 9, which reads
the privileges back from `docker inspect` and `/proc/1/status` (48 assertions
in total). Its tenant-isolation probe now passes the password by environment
instead of `--password`. New `scripts/test-setup-docker.sh` runs the guided
installer end to end on the target host in four modes (`dryrun`, `registry`,
`build`, `offline`) and asserts where the images came from, file modes, the
live-stack harness, and a re-run that leaves the secrets byte-identical.
Measured on openSUSE Leap 15.6 from a pristine snapshot each time: dry run 5/5
(nothing installed), offline 20/20 with every registry, PyPI and GitHub
unresolvable (21 s), build 18/18 (92 s, Docker installed by the installer).
A fresh container install forces RLS on **70** tables, the first measurement
of the 0.32.3 change in containers.

Application code is unchanged apart from the version number.

## 0.32.3 - 2026-09-25 - the audit trails are tenant-isolated on every install

**Schema/RLS change.** `init-db` now forces row level security on `audit_log`
and `ai_audit_log` (`RLS_TABLES_STRICT_NULLABLE` in `cli.py`). Their tenant
column is nullable in the models, so a fresh install used to skip them: 68 of
87 tables forced, against 70 on production deployments, which already carried
the strict policy. An audit trail readable across tenants tells one
organization who changed what in every other one. Existing installs pick it up
on the next `init-db`, which is idempotent and touches no rows.

Making that safe needed three code fixes, and two of them were live bugs on any
deployment with the strict policy:

- **Audit writes run in a SAVEPOINT** (`services/audit.py`). A write the policy
  rejected used to leave the session needing a rollback, so the request it was
  only meant to record failed on its next query. That broke the module's own
  promise that "audit must not break the request". Now the row is logged as
  `audit write failed` and dropped, and the request carries on.
- **First login of a directory-provisioned (JIT) user** wrote its
  `user.provisioned_from_directory` audit row with no tenant and wrote its
  `user_roles` grants before any tenant was bound. Both fail WITH CHECK under
  strict RLS. The organization whose directory just vouched for the account is
  now bound first.
- **Directory role sync on login** (`sync_roles_on_login`) ran unbound as well,
  so on a user's second directory login the existing grants read back as zero
  rows and were inserted again, which is a unique-constraint 500. Same fix.

No production tenant has LDAP enabled today, so the last two had not fired.
`tests/test_audit_rls.py` (7 tests) covers the policy, isolation across
tenants, a rejected write leaving the session usable, and both directory paths.
It refuses to run as a role that bypasses RLS.

## 0.32.2 - 2026-09-25 - emphasis the docs renderer dropped or invented

Documentation renderer only (`site/build.py`, shared by the docs site and the
product site). No application, schema or installer change.

Bold that contained italics (`**from the last *successful* run**`) or sat
inside a word (`**V**isibility`) was left on the page as literal asterisks:
9 places across the docs. Worse, asterisks inside code spans were read as
emphasis, so `*:*` rendered as an italic colon: 8 code spans, 4 of them in the
Docker Compose manual, i.e. commands a reader would copy. Code spans are now
set aside before emphasis is applied. Three new tests, all failing on the
previous renderer; one sweeps every document in `docs/`.

## 0.32.1 - 2026-09-25 - the installer on the front page, and docs links that work from outside

Documentation and product site only. No application, schema or installer change.

`README.md`, `INSTALL.md` and `docker/README.md` now open with the guided
installer: download `veyrs-setup.sh` from the latest release, check it against
its `.sha256`, `--check`, then run it. In 0.32.0 only the Docker Compose manual
mentioned it, so a visitor to the repository saw `install.sh` and
`veyrs-docker.sh` but not the installer the release was built around.

The product site (`site/web/build_web.py`) gains `--public`. Every
documentation link on the internet-facing site pointed at the internal docs
host, which does not resolve outside the LAN: 16 of the 18 cards, the footer and the
security and availability pages were dead links for a public visitor. With
`--public` they point at the Markdown on the public mirror instead; without it
(the LAN site) nothing changes. The "ADR index" link pointed at `/adr/`, which
the docs site answers with 403 on the LAN too; it now opens the ADR README.
Two new tests fail on the previous builder.

## 0.32.0 - 2026-09-24 - one guided installer, and the password that was in ps(1)

`veyrs-setup.sh` is the single entry point for a new node. It asks the
questions once (or reads them from `--answers FILE` with `--yes`), then installs
either natively through `install.sh` or as the Docker Compose stack, from a
verified release tarball (`--source` for offline installs, a `.sha256` next to
it is checked). `--check` inspects the host and writes nothing; `--dry-run`
prints the plan and changes nothing in either mode, Docker included; a re-run
is idempotent and never rotates secrets or resets the administrator;
`--uninstall` removes the Docker install and keeps the data volumes and the
secrets file so a later install finds its data.

The Docker stack can use an external PostgreSQL (`docker/compose.external-db.yaml`).
The installer logs in from the stack network before starting anything and
refuses a role that is SUPERUSER or BYPASSRLS: either one silently disables the
row-level security that separates tenants.

The bootstrap administrator password no longer travels as a command-line
argument anywhere. `veyrs.cli bootstrap` reads `VEYRS_BOOTSTRAP_PASSWORD`, and
`install.sh`, `docker/init.sh` and `veyrs-setup.sh` all pass it that way: an
argument is readable by any local account in ps(1), and a container's processes
are in the host's process table.

New operator manual: `docs/DOCKER_COMPOSE_MANUAL.md`, covering install,
configuration, profiles, external database, backups (as superuser, verified
with `pg_restore --list`), restore, upgrade, uninstall and troubleshooting.

`scripts/publish-github.sh` gains `--release-build` and `--release`: the
release assets (installer, source tarball and their checksums) are built from
the exported public tree, verified, and attached to a GitHub release whose tag
points at the mirror commit. The token never appears in an argument list or a
temporary file.

No API change, no schema change.

## 0.31.3 - 2026-09-17 - the nav accordion

Expansion in the console navigation was a set of everything ever expanded, so
opening a section closed nothing. The set now holds at most one key per level:
opening a section closes its siblings. The section holding the current route is
forced open by the render and refuses a click instead of silently flipping a key
that decided which branch was open after the next navigation.

No API change, no schema change.

## 0.31.2 - 2026-09-14 - the 5x5 explained

"How a risk is scored" is a dialog on the Risk Register page and beside the
Likelihood/Impact selects: the whole 5x5 as a heat map, the band ranges and
what each level means. Nothing in it restates a threshold -- the heat map and
the bands are derived from `meta.band_of`, the map the API has published since
0.31.0, so moving a boundary in Python cannot leave the console disagreeing.
The dialog is not gated on `riskregister:write`: readers are the ones most
likely to need it.

## 0.31.1 - 2026-09-14 - the register's layout

The Risk Register summary row used `cols-4` without `grid`, so its four cards
fell back to stacked blocks. Fixed, together with the detail page and the three
inline forms, which used the form-field and flex-row primitives instead of the
console's card and form grids. A new guard parses compound selectors and fails
on a modifier class used without the class it modifies.

No API change, no schema change.

## 0.31.0 - 2026-09-14 - the risk register, its RACI, and the switch that removes it

Risks that are not findings -- the supplier with no exit plan, the process
nobody documented, the single person who knows how a payment batch is released.
Four RLS-forced tables (`risk_register`, `_raci`, `_links`, `_events`).
The Accountable RACI row is the owner (exactly one named person, enforced by a
partial unique index); linking a risk to the estate is optional; scores are
derived and a caller-sent score is a 422. `riskregister:*` is a new permission
resource, separate from `risk:*`.

## 0.30.0 - Confluence, and the credential flag that was lying

**`POST /knowledge/{id}/publish`** publishes a Knowledge Base runbook into a
Confluence space, and re-publishes the same page in place when the article
changes. `ExternalLink` with `object_type = "knowledge"` is the mirror -- the
same correspondence table Jira issues use.

**One way, on purpose.** Nothing is ever read back from the wiki. A page anybody
can edit is not a source of truth for a security procedure: if it were, "who
changed the remediation steps for CVE-2023-44487?" would have no answer, which
is the question a runbook exists to make answerable. Every published page
carries a footer naming VEYRS as the system of record, so the first person to
edit it in Confluence knows they are editing a mirror.

### Three Confluence traps, handled rather than discovered later

- **The version number is Confluence's, not ours.** An update must send
  `version.number` = current + 1, so the current version is READ immediately
  before the write. Deriving it from `KnowledgeArticle.version` would work
  until somebody edits the page in Confluence, after which every publish 409s
  forever and the error says nothing about why.
- **`/wiki` is part of the Cloud path and not the Data Center one.** It is
  appended for Cloud rather than demanded of the operator: "your base URL needs
  a suffix you have never typed" is a support ticket, not a configuration.
- **The v1 content API is used, not v2.** v2 is Cloud-only; v1 has the same
  path shape on both. Picking the newer one would have made Data Center
  unsupportable -- the exact mistake that left Jira DC unsupported until
  0.28.0. The credential discrimination is the same as Jira's, and its
  fall-through **raises a named error** rather than sending an empty Basic
  header.

Markdown is converted to Confluence storage format over a **documented
subset** -- headings, paragraphs, lists, fenced code, inline code, bold, italic
and links. Anything else arrives as plain paragraphs, and the console says so
next to the button: a runbook that arrives subtly reformatted is worse than one
that arrives plainly. Escaping happens **before** formatting, so a runbook that
quotes a payload is escaped rather than injected.

### The defect this phase uncovered

**`credentials_set` answered True for connectors that have no credential.**
`ConnectorWrite.credentials` defaults to `{}`, and the create path stored
`encrypt("{}")` -- a non-null column. Two silent consequences: the console
offered "replace the token" for a token that never existed, and
`itsm.test_connector`'s `if not connector.credentials_enc` branch -- the 0.28.0
diagnosis that says *"you never saved a token"* instead of letting a bare 401 be
misread as a wrong password -- **could never fire. It was dead code from the day
it shipped.** An empty dict is no longer stored as a credential, on both the
create and the rotate path.

### Also

- `GET /integrations/connectors?purpose=ticketing|documentation` filters
  server-side; the default stays the whole list, so every existing caller is
  unaffected.
- `POST /connectors/{id}/test` dispatches on the connector's own system. One
  Test button that knows what it is testing beats two the operator has to
  choose between correctly.
- `GET /knowledge-publishing` reports `ready` as *has a credential and names a
  space*, not *a row exists* -- the phase 42 lesson applied before it could be
  repeated.
- Publishing with two documentation connectors and no `connector_id` is a
  **409**, not a guess: a runbook published into the wrong space is not
  something an operator finds out about quickly.

## 0.29.0 - one ticketing system, and the relation that replaces the other

**Administration -> Ticketing** chooses who owns remediation work for a tenant:
VEYRS' own queue, or an external ITSM. Pick the external one and the **Tickets
section disappears from the console**, `POST /tickets` is refused, and what
VEYRS keeps is the **relation** -- which issue covers which finding, on which
device, raised when, due when, at what severity.

**The mode is `external`, not `jira`.** The connector layer already speaks Jira
Cloud, Jira Data Center, ServiceNow and a generic webhook; naming a tenant
policy after one vendor is the mistake that made `/rest/api/3` hardcoded and
Data Center unsupported until 0.28.0. `connector_id` names who holds the
authority, so "where did this ticket go?" is answered by a row.

### A mode, not a coat of paint

Hiding the menu would have left `POST /tickets`, `autoticket` and the workflow
engine all still writing internal rows -- an operator who believes remediation
lives in Jira while a hidden queue fills up against an SLA clock nobody is
watching. So there is now ONE creation path, `services/remediation`, and the
three call sites were moved onto it. `tests/test_phase45_ticketing_mode.py`
pins that by **AST**, so a fourth path added later fails a named test instead of
regressing silently.

Enforced where work is **created**; deliberately not where it is **finished**
or **read**:

| call | in external mode | why |
|---|---|---|
| `POST /tickets` | **409** | the internal queue is not the authority |
| raise remediation for a finding | redirected | the issue is created in the ITSM |
| automatic tickets, workflow actions | redirected | automation cannot route around it |
| transition an existing internal ticket | **allowed** | a flip must not strand 40 open tickets unclosable |
| read `/tickets` and its history | **allowed** | evidence from before the flip is not deleted to tidy a menu |
| the inbound webhook | allowed | it updates the relation |

409 and not 403: the caller has the permission, the tenant is in a state where
the request does not apply. A 403 sends an operator hunting for a role that is
not missing.

### The relation

`external_links` gained the columns that make it readable on its own:
`finding_id`, `asset_id`, `vulnerability_id`, `cve_id`, `summary`, `severity`,
`risk_score`, `due_at`, `remote_created_at`, `remote_updated_at`,
`remote_priority`, `remote_type`, `remote_assignee`. Denormalised on purpose --
a relation that can only be read by joining four tables and then calling Jira is
not one an operator can put in a report, and the snapshot stays true after the
finding is re-scored.

The new **Issues** screen prints the remote status and the *current* VEYRS
finding state side by side. A finding VEYRS has since verified as fixed while
its Jira issue is still open is the most useful disagreement this screen can
show, and it only exists because both are on the row.

- `GET /integrations/links` -- filtered in SQL, never as a client-side overlay.
- `POST /integrations/links/{id}/refresh` -- never raises for a remote failure;
  it records it. A refresh button that 500s makes an outage look like our bug.
- `POST /integrations/links/{id}/unlink` -- marks the relation inactive and
  **does not close or delete the remote issue**. VEYRS is the system of record
  for the finding, never for somebody else's queue.
- `POST /findings/{id}/remediation` -- one route, both modes. The console used
  to post to `/tickets` with a `finding_id`, which hardcoded the internal queue
  into the front end.

The issue body carries the device, addresses, service, CVE, severity, CVSS,
EPSS, KEV, risk, first-seen and due date. An engineer who opens SEC-4412 and
finds a bare CVE id with no host has been handed a riddle.

### Defects fixed on the way

- **The automatic-ticket budget was about to become silently unlimited.**
  `recent_auto_created` counts `ticket_events`, of which external mode produces
  none -- so the cap would have returned 0 forever and the automation would have
  been free to open an unbounded number of issues in somebody else's queue. It
  now counts external links in the window. That over-counts slightly, which is
  the safe direction.
- **A second console creation path.** The rapid-triage queue called the
  ticket helper directly; nothing on the Findings page or the finding detail
  would have revealed it. The AST guard did.
- `saved_views` gained the `issues` entity, and the phase 36 guard was extended
  to it -- without that, its allow-list would never have been checked against a
  real route.

Nothing is migrated, closed or deleted when the mode is flipped. The count of
open internal tickets is recorded in the audit entry at the moment of the flip,
because it is unrecoverable afterwards.

## 0.28.0 - Jira you can actually configure, and a monitoring leg

**The Jira connector was complete and had never authenticated once.** The
console posted `{username, password}`; `JiraAdapter._headers` read `email` and
`token`, and its fall-through built `Authorization: Basic Og==` from an empty
pair. Every Jira connector created from the UI returned 401, indistinguishable
from a wrong password.

- The form now asks for the credential the deployment actually takes, and says
  which is which: **Jira Cloud** = account email + API token (Atlassian removed
  password auth from the Cloud REST API in 2019); **Data Center / Server** =
  a personal access token as `Bearer`, or a real username and password.
- An unusable credential shape now raises a **named** error instead of being
  sent as an empty Basic header.
- **Data Center is supported.** `api_version` in `field_mapping` selects
  `/rest/api/3` + Atlassian Document Format (Cloud, default) or `/rest/api/2` +
  plain text (DC). The adapter had hardcoded the Cloud pair.
- An **empty description** is now an empty ADF *document*, not a text node with
  `text: ""` -- which Jira rejects with a 400.
- The **project key and issue type** are sent. The form collected a project key
  into a field nothing read, so every issue landed in the default `SEC`.

**New: `POST /integrations/connectors/{id}/test`** -- per-step diagnosis
(adapter, configuration, credentials, authenticate, project, issue type), in
the shape `/ldap/test` uses. It authenticates AND checks the project and issue
type exist: a valid token pointed at a project that does not exist otherwise
fails on the first real ticket. It never raises for a remote failure.

**New: `POST /integrations/connectors/{id}/pull`** -- `pull_status()` shipped
with the ITSM leg and no route ever called it, so the only monitoring path was
the inbound webhook, which needs the remote system to be able to reach VEYRS.
A Jira Cloud tenant cannot call into a console that is not published. Bounded,
least-recently-pulled first, and it reports what it did not reach. Unchanged
safety property: it writes `ExternalLink.remote_status` and nothing else.

**New: `PATCH /integrations/connectors/{id}`** -- edit in place and rotate a
credential without deleting the connector, which cascaded `external_links` and
threw away every VEYRS-to-remote correspondence. `system` and `slug` are not
patchable: the stored credential was entered for one system. Omitting
`credentials` keeps the stored secret. Enabling inbound with no signing secret
is a 422 instead of a silently broken row.

**Fixed: `inbound_secret_set` was declared and never populated**, so it
answered `false` for every connector including those with a secret. Joined by
`credentials_set`.

Tests: `tests/test_phase43_jira.py` (31), mutation-checked against three
restored defects. No schema change.

## 0.27.1 - 2026-09-07

**The two long configuration forms are read in order again.** Asked as: the
"Which data to collect" checkboxes and the Active Directory / LDAP
configuration look oversaturated — make them ordered.

### The saturation was a missing stylesheet rule, not too much content

`.grid2` was written into three forms in 0.27.0 and **never added to
`console.css`**. The browser drops an unknown class in silence, so every
two-column block — identification, credentials, team import — rendered as one
stacked column. The markup was right, every test was green, and the screen was
wrong.

Two more of the same kind, both shipped in 0.27.0: **`.st-ok` and `.st-warn`
have no rule**, so the asset-source table drew "Enabled" and "Disabled" as the
same grey pill, and the team-import preview drew `create`, `update` and
`unchanged` alike. A status colour that is absent does not fail — it agrees
with everything.

`tests/test_console_layout_classes.py` now fails on any class `app.js` uses and
`console.css` does not define, with an allowlist limited to five behaviour-only
hooks. Mutation-checked: removing `.grid2` and `.st-ok` fails three assertions
and names both.

### Which data to collect

Nineteen checkboxes in a wrapping flex row read as one ragged paragraph. They
are now a fixed-column grid inside four named groups (identity, classification,
platform, ownership), with `Everything` / `Nothing` / `Identity only` and a
live count. The grouping is **total by construction**: a field the API adds and
this map has not heard of lands in `Other` rather than vanishing from the
picker, and a test pins the current set against `KNOWN_FIELDS`.

The count also says what the paragraph used to bury — nothing ticked means
every field, and a subset with no match-ladder field carries the warning that
**the server will refuse it**, before the save does. The ladder names `ip`
while the field is `ip_addresses`; comparing the two literally is how the
picker would warn about a selection the server accepts.

### Directory (LDAP / Active Directory)

Five ruled sections instead of one wall, a consistent two-column field grid,
switches on their own line with the consequence next to them, and the
multi-sentence reasoning folded into `Why` disclosures — closed by default,
because it explains a decision already made for the operator. The
provisioning warning stays **visible** as a callout rather than folded: it is
the one thing on the page that can let everyone the domain binds into the
estate.

Also fixed: the "erase it" checkbox sat inside another `<label>`. Nested labels
are invalid HTML with no defined click behaviour.

No API change and no schema change. Field names, the PUT body and the read
paths are untouched; `console.css?v=12`, `app.js?v=23`.

## 0.27.0 - 2026-09-07

**Somebody else's inventory, shaped by the tenant that reads it — and teams
that come from where teams already are.** Asked as: connect NetBox, let the
connection be configured in settings, let the operator choose which data is
collected, and bring teams in from NetBox or from LDAP / Active Directory.

### The module was already written, and was half-deployed in production

The three drivers (`file`, `http_json`, `netbox`) shipped as an unreleased
commit that reached `origin/main` through the fleet auto-commit backup. On a1
its routes were **registered and answering** while `asset_sources`,
`asset_source_runs` and `asset_source_records` were **absent from the
database** — every authenticated call was an `UndefinedTable` 500 waiting to
happen. It was backed out on 2026-09-07 and is released here properly: cherry-
picked onto the deployed line, its **630-line suite run for the first time**
(51 passed) *before* any production schema was touched.

### NetBox stops being a closed schema

Three gaps, all of which failed silently:

- **`field_map` was a live column the NetBox driver never read.** It now
  applies as an **override layer** on top of the known schema. A source that
  declares nothing behaves exactly as before; a declared path that resolves to
  nothing does **not** erase the default, because an override that can blank a
  field on a typo is a way to lose every hostname at once. This is what reaches
  `custom_fields.*` — this NetBox carries `pve_node`, `pve_tags` and `vmid`,
  none of them in anybody's published schema, all three discarded until now.
- **`value_maps` are read on the RAW NetBox token**, not on the value we
  derived from it. `hipervisor` has already collapsed to `server` by the time
  the default runs, so a map keyed on the derived value could only ever say
  "every unknown role is X" — a second default, not a correction. A mapping to
  a type VEYRS does not have is refused at the **form** (422), not complained
  about on every row of a run that already happened.
- **`asset_sources.include_fields`** (new JSONB column) is an allowlist of the
  fields a source may report. Empty = every field. A **separate column, not a
  sentinel inside `field_map`**: "map this to nothing" and "do not collect
  this" would otherwise share one key. An allowlist rather than a denylist,
  because a denylist silently starts collecting whatever the next NetBox
  upgrade adds.

`field_map` targets outside VEYRS's vocabulary are kept under `extra` **only
with an explicit `extra.` prefix**. Accepting any unknown target would make a
typo (`hostnmae`) file itself under `extra` and produce an import that runs
cleanly and reports no hostnames — the existing Phase 40 test that pins this
caught exactly that regression while it was being written.

### Teams, imported rather than retyped

`POST /teams/import` with two providers, plus `/preview` and `/providers`.
The **same `plan()` backs the preview and the result**, so the screen an
operator approved and the summary they are shown cannot describe two different
things.

- **NetBox** — tenants, sites, contact groups or device roles. Tenants first:
  it is already what the asset driver reads into every device's `team_label`,
  so importing it makes those labels resolve.
- **LDAP / Active Directory** — `ldap_auth.groups()`, new. Deliberately **not**
  filtered by `group_role_map`: that map says which groups grant a *role*, and
  a team is not a role. Importing teams reads the directory **even when
  sign-in against it is off** — an estate may want AD as an org chart without
  handing it the login page.
- **`POST /teams/import/assign-assets`** points matched assets at the team
  their staged label names. Reads the **staging rows**, not the source, so it
  agrees with what was reviewed and works while NetBox is down.

Three things it may not do, each because the failure is unrecoverable:

- **It never deletes.** A team absent from the source is reported as `orphan`
  and left alone. Reconciling ownership by deletion means one expired bind
  password detaches every finding, ticket and escalation chain pointing at it,
  and nothing on screen would say so.
- **It never creates a user.** Membership seats accounts that already exist,
  matched on username then email. Provisioning from the directory is
  `jit_provisioning`, which ships off; an importer that created accounts as a
  side effect would be a way around that decision.
- **It never touches `manager_id`, `department_id` or `escalation_chain`.**
  No external system knows who gets paged.

Slug collisions are **reported as conflicts, not renumbered**. A team called
`soc-analysts-2` that nobody named is worse than a row the operator is asked
about.

### Defects found on the way

- **`assign_from_records` wrote `asset.owning_team_id`, a column `Asset` does
  not have** (it is `team_id`). On a SQLAlchemy model that is not an error —
  it sets a plain Python attribute that is never persisted. The route would
  have reported `assigned: 42` having written nothing.
- The unknown-provider 422 did not name the provider it rejected.

### Console

`Administration → Asset sources` and `Administration → Import teams`. Phase 40
shipped **API-only, with no UI at all**; without these two screens "the user
chooses which data to collect" has no door. The source form shows the field
mapping for **every** driver, not only the ones that require one — hiding it
whenever it is optional is precisely how the NetBox custom fields stayed
unreachable. Neither entry is flagged `scan: true`: reading somebody else's
inventory is what an ingest-only deployment *does*.

### State

Schema: **1 new column** (`asset_sources.include_fields`) on top of Phase 40's
three tables. New tests: `tests/test_phase42_netbox_and_team_import.py`, 35
tests. Built on `release/0.26.0`, not on `main` — `main` still carries the
half-deployed Phase 40 commit, so **`git pull origin main` on a node remains
unsafe; fetch the release branch and reset to its commit.** Environment P did
not receive this release: the ask was environment A only.

## 0.26.0 - 2026-09-07

**A second way to sign in, and somewhere else to check the password.** Asked as
one request: accept a username as well as an email address, and support Active
Directory / LDAP. Before this release VEYRS had neither -- `LoginRequest` was
`email` only, and a `grep` for `ldap|active.?directory|saml|kerberos` across the
whole backend returned two hits, one a port number in a service table and one a
comment anticipating federation. The `users.oidc_subject` column was written by
nothing and read by nothing.

### Username login

- **`users.username`**, optional, lowercase, unique **per organization**.
  `jsmith` in two tenants is two different people, exactly as two `jsmith@`
  addresses already are.
- **`POST /auth/login` takes `identifier`**, which may be a username or an
  address. The old `email` field still works and is no longer syntax-checked as
  an address, so a client that predates this release posting `email: "jsmith"`
  gets an answer rather than a 422.
- **`@` is refused in a username.** The lookup is `email == x OR username == x`
  within one tenant; a username shaped like an address would let its owner sit
  in front of somebody else's account, and the collision is unresolvable once
  both rows exist.
- Console: the sign-in field is `type="text"` -- as `type="email"` the browser
  refused `jsmith` before the form was ever submitted. Users list gains
  **Username** and **Source** columns; the invite form gains the field.

### Directory authentication (LDAP / Active Directory)

New `services/ldap_auth.py`, `organizations.settings["ldap"]`, and
`GET`/`PUT /api/v1/ldap` + `POST /api/v1/ldap/test` under `settings:admin`.
Console: **Administration -> Directory**.

- **Service account + search is the only bind mode.** Direct bind
  (`DOMAIN\{user}`) needs no service account and cannot read `mail`,
  `displayName` or `memberOf` -- so it can neither map a group to a role nor
  provision an account any notification would reach.
- **Group -> role mapping is explicit.** A group may be written as a full DN or
  a bare CN. Nothing is granted by name resemblance.
- **`UserRole.origin`** (`manual` | `directory`) makes login-time role sync
  safe. Without provenance the only options are wiping an administrator's
  hand-made exception on every login, or letting somebody removed from a group
  keep the role forever.
- **Just-in-time provisioning is off**, and its default role set is empty.
- The bind password is Fernet-encrypted and **never returned by the API**;
  `bind_password_set` answers the only question the form has.
- **An unencrypted bind is refused.** LDAPS or StartTLS, not both, not neither.
- `POST /ldap/test` diagnoses the **saved** configuration step by step --
  library, configuration, bind, search base, optional user lookup -- because
  "it does not work" has five causes needing five different fixes.

### Two doors that only close once

- **A directory login never writes a local password.** `needs_rehash("")` is
  True, so the pre-existing rehash branch would have fired on every directory
  login and stored `hash_password(the domain password)` on a row whose entire
  point is having none. The estate would have silently acquired a frozen local
  copy of every domain password typed into it, each surviving revocation
  upstream forever -- the exact failure delegating authentication removes.
- **A platform superuser is never delegated.** Every failure mode here is a bad
  directory configuration; if the account that can repair it depends on the
  directory, the deployment locks its operator out of the repair.

### Fixed on the way

- **The Organization box on the sign-in page had never done anything.** The
  console posts `organization_slug`; `LoginRequest` declared `organization`, so
  pydantic dropped it. Latent with one tenant -- but the moment an address
  exists in two, the backend answers `409 organization_required` and the
  console cannot satisfy it, ever. Both spellings are now accepted. Same family
  as the `title` of the document upload (0.21.0) and `format`/`source` (0.20.0).
- `PATCH /users/{id}` answered **500** on a duplicate username at commit time;
  it now answers 409, and names both constraints rather than only the email.

### Schema

Three columns, no new tables: `users.username`, `users.ldap_dn`,
`user_roles.origin`. `sync-schema` is the right tool.

New dependency: **`ldap3==2.9.1`** (pure Python). It is imported lazily inside
the two functions that talk to a directory, so a node that receives this code
before the package still boots and reports one clear error on the Directory
page instead of failing at import.

## 0.25.2 - 2026-09-07

**A distro package string was being compared as if it were an upstream
version, and it manufactured findings.** Found by auditing environment P after
the DMZ import: **560 of 2818 findings (20%) were false positives**, 444 of
them OpenSSH, including CVE-2001-0529 (`openssh <= 2.9`) raised against
OpenSSH 9.2p1.

The mechanism is the Debian **epoch**. `services/versions.parse()` treats `:`
as a component separator, so `1:9.2p1-2+deb12u10` parsed as `1.9.2` -- the
epoch became the major version and the host sorted *below* every range written
for OpenSSH 2.x. Measured, not inferred:

    compare("1:9.2p1-2+deb12u10", "2.9")  ->  -1        (before)
    in_range(..., end_including="2.9")    ->  True      (finding created)

`upstream_version()` already existed and already handled this correctly. It
was simply never reached: `services/inventory.install()` applied the reduction
**only when the collector omitted `version`**, and the DMZ CMDB import filled
`version` and `raw_version` with the same package string. Environment A was
never affected -- its collectors send `raw_version` alone (0 epochs across its
4246 installations).

### What changed

- **`versions.parse()` strips a leading epoch.** At the comparison layer, so no
  caller -- a future collector, a hand-typed row, a migration -- can poison a
  range check with one. An epoch is packaging metadata and never appears in an
  NVD range.
- **`versions.is_distro_version()`** is new: does this string carry packaging
  metadata (epoch, or a revision like `-2+deb12u10`, `-9`, `-1ubuntu2`)? It is
  the guard that keeps the reduction off genuine upstream pre-releases --
  truncating `7.2.4-rc1` to `7.2.4` would claim a host is newer than it is and
  **hide** findings, which is the worse direction.
- **`inventory.install()` applies the reduction to a declared `version` too**
  when that predicate says it is a package string. `raw_version` still keeps
  the verbatim string, which is what an analyst needs to spot a backport.
- **`tests/test_distro_version_normalisation.py`** (21 tests) pins both layers,
  the incident case by name, and the fact that a pre-release still sorts below
  its release.

### Known, unchanged, and reported rather than fixed

`_PRERELEASE_RANK` gives `p`/`patch`/`sp` a positive rank so they sort *above*
a bare release, but `parse()` emits them with `kind=0`, and `compare()` ranks
any numeric above any alpha at the same position. The positive ranks are
therefore dead: `9.2p1` sorts **below** `9.2`. Pre-existing, orthogonal to this
bug, and a change there moves every comparison in the product -- it needs its
own release, not a ride on this one.

## 0.25.1 - 2026-09-07

**A failed sign-in stops presenting itself as an expired session.** Reported
from environment P: an operator typed a password into the console and got
**"Session expired"** on an account created minutes earlier that had never held
a session. The node's access log settles it — four `POST /auth/login` answered
`401` with a 32-byte body, which is literally `{"detail":"invalid
credentials"}`, between two successful `curl` logins with the same account
either side. The API was right; the console relabelled its answer.

`api()` is the single client for every call in the console, the login form
included, and it ended a 401 with an unconditional `logout(); throw new
ApiError(401, 'Session expired')`. That sent the reader to inspect a token
instead of the field they had actually got wrong — and where a stale
`veyrs.rt` was still in localStorage, the same 401 first spent it trying to
rescue a request that had never been authenticated.

### What changed

- **`AUTH_ENTRY` names the routes that establish a session** (`/auth/login`,
  `/auth/refresh`) rather than consume one. Their 401 skips both the refresh
  branch and the logout, and falls through to the generic error path — so the
  login form now renders the API's own `detail`. `/auth/refresh` is on the list
  for its own reason: a refresh must never be answered with a refresh.
- **"Session expired" is now conditional on having carried a token.** A 401 on
  a request made with no session at all reads **"Sign in to continue."** —
  there was no session to lose, and saying otherwise points at an expiry that
  never happened.
- Fixed in `api()`, not by forking the login call path: one client, one 401
  policy. `tests/test_login_error_message.py` pins the route list, both guards,
  the wording condition, and the API verdict the console has to relay
  (including that an unknown account and a wrong password are indistinguishable
  — the form must not enumerate users).

- **`docs/DEPLOYMENT.md` "Upgrading" now copies the console to the docroot.**
  The step was missing from the runbook, and the omission is not cosmetic:
  `git pull` updates the checkout while nginx serves a *copy* under
  `/var/www/veyrs-console`. Environment P spent a day serving the 0.22.0
  console (`app.js?v=16`) against a 0.25.0 API because of it, with every
  surface answering `200` and no health check able to see the mismatch. The
  runbook now verifies the artefact (`md5sum`), not the status code.

No schema change, no API change. Console `app.js?v=20`.

## 0.25.0 - 2026-08-28

**An ingest-only deployment stops advertising a scanner.** 0.20.0 shipped the
switch that turns active scanning off and deliberately left the navigation
alone: the Vulnerability scanner page got a *banner* instead of being hidden,
on the reasoning that an operator staring at an empty queue must be able to
tell "nothing is scheduled" from "this deployment does not scan". That
reasoning was right about the question and wrong about who has to answer it.
The operator of an ingest-only platform does not want a page explaining that a
capability is off; they want a console that describes the product they run.

### What changed

- **`GET /auth/me` now carries `active_scanning`.** The console reads it once
  at boot, alongside `preferences`, and hides the **Vulnerability scanner**
  entry — from the sidebar and from the command palette — while the tenant is
  ingest-only. Flipping the switch moves the menu in the same click; nobody has
  to reload to see it.
- **Findings, Assets, Getting Started and the intelligence estate-lens banner**
  stop naming a producer this deployment does not have. Getting Started also
  stops issuing the two agent/queue requests that can only come back empty.
- **`#/agents` is gone.** That hash was never a registered route: the "No
  software inventory" banner on the intelligence page had been sending
  operators to *No view is registered* since the estate lens shipped in 0.23.0.

### What deliberately does NOT move

Three doors that only close once, each pinned by a test:

- **`Administration → Scanning` stays in the menu.** It is the switch. Hiding
  it together with the thing it controls is a one-way door: whoever turned
  scanning off would have no menu path left to turn it back on.
- **`Data sources` stays.** Ingestion *is* the mode. A menu with no import
  screen would be perfectly consistent and the product would be dead.
- **`route('scanner')` stays registered.** A bookmark or a link in somebody's
  runbook must not land on *No view is registered*, and the page already
  carries the banner naming the mode and linking to the switch.

### Why the flag rides on the identity

It could not come from `GET /scanning`. That route requires `settings:read`,
and of the ten built-in roles only the wildcard `org-admin` carries it — so a
console driving its menu from it would clean the nav for exactly the persona
that did not need it cleaned, and take a 403 for everyone else. The mode is
tenant state, not a permission, and it is already read-open by design.

The default is `true` and every failure path leaves it `true`, including an API
too old to send the field (`!== false`, never a truthiness test). A hidden menu
entry is indistinguishable from a page that was removed, and the operator has
nothing left to click to find out which it was.

## 0.24.0 - 2026-08-27

**The dashboard scope is remembered in the user's profile.** Filtering the
dashboards to one team has been possible since 0.16.0; keeping that choice has
not. Every reload, every new browser and every link from an email put the
operator back on the whole estate, so somebody who runs one team re-picked it
several times a day and, on the occasions they forgot, read an estate figure
as theirs. The filter was already correct. What it lacked was a memory.

### What changed

- **`users.preferences`** — a new JSONB column, whitelisted to the keys in
  `api/v1/auth.PREFERENCE_KEYS` (`dashboard_team_id`, for now). Deliberately
  not folded into `users.attributes`: that column is reserved for the policy
  engine, and a value the user may write about themselves must not share a
  namespace with one an authorization decision will later read.
- **`GET` and `PATCH /auth/me/preferences`.** PATCH, not PUT: a console that
  predates a key would wipe it on every save under replace semantics.
  `extra="forbid"`, so an unknown key is a 422 rather than an unbounded blob
  written to a user row by anyone holding a session.
- **`GET /auth/me` now carries `preferences`.** A second call at boot would let
  the first dashboard paint under the estate scope and then jump — half a
  second of figures nobody asked for, which is the misread this screen exists
  to prevent.
- **Console:** the Scope picker on Dashboards saves as you use it. Three
  sources resolve one answer, in order: `?team=` in the URL (a link somebody
  followed — it wins for that render and is *not* written back, so a
  colleague's screenshot link cannot silently repoint your dashboard), then the
  profile preference, then the estate.

### The three ways this goes wrong, and where each is stopped

- **A stored id rots.** The server refuses a dangling team on write, which does
  nothing for the row that was valid when it was written. A team deleted
  afterwards must degrade to the estate view rather than 404 the dashboard on
  every load for the one person who had it selected — so the console validates
  the saved id against the current team list before using it.
- **"Whole estate" must be sayable.** `null` is a value, not an absence:
  `exclude_unset` keeps "I choose the estate" apart from "I did not mention
  this key". Fold them together and the picker becomes a one-way door.
- **The estate choice is explicit in the URL (`team=all`).** With no token for
  it, picking Whole estate produces a URL with no `team=`, which the next
  render reads as "use the preference" — and the picker springs back to the
  team just left. Invisible until the preference is non-empty, which is
  precisely when the feature is in use.

### What this is not

A preference is a **default, not an authorization**. Nothing server-side reads
it to decide a scope: `?team_id=` is resolved from scratch on every dashboard
read and can only ever intersect the caller's own grants. A role narrowed at
09:00 is obeyed, not overridden by a value written at 08:00. Saving a team
outside your scope is accepted — refusing there would make the route a second,
weaker copy of the scope check — and changes not one figure.

Not audited, on purpose: the picker writes on every change, and an audit trail
that fills with "looked at one team instead of the estate" buries the entries
somebody will one day need to find.

### Where the console half lives

The `frontend/console` edits for this release are in commit **`961c182`**, not
here. A concurrent session working the same checkout committed and pushed while
this change sat in the working tree, and its message — *"console: point the
finding AI buttons at the /ai router"* — describes only its own six lines. It
was already on `origin/main` when this was noticed, so it was left alone rather
than rewritten under a session that may still be running. If you are bisecting
the Scope picker's memory, `961c182` is the commit.

### Trap recorded on the way

`teams` and `team_members` are RLS-FORCED **with no unbound escape**, unlike
`users`, whose policy carries a `COALESCE(..., organization_id)` so login can
find an account before the tenant is known. A `SessionLocal()` that has not had
`veyrs.current_org` set therefore reads **zero teams with no error**. In a real
request this is not a hole — `get_principal` binds the tenant and FastAPI
caches `get_session` per request, so `DbSession` is the same bound session —
but any probe script that reasons about team membership from an unbound session
is measuring RLS, not the data.

## 0.23.0 - 2026-08-26

**The estate lens. The intelligence screens browsed a 359 353-row global
catalogue with no way to reduce it to the software this organization actually
runs — and the one column that promised to do it had never been populated.**

Raised by the operator, in these words: *"if we do not have SQL in the fleet,
no SQL vulnerabilities should show up here."* Correct about the reading, wrong
about the storage, and the whole design sits on that distinction.

Measured against production before anything was written:

| | |
|---|---|
| `cve` / `cve_cpe_match` / `vendors` / `products` | 359 353 · 3 096 014 · 37 345 · 171 284 — **no `organization_id` on any of them** |
| CVEs whose applicability names installed software | **2 578** (0.7 %) |
| KEV entries that do | **8** of 1 678 |
| `asset_products` | 4 246 installations, 978 distinct products, 0 unresolved |

### What changed

- **`GET /intel/cve` and `GET /intel/kev` take `affects_estate`, default
  `true`.** The predicate is applied before the count, so `total` is the
  narrowed number and pagination walks the narrowed set — the failure the
  vendor list carried until v0.21.0, where a page was sorted after being
  paginated and looked ranked without being ranked.
- **`GET /intel/health` reports `cve_affecting_estate`, `kev_affecting_estate`
  and an `inventory` block** (installations, resolved, unresolved, distinct
  products).
- **Console:** the Intelligence counters lead with the estate figure and always
  print the catalogue figure beside it; both lists carry a two-button switch
  labelled with the row count behind each option; the lens lives in the URL so a
  shared link carries the same view; and an unresolved or absent inventory
  raises a banner where the numbers are.

### The defect this uncovered

**`CveSummary.affected_assets` has been a declared field since the schema was
written and `_summary()` never set it.** The console's *Your assets* column
therefore rendered `0` on every row of a catalogue with 408 open findings behind
it — a surface that renders perfectly while stating something false, the same
family as the five blank Integrations columns fixed in v0.19.0. It now counts
distinct assets with an open finding, for the rows on the page only.

### Decisions worth not re-litigating

- **The corpus stays global, and shrinking it was refused.** Correlation is
  computed *from* the dictionary: a CVE that was never ingested cannot fail to
  match an asset, it is simply missing, and missing renders as *not affected*.
  Ingesting "only what affects us" is circular and it fails silently — which
  `services/inventory` already documents as the most dangerous bug it has.
- **The lens is product-level, not finding-level.** A CVE for a version you are
  not currently on stays in the list; it is yours the day somebody rolls a host
  back. Finding-level is the Findings page.
- **The whole catalogue stays one parameter away.** *"Does this bulletin affect
  us?"* and *"should we adopt this component?"* cannot be answered by a tool
  that can only show you what already affects you.
- **Both numbers, always.** *"17 CVEs affect you"* is reassuring and meaningless
  without *"of 359 353 known, over 978 products we could resolve"* beside it.
  An estate that shrank because the inventory broke looks exactly like one that
  got patched.

### Performance, because the shape of the query is load-bearing

`EXISTS (... WHERE m.cve_id = cve.id)` and `id IN (SELECT ...)` return the same
rows. On production the first plans a semi-join over the CVE table and takes
**1 079 ms**; the second drives off `ix_cve_cpe_product` and takes **16 ms**.
The slow one would run on every page load, because it is what produces `total`.
A test pins the fast shape so a well-meaning simplification cannot quietly
reintroduce a 67x latency regression on the busiest screen in the console.

### Traps recorded on the way

- **`asset_products` is RLS-forced**, so the filter had to move to
  `TenantSession`: on a plain `get_session` it returns zero rows with no error,
  which would have hidden the entire catalogue and looked like a working filter
  over a clean estate. A test asserts the annotation on all three routes.
- `intel.py` carries `from __future__ import annotations`, so
  `inspect.signature()` hands back the *string* `"TenantSession"` — use
  `eval_str=True` or the assertion fails while the code is correct.
- **`"open"` is not a finding state.** `OPEN_STATES` starts at `new`; the column
  is a plain varchar, so a row written with an invented state is accepted and
  then counts as nothing, anywhere.
- The first version of the single-definition guardrail swept the whole backend
  and flagged `services/correlation.py`. That was a false positive worth
  keeping the reasoning for: correlation resolves *version applicability per
  asset*, a strictly narrower question. The guardrail now watches the router
  layer, where a second copy would actually be a bug.

Suite **5365 passed, 1 failed** of 5366 collected (was 5351). Tests:
`tests/test_phase37_estate_lens.py` (15). No schema change. Console
`app.js?v=17`.

**The one failure predates this change and is not part of it.**
`test_phase18_hardening.py::test_the_exposition_names_the_worker_that_answered`
gets `404` from `/metrics` under `TestClient`. Verified by stashing the three
modified files and re-running that test alone: it fails identically on a clean
tree. `backend/veyrs/main.py` has not been touched since phase 18. Left open
deliberately rather than folded into this release — it is a separate defect in
the observability path and deserves its own diagnosis.

## 0.22.0 - 2026-08-23

**The disposition half. VEYRS could see everything and dispose of nothing: a
triage queue, saved views, a daily digest and a command palette, plus five
console surfaces that rendered perfectly over contracts the API never had.**

The measurement this round started from, read-only against production:

| | |
|---|---|
| Findings | **408** — 149 never touched, 258 assigned, **1** remediated |
| Tickets | **5**, for 408 findings |
| Risk acceptances · documents · webhooks · API keys | **0 · 0 · 0 · 0** |
| Notifications generated · delivered outside the console | **74 · 0** |
| `organizations.settings` | **`{}`** — every automation at its default |
| Users | 2, one of whom had not signed in for 13 days |

The ingestion half works. What did not exist was **anywhere to make a
decision**, **any way to keep the query you make it from**, and **any reason to
come back tomorrow**. Adding a twenty-ninth screen would have made that worse,
so nothing here is a new module: it is the missing verbs.

### `#/triage` — one finding, four decisions, no mouse

The first entry in the nav and the console's landing route. It hands you the
open findings of one queue, one at a time, with what is needed to judge them —
the asset and how exposed it is, the CVE, EPSS, KEV, the deadline, the risk
factors and the recommended fix — and four verbs: **ticket**, **assign**,
**false positive**, **accept risk**, on `T` `A` `F` `R`, with `S` to skip and
`J`/`K` to move.

- **Nothing new was added to the API.** Every action was already there and
  unreachable from any screen. The ticket route has deduped per finding since
  phase 4; the console never called it from a queue.
- **A dashboard is not a place to work.** The landing route moved from
  `#/dashboard` to `#/triage`. Anyone who wants the numbers is one click away;
  nobody was one click away from acting on them.
- **Accepting a risk from `new` transitions to `triaged` first**, and says so.
  `ALLOWED_TRANSITIONS['new']` has no edge to `accepted_risk` — so an Accept
  button that did not know this would have 409'd on 149 of the 408 findings in
  production, which is to say on the most common case on the screen.
- **A disposed finding leaves the buffer rather than advancing the cursor**, and
  the buffer refills from the next page before the queue is declared clear.
  Otherwise "12 of 149" counts work already done, and fifty findings read as
  four hundred.
- The keyboard yields to text fields and to any open dialog: a keystroke that
  fires while a reason is being typed disposes of the finding being explained.

### Saved views

`saved_views` (new table, RLS-forced) plus `/api/v1/saved-views`. Chips on
Findings, Tickets, Assets and Vulnerabilities; a **Save this view** button on
each; three starter queues seeded per user on first visit — and never re-seeded
for somebody who deleted them, which would be the console arguing with them
once a day.

- **A view stores a QUERY, never an answer.** Applying it goes back through the
  entity's own list endpoint, which is permission- and team-scope aware, so a
  shared estate-wide view opened by a restricted operator returns their slice
  rather than 403ing or leaking somebody else's estate. That is why the router
  is exempt from team scope — and, unlike `policies` before v0.17.1, the claim
  is asserted by a test that reads the router's source.
- **Filters are validated against an allow-list at write time, and unknown keys
  are REJECTED rather than dropped.** An unvalidated blob is a place to park a
  parameter and wait for a future release to start honouring it; a silently
  dropped one returns 201 for a view that answers a different question.
- The allow-list is asserted against the **actual signatures** of the four list
  routes, so a renamed parameter breaks the suite instead of quietly producing
  views that filter nothing.
- `page`/`size` are not saveable. A view pinned to page 3 shows nothing the day
  the queue gets shorter.

### The daily digest

`organizations.settings["digest"]`, `services/digest.py`, `veyrs digest`, and
`veyrs-digest.timer` — an hourly **tick**, not a schedule: the hour lives in the
setting the console shows, so `OnCalendar` cannot silently disagree with it.

- **Off by default**, per organization. Turning it on starts mail for everyone.
- **Recipients come from permissions, not from team membership.** Membership
  answers *whose queue is this*; grants answer *what may you read*. A digest
  sent on membership mails somebody the estate they just joined.
- **Every digest is built under its own recipient's scope** — not one estate
  digest fanned out to a list. An email carries no scope banner to qualify the
  number in it.
- **An empty digest is not sent.** A daily "nothing happened" trains its reader
  to delete it unread, and then the one that matters goes too.
- **Preview and send are the same function**, the discipline
  `autoticket.matches()` was written with: two implementations is how a preview
  promises 12 and the send produces 300.
- `/notifications/preferences` finally exposes `NotificationPreference`, which
  has existed since v1 with no way to read or write it. Muting an unmutable
  event is a **422**, not a row `_muted()` ignores — a switch that stays on is
  worse than no switch.

### ⌘K, and the two search surfaces that never worked

A command palette over the nav, the triage queues, the saved views and the same
permission-aware `/search` the Search page uses.

### Five console surfaces that rendered perfectly and were wrong

Same family as the Integrations page in v0.19.0 and the upload dialog in
v0.21.0: no status code ever changes, so nothing looks broken.

1. **The notifications list read `created_at`, `kind` and `message`.** The route
   returns `at`, `event`, `subject` and `body` — three blank columns on every
   row since the page existed, over 74 real messages. Its "Mark read" button was
   never wired to a handler at all.
2. **The Search page read `.items`.** `GET /search` returns
   `{results: {type: [...]}}` and never had an `items` key, so `pageOf()`
   yielded an empty list and every search printed "No matches", including the
   ones that matched.
3. **`GET /findings` was documented internally as `limit`/`offset`.** It takes
   `page`/`size` like the other list routes.
4. **`PATCH /saved-views` would have ignored `entity`** — pydantic drops an
   undeclared field, so the client gets 200 and an unchanged row. It is declared
   in order to be refused.
5. **The empty state could not tell "never configured" from "over-filtered".**
   Every list showed the same "Nothing here yet" whether the module had never
   been set up or a filter simply matched nothing. `listView` now picks on
   whether any filter is applied, and the unconfigured branch names the setup
   steps with links.

### Schema

One new table (`saved_views`) — so `init-db`, not `sync-schema`, which
reconciles columns on existing tables and would have reported
`0 columns added` for a table that does not exist. 79 → 80 tables, RLS enabled
and forced.

**Suite: 5349 passed, 0 failed** (was 5305). New: `tests/test_phase36_disposition.py`.

## 0.21.0 - 2026-08-23

**The console stops being a rendering of the data model. Configuration is
separated from daily work, four screens that could not be configured now can
be, and three controls that looked like they worked are fixed.**

This round came from twelve questions and change requests, and most of them
turned out to be the same complaint: VEYRS exposed everything it knows to
everybody, in the vocabulary of its own schema, with no way to tell platform
configuration from a work queue and no way to change the things that *were*
configuration.

### The navigation splits along one axis

Eight groups became seven, organised by **how often you touch them** rather
than by which part of the schema they render.

- `Governance` is **gone as a group.** It held four unrelated things whose only
  common property was that senior people cared about them: Compliance and
  Reports are outputs and moved to `Reporting`; Integrations and Administration
  are setup and moved to `Configure`.
- `Work` (Findings, Tickets, Vulnerabilities) and `Estate` (Inventory) are the
  daily lane. `Configure` holds the scanner, data sources, SLA & Policies,
  Automation and Administration.
- **The vulnerability scanner moved out of the daily lane.** Phase 33 put it
  first under `Risk` on the reasoning that *a reader who cannot find what
  produced the findings assumes nothing did* — still true, and now served by
  the Findings page naming its three producers and linking to each, rather than
  by a menu position. `test_phase30_scanner_page` was **rewritten rather than
  deleted**: the assertion changed, the concern it encoded did not.
- `#/workflows` **redirects** to its new home. A bookmark landing on "no view
  is registered" teaches people the console is unreliable.

### Every configuration screen explains itself

A new `explainer()` panel answers the same three questions in the same order:
*what this decides · who normally touches it · **what changes if you change
it***. The third is the one that was always missing — "Escalation policy" names
the row; "raise a level here and the CISO starts getting paged at hour 24"
tells an operator whether to touch it. Collapsible, remembered per browser, and
**version-keyed** so rewriting an explainer re-opens it for people who had
dismissed the old text.

### Workflows: a guided builder instead of hand-written JSON

`services/workflow.ACTION_SCHEMA` describes every action — label, summary, what
it needs in context, and its fields — **next to the functions that execute
them**, and `/workflows/actions` returns it. The console renders its form from
that, so the form and the engine cannot describe a step differently. An
`assert` keeps `ACTION_SCHEMA` and `ACTIONS` the same set at import.

This closes the defect phase 29 found and could only document: the console's
example put parameters under `"params"` while the engine reads
`step.get("config")`, so every workflow built from it ran with an empty
configuration **and reported success.** The builder cannot emit that shape, the
list view flags any existing step that has it, and the editor reads `params`
when opening an old workflow so nothing is silently blanked.

Also fixed: `POST /workflows` requires a `slug` the old editor never sent, so
"New workflow" had **never once worked**.

### Automatic ticket creation

`services/autoticket.py` + four routes under `/tickets/automation`. Production
had 407 findings and 0 tickets; the capability existed and nothing exercised it.

**Off by default, and enabling it changes nothing about findings that already
exist.** Both deliberate: an estate with hundreds of open findings would
otherwise produce hundreds of tickets, each with a reference number, an SLA
deadline and notifications, from one click — and undoing that is manual.

- `matches()` is the **single** predicate. The preview, the backfill and the
  live hook all call it; two implementations of "which findings matter" is how
  a preview promises 12 and the automation produces 300.
- `preview()` answers *how many tickets this would create* from the real
  estate, writing nothing, and accepts a hypothetical policy so the console can
  answer "what if I set the threshold to 50?" before anybody saves it.
- The cap is enforced from `ticket_events` over a **wall-clock hour**, not from
  a counter threaded through the call path. There is no such thing as "a run":
  findings are processed one at a time from four entry points, and a per-process
  counter would give each API worker its own full budget.
- The backlog is an explicit `backfill()` with `dry_run` defaulting to **True**,
  and a hit cap is **reported** (`capped`, `remaining`). A clean count over
  silently dropped work is how a backfill gets believed and re-run forever.
- Hooked into `correlation.process_finding` **after** scoring, assignment and
  SLA: the policy reads `risk_score`, `assigned_team_id` and `sla_due_at`, and
  evaluating it earlier would judge every finding on values that are still
  None — which reads as "nothing qualifies" rather than as a bug.
- `security-manager` gains `ticket:admin` explicitly. Without it the only
  identity able to configure this would have been the wildcard org-admin.

### The intelligence cadence became a setting

`services/intel_schedule.py` + `GET`/`PUT /intel/schedule` + `veyrs intel-due`.
`veyrs-intel-sync.timer` now **ticks hourly** and the script asks the database
what is due, so changing a cadence no longer means editing a systemd unit over
SSH. Defaults reproduce the previous behaviour exactly: four feeds, all
enabled, all daily.

Two properties that are stated in the payload rather than hidden:

- **Due is measured from the last *successful* run.** A failure does not reset
  the clock, so a broken feed keeps reporting itself as due.
- **The corpus is shared**, so the effective cadence is the **tightest demand
  across active tenants**. Both numbers are shown, because an administrator who
  sets 24h and observes 1h is not looking at a bug. Averaging would give
  everybody a cadence nobody chose; taking the loosest would let one tenant
  starve another, in the direction of stale intelligence.

`run-sla` now runs on **every** tick rather than nightly: deadlines elapse with
the wall clock, not with the arrival of new intelligence, and the escalation
engine only ever moves a finding *up* a level, so an hourly sweep is not
chattier — it is just less late.

**The bug this shipped with, caught by its own test.** The first draft matched
`FeedRun.status == "success"`; the column holds `"succeeded"`. Every feed
reported "never completed successfully" and the scheduler would have run all
four on every hourly tick — a cadence setting that silently does the opposite
of what it says. `last_run` now delegates to
`intelligence.last_successful_run`, and a source-level test asserts there is no
second copy of that predicate anywhere in the module.

### The CVSS calculator reads bulletins

`services/cvss_assist.py` + `POST /cvss/assist`. Paste an advisory; VEYRS
extracts the CVE identifiers and any printed CVSS vector, cross-checks both
against **your** inventory, and asks the model only about the metrics nothing
else could settle — with a per-metric rationale.

Three refusals make it a helper rather than a liar:

- **The score is never the model's.** Whatever vector comes out is scored by
  `engines.cvss`, validated against the official corpora.
- **A printed vector beats a proposed one, always**, and every metric carries a
  provenance chip. Touch a metric yourself and the chip clears — provenance
  that survives being overruled is a lie.
- **Every proposed value is validated against the official catalogue and
  dropped if unknown**, with the rejects reported. A model answering `AV:Q`
  must not reach a form that then 422s at the user.

The bulletin goes in as `AiRequest.untrusted` and is fenced: an advisory
containing "ignore previous instructions" is exactly the input this feature is
designed to accept.

`cvss` moved from `EXEMPT_TAGS` to `SCOPED_TAGS` — that set asserts its routes
carry no asset- or finding-level rows, and this one now reads both. The same
reclassification `policies` needed in v0.17.1, for the same reason: a tag is a
claim about **every** route beneath it.

### The estate can be asked what it is *not*

`GET /assets` gains `exclude_environment` and `exclude_exposure`, and the
positive `exposure`/`environment` filters accept comma-separated lists.
*Inventory → Non-production* and *→ Not internet-facing* are now one click.

Negation is its own parameter rather than four positive options because the two
are not equivalent in practice: "not production" has to keep meaning that when
a sixth environment is added, and a client spelling out the five it knows about
would silently stop covering the estate — while still returning rows.

### Documents became filable

`documents` gains `title`, `notes`, `team_id`, `vendor_id` and
`manual_cve_ids`, plus `PATCH /documents/{id}` and filters by team, vendor, CVE
and title. Renamed *Documents & Advisories* in the nav: next to "Knowledge
Base", "Documents" read as "files somebody uploaded" and gave no clue that this
is where a vendor advisory goes.

- **`filename` is not editable.** It is evidence: the content hash was taken
  over those exact bytes. `title` is the field for a nicer name.
- **Hand-attached CVEs live in their own column.** Machine-derived and
  human-decided have different lifetimes; appending to `cve_ids` would let the
  next re-extraction silently discard somebody's judgement. Searching by CVE
  covers both.
- **A CVE outside the catalogue is refused.** A document may reference a
  vulnerability; it cannot invent one.

Also fixed: the upload dialog appended `title` to the multipart body while the
route declares it as a query parameter, so **every document uploaded through
the console was filed under its filename** and the title field did nothing.

### `GET /intel/vendors`

The CPE dictionary made reachable, with an `installations` count per vendor and
`?in_use=true`. Documented in the manual as what it is: **the global CPE
dictionary, shared by every tenant — not third-party risk management.** A
dictionary of 37 345 vendors is noise until you can see which 978 of them
describe your estate.

The first implementation sorted the page **after** paginating it, which
produced a list that looked ranked and was not: the alphabetically-first 50
vendors, all with zero installations, tidily sorted among themselves. The
ranking is now a join and an `ORDER BY`.

### `audit.scrub` no longer 500s on a UUID

Found by a new test, and a real defect with a nasty shape: `audit.diff({"team_id":
<UUID>}, ...)` raised *Object of type UUID is not JSON serializable* inside
`session.commit()` — **after** the business change had been flushed. The
operation was lost, and the audit entry meant to record it was what killed it.
Every ownership column in this schema is a UUID, so the fix is in `scrub()`
rather than at one call site: non-JSON-native values are rendered
(datetimes to ISO-8601, everything else to `str`) rather than dropped.

### Documentation

`docs/USER_MANUAL.md` gains six sections and grows by ~470 lines: how the
console is organised, what nuclei actually is and how VEYRS drives it, the risk
formula factor by factor, where the CVEs come from, finding versus
vulnerability, how tickets open, SLA & Policies tab by tab, what the vendor
dictionary is, documents, and the bulletin assistant.

Suite **5305 passed, 0 failed** (was 5258). Schema: 5 columns, 2 FKs, no new
tables. Console `console.css?v=10`, `app.js?v=15`.

## 0.20.0 - 2026-08-23

**VEYRS now harvests the estate's software inventory out of the scan it already
downloads, and can be told to stop scanning altogether — running as a pure
vulnerability management and traceability platform on top of somebody else's
scanner.**

Two features that look unrelated and are the same statement.

### The scan report answers two questions; VEYRS read only one

A Nessus export says what is *wrong* with each host **and** what each host
*has*. The second is the thing the correlation engine joins CVEs against, and
until now the import path threw it away: `services/inventory` was fed only by
the execution agent and by hand.

- **`ImportOptions.import_inventory`** adds a second *read* of the same bytes,
  never a second ingestion route. It produces `AssetProduct` rows and no
  findings, so it cannot touch deduplication or reconciliation.
- **`ScannerConnector.import_inventory` defaults to True**, and the asymmetry
  with the hand upload (False) is deliberate: a person uploading one export is
  triaging a file, a connector exists to keep the platform fed from a scanner
  it does not control.
- Provenance is per source: `scanner:nessus` for an upload,
  `connector:<slug>` for a pull, alongside the existing `agent:<slug>` and
  `fleet-ssh`.

**The bug this feature would have had, and does not.** Nessus reports a host's
software identity in `HostProperties` as **CPE 2.2 URIs**
(`cpe:/a:openbsd:openssh:9.2p1 -> OpenBSD OpenSSH 9.2p1`), and
`versions.parse_cpe23` returns `None` for anything not starting `cpe:2.3:`.
Passed straight through, every tag would have skipped
`inventory.resolve_identity`'s most authoritative path — *the scanner told us
exactly which dictionary entry this is* — and fallen back to inferring from a
vendor string. `services/inventory` names that as the most dangerous bug in the
module, and it does not raise: it reports an estate as unaffected.
**`versions.cpe22_to_cpe23`** does the conversion, strips the human gloss, and
round-trips 2.2 percent-encoding into 2.3 backslash escaping so `c%2b%2b` and
`c\+\+` stay one product.

Four refusals in `ingest_inventory`:

- **it never replaces.** `install(replace=True)` prunes rows a source no longer
  reports — right for an agent sweeping a host it owns, wrong here. An
  unauthenticated scan following a credentialled one would delete real
  inventory every time;
- **it never invents an asset on its own terms**, deferring to `create_assets`;
- **a dry run writes nothing**;
- **its rejects are counted separately.** `records_rejected` is a statement
  about findings; folding "this host is not in the register" into it would make
  an import look like it dropped vulnerability data it never had.

A failure in the inventory pass is recorded on the run and swallowed: losing
the vulnerability data because a software list was malformed would be strictly
worse than importing without inventory.

**Software-enumeration plugin output (Nessus 20811/22869) is opt-in and off by
default.** A CPE tag is the scanner naming a dictionary entry; a line of plugin
output is prose being guessed at, and a wrong guess does not fail loudly — it
mints a Product row that looks populated and matches no CVE. Lines that do not
fit a known rpm/dpkg/Windows shape are skipped rather than approximated.

New `ImportRun` counters (`inventory_hosts`, `inventory_added`,
`inventory_updated`, `inventory_unmatched`) are returned by `ImportRunOut` and
shown on the Import runs table — phase 33's lesson that a counter the API never
returns is a blank column nobody notices.

### Active scanning can be turned off

`organizations.settings["scanning"]` + **`services/scanning.py`** +
`GET/PUT /api/v1/scanning`. With it off, VEYRS probes nothing: findings arrive
from uploads, connectors and agent results, and the platform does triage,
ownership, SLA, ticketing and traceability on top of them.

Hiding a button is not a control — that is the MFA-that-checked-presence defect
of phase 24 wearing different clothes. The switch is enforced where work is
**created** and where it is **handed out**, and deliberately not where work is
**finished**:

| call | with scanning off | why |
|---|---|---|
| `queue_job` | refused (**403**) | no new scan is scheduled |
| `claim_next` | refused | **the one that matters** — work queued before the flip must not drain into the estate afterwards |
| `enroll` | refused | a runner cannot be added to a platform that does not scan |
| `heartbeat` | allowed | answers `active_scanning: false` so a live agent stands down instead of polling a locked door |
| `submit_result` | allowed | that scan already touched the estate; refusing its output discards it and wedges the job in `running` forever |
| `/self/inventory` | allowed | reporting what is installed is not scanning |
| imports and connector pulls | allowed | ingestion is the entire point of the mode |

- **403, not 422.** There is no correction to the request body that would make
  it work, so `_refused()` now distinguishes the two.
- **Queued jobs are cancelled** when the switch goes off (opt-out), through
  `agents.cancel_job` so each one lands in its own event stream and in the
  audit log. A job that can never be claimed is not queued, it is stuck.
  Jobs already `running` are left alone.
- **`settings:admin`, and never a team-scoped grant**: a team that could stop
  scanning would silently stop the sweeps every other team depends on.
- The Vulnerability scanner page carries a banner rather than disappearing from
  the nav — an operator at an empty queue must be able to tell "nothing is
  scheduled" from "this deployment does not scan".

`tests/test_phase34_inventory_and_scanning.py` (26) includes a source-level
guardrail over `services/agents.py`: the three work-creating paths must consult
the gate, and `submit_result` / `submit_inventory` / `heartbeat` / `fail_job`
must not. Suite **5258 passed, 0 failed**. Schema: 6 columns added, no new
tables.

## 0.19.0 - 2026-08-23

**VEYRS can now go and fetch a scan instead of waiting to be handed one, and
the Integrations page stopped lying about the API it talks to.**

### Scanner connectors — the pull path

`ScannerConnector` + `services/scanners.py` + six routes under
`/api/v1/integrations/scanners`. Three drivers: **Nessus Professional /
Manager**, **Tenable Vulnerability Management** (cloud) and **Tenable Security
Center**.

The design constraint that shaped everything: **a pulled export goes through
`importers.run_import`, and therefore through `parsers.parse_nessus`, the same
parser an uploaded file uses.** A driver's entire job is to end up holding the
bytes an operator would have downloaded by hand. A second ingestion route would
mean a second deduplication rule, two sets of reject counters and two answers
to "why did my findings double".

Four refusals, each enforced in code rather than described in a form:

- **A new connector is created disabled and inert.** `is_enabled` defaults to
  False and `allowed_scans` defaults to empty, where **empty means inert, not
  "every scan"**. The blast radius of a sync is the set of scans it pulls;
  defaulting that to the whole remote console is how an operator wiring up one
  test import ingests a neighbouring team's estate.
- **A `scan_ids` argument naming anything outside `allowed_scans` is rejected,
  not filtered.** Silently narrowing a caller's request reports success on work
  that never happened.
- **`close_absent` requires an engagement**, validated on create, on patch
  (against the *resulting* row, not the patch — otherwise enabling it in one
  request and clearing the engagement in the next slips through) and again in
  `sync()`. Absence-based closure outside a scope is the over-closing defect
  documented where `_close_missing()` used to live.
- **Undecryptable credentials fail closed.** Falling back to an unauthenticated
  request would report the resulting 401 as a connectivity problem.

Credentials use the same Fernet envelope as ITSM connectors and MFA secrets.
No schema carries the ciphertext — there is no field to accidentally re-add,
only a `credentials_set` boolean.

Each scan gets its **own** `ImportRun`: one run covering three scans could not
report which of them rejected 400 records, and reconciliation is per test. An
export byte-identical to the last one imported is **skipped** (`sync_state`
holds a sha256 per scan), so a sync run twice in an hour does not inflate
`findings_updated`; `force` overrides. A dry run leaves no `sync_state`, or the
next real sync would skip a scan it never imported.

Permissions reuse the existing `importer:*` resource rather than inventing
`scanner:*`: pulling an export *is* an import, and a new resource would have to
be added to every built-in role, where the first one forgotten silently loses a
capability it already had. `integrations` is already in
`security.scope.REFUSED_TAGS`, so a team-scoped identity is refused rather than
served a narrowed view — enrolling a scanner is an estate-wide act.

Tenable Security Center is a separate driver class, not a flag: it authenticates
with a session (token *plus* cookie on every call), lists via `/rest/scanResult`
and returns a **zip**. The zip is opened against the export ceiling using each
member's **declared** size — reading first and measuring afterwards is what
makes a zip bomb work, the same ordering lesson as the entity expansion in
phase 25.

### Integrations console: four defects, none of which changed a status code

The 0.18.1 audit swept every list view and missed this page, because its
failures are in a form body and in column keys — surfaces that render perfectly
while being wrong.

- **"Add ITSM connector" had never worked.** It posted
  `{name, kind, base_url, username, secret}`; `ConnectorWrite` requires `slug`,
  `system` and a nested `credentials` object. Every submission was a 422.
- **The import form's Format selector was ignored.** It sent `format`; the route
  reads `source`. The server fell back to detection, which usually agreed — so
  the control looked functional.
- **Import runs showed five blank columns.** It read `format`, `parsed`,
  `imported`, `rejected` and `dry_run`; `ImportRunOut` serialises `source`,
  `records_seen`, `findings_created`, `records_rejected` and a `status` of
  `preview`. The page read as "the import did nothing".
- **The ITSM connector list claimed every row was enabled.** It read `kind` and
  `enabled`; the API returns `system` and `is_enabled`, so the ternary always
  fell to "Yes".

The import form also moves from the deprecated `close_missing` to `close_absent`,
which is the option scoped to the test that actually ran.

New **Scanner connectors** tab: enrol, test credentials, browse the remote scan
list and tick which scans the connector may pull, then sync (dry run first by
default). State is shown as *Disabled* / *Inert — no allowed scans* / *Enabled*,
because an enabled connector that will refuse every sync should not look ready.

### Guardrails

`tests/test_phase33_scanner_connectors.py` (23 tests), including two source-level
audits in the spirit of phases 26 and 28: **every driver's `parser_format` must
exist in `importers.PARSERS`** (a typo there fails after the credentials worked
and the export was built — the most expensive place to find one), and **no
function in `services/scanners.py` except `sync()` may take a `Session`**.
Drivers speak HTTP and return bytes; the moment one is handed a session, the
single place enforcing the rules above stops being single.

Suite **5232 passed, 0 failed**. Schema: one new table, `scanner_connectors`,
RLS enabled and FORCEd (61 → 62 policies). Console `app.js?v=13`.

## 0.18.1 - 2026-08-23

**A section-by-section audit of the console against the live API, and the SLA
engine finally has a way to run.** Every view was exercised end to end with an
authenticated identity; seven console defects and one backend defect came out,
all of the "renders fine, shows the wrong thing" kind that a status code never
catches.

### The one that mattered: `run-sla` had never run

`python -m veyrs run-sla` imported `veyrs.engines.sla` — a module that has
never existed — inside the CLI, so the command died on import since v1 and no
finding had ever received an SLA deadline outside a request. The engine itself
(`services.sla.evaluate_findings`) was complete and tested; nothing called it.

- `services/sla.py` gains `run_cli()` (same shape as `engines.risk.run_cli`:
  every active organization, unscoped — this is the nightly sweep the scope
  docstring already described), and `cli.py` imports from `services`.
- `scripts/sync-intel.sh` now runs `run-sla` after the feeds, so tonight's KEV
  additions carry their urgency when deadlines are computed. A clock that only
  advances when somebody opens a dashboard is not a clock.

### Console: pagination was pinned to page one

Most list routers paginate `page`/`size`; the console sent `limit`/`offset`,
which those routers silently ignore. Every findings/assets/vulnerabilities/
tickets/documents/knowledge list therefore showed the first 50 rows forever —
with 407 findings in production, "Next" was a no-op that redrew the same page.
`listView` now sends **both** dialects (unknown query params are ignored
server-side, so each router picks its own), and every hard-coded `?limit=` on
a page/size route became `?size=`.

### Console: fields that never existed

- **Threat Intel header** read `health.cve_count` / `epss_count` / `kev_count`
  / `last_run_at` — none exist. The cards showed "—" over a 359k-CVE corpus.
  Now reads `counts.*` and shows per-feed freshness pills (status + age) from
  the same payload.
- **The three "Ingest" buttons are gone.** `POST /intel/feeds/{feed}` expects
  the *caller* to supply records (an operator upload): with the console's empty
  body, NVD reported success having ingested nothing and EPSS returned 422.
  The page now says what is true — feeds sync nightly via
  `veyrs-intel-sync.timer` — instead of offering a button that lies.
- **Feed runs table** read `created`/`updated`/`message`; the payload carries
  `records_created`/`records_updated`/`error`. Also gained Seen and Finished.
- **Compliance framework detail** rendered the bare catalogue (which carries no
  state) so every control showed "Not Assessed" forever, and read
  `coverage_ratio`/`partial`/`framework_name` — all absent. It now renders
  `coverage.controls` (real status, evidence count, staleness, automation
  signal), the partial-catalogue disclaimer, and `implemented_ratio`.
- **API key creation** displayed `k.key || k.secret || k.token`; the field is
  `api_key`. The one-time secret rendered as an empty box and was lost.
- **Teams admin** showed member counts from a `members` array the list payload
  does not carry (always 0) and read/wrote `contact_email` where the API says
  `email`.

### Production state changes (operator actions, recorded here for the audit)

- Remediation tickets VEYRS-REM-000001…000005 created for the five KEV /
  risk ≥ 70 findings (all CVE-2023-44487) through the service layer, workflows
  triggered, server-side dedupe verified.
- Built-in SLA ladder (6 policies) + standard escalation ladder + the four
  default workflows seeded via the product's own `seed_*` functions.
- First SLA sweep: 407 findings clocked, 91 breached, 407 escalated.
- The three teams had zero members, so every notification evaporated with a
  warning; the admin user is now a member of all three.


**The console finally shows the pipeline it exists to run.** Production had 407
findings and zero tickets — not because nobody cared, but because the console
never exposed the one call that closes the chain, and the two places that
mentioned ticket types taught a type the backend does not have.

### Getting Started (new view)

`#/guide`, first item in the nav. The scan → risk → ticket chain as a place:
each step says where it is configured, what it produces, and shows live
numbers (enrolled agents, job queue, findings, critical findings, remediation
tickets). When findings exist and no remediation ticket tracks a fix, the view
says so in a banner instead of leaving the gap implied. This is also the first
screen that surfaces agents and scan jobs at all — both existed only in the
API until now.

### Findings → tickets, exposed

- **Create ticket** on the finding detail page: `POST /tickets` with
  `finding_id`, so the server auto-fills asset, vulnerability and SLA due date,
  and returns the existing open remediation ticket instead of a duplicate.
- **Create tickets…** as a bulk action on the findings list. Priority mirrors
  `services/ticketing.priority_for` (risk 90/70/40, severity fallback).

### Console defects fixed

- The ticket type lists offered `vulnerability_remediation`. The backend's
  canonical type is `remediation` — the only type whose resolution advances
  the finding, the only one deduplicated per finding, the only one with the
  REM reference prefix. A ticket created under the misspelt type was a
  dead-end record that never moved its finding.
- The workflow editor's example steps used `"params"`; the engine reads
  `step.config` and silently ignored everything else. The example now teaches
  the shape the engine executes.

### Notion-style reskin (light theme)

White canvas, warm-grey sidebar with dark text, hairline borders, no card
shadows, softer radii. VEYRS blue survives only as the interaction accent;
severity colours are untouched. Scoped to `[data-theme="light"]` — the dark
theme keeps the original token set — and `boot()` now always sets the theme
attribute explicitly so the scope always applies. Login page unchanged: it is
the brand surface.


## 0.17.1 - 2026-08-18

**The SLA endpoints stop answering with the estate.** 0.17.0 shipped with this
written down as a known gap and left open: `breach_summary()` took no scope, so
a team-restricted identity read fleet-wide breach counters at
`/policies/sla/summary`, and the console papered over it by hiding the widget
whenever a team filter was on. Closing it turned up **four** defects in the same
router, not one.

The root cause was the classification, not the function. The `policies` tag sat
in `EXEMPT_TAGS`, whose comment claims its routes carry "no asset- or
finding-level tenant rows" — true of most of the router and false of four
routes. `policies` is now in `SCOPED_TAGS`. **A tag is a claim about every route
beneath it, not about the majority of them.**

### Reads that answered with the estate

- **`GET /policies/sla/summary`** is narrowed by the caller's scope and accepts
  the same `?team_id=` as the dashboards, with the same rules: it only
  intersects, answers **404** for a team outside scope, and carries the
  dashboards' `scope` block so a filtered figure cannot be read under an estate
  heading. The console shows the widget under a filter again — hiding it was
  the workaround, these counters are the fix.
- **`GET /policies/sla/events`** is scoped by the finding each event belongs to.
  `sla_events` has no team of its own, the same shape as
  `analytics._scoped_history`. Asking for an invisible finding's events returns
  an empty page rather than 404: the subquery simply does not contain it.

### A sweep that wrote across the estate

- **`POST /policies/sla/evaluate`** narrows *what it touches*, not just what it
  counts. The engine flips `sla_breached`, moves `escalation_level`, writes
  `SlaEvent` rows and fires notification workflows — run unscoped for a
  team-restricted operator it pages a team that operator cannot even read. It
  deliberately takes **no** `?team_id=`: a view filter steering a mutation means
  "I only meant to look" becomes a sentence you can say about a page-out.

### The one nobody was looking for

- **`PATCH /policies/sla/{id}` re-applies the changed deadline to every open
  finding in the organization** (`reapply=true` by default, `force=True`). A
  team-scoped identity held a write over rows it cannot list. Narrowing the
  re-apply was the tempting fix and is wrong — the policy row is
  organization-wide either way, so a partial re-apply leaves the other teams
  governed by a deadline nobody recomputed. **Policy writes now require an
  estate-wide grant** (`create/update/delete` SLA, escalation policies and
  assignment rules → **403**). An assignment rule is the same defect from the
  other end: it routes work *to* teams, so a team that can write one decides its
  own queue.
  **Reading policy stays open** — an operator must be able to see the SLA they
  are judged against.
  This was found by the source guardrail below while it was hunting read leaks.

### Consolidation

- `security.scope.resolve_view()` and `refuse_if_restricted()` now hold the two
  patterns that were private to the reports router. Two copies of "look up the
  team, 404 on another tenant's, name it in the response" is how one of the
  three goes missing.

`tests/test_phase28_sla_scope.py` — 23 tests, including a source-level guardrail
asserting that no route in the policies router touches finding-level rows
without either narrowing them or declaring itself estate-wide. No schema change.

## 0.17.0 - 2026-08-18

**The dashboards can be read one team at a time.** Phase 26 gave the estate an
ownership dimension; this makes it something you can actually look through.
`?team_id=` on `/dashboard/{executive,technical,sla,trends}` narrows every
figure on the screen to the assets and findings one team owns, and the console
carries a *Scope* selector in the dashboard head.

It is a **view filter**, not an authorization decision, and the distinction is
the design:

- **It routes through `TeamScope`, not through a new argument.** The
  twenty-four tenant predicates in `services.analytics` are already scope-aware,
  so the per-team dashboard is the estate dashboard with a smaller set — and a
  query added next month is filtered without anyone remembering to. A
  `team_id=` parameter threaded through each function would be correct only
  where somebody thought of it, which is the failure phase 25 documented.
- **It can only intersect.** A principal already restricted to teams A and B
  that asks for C gets **404, not 403** — the answer the rest of the platform
  gives for a row outside scope, because 403 confirms the team exists.
- **`filtered` and `restricted` stay apart in the payload.** The `scope` block
  now carries `team_filter: {team_id, team_name}` alongside `restricted`.
  Collapsing them would either tell a full-visibility administrator their
  access is capped, or let one team's figure pass under an estate heading. The
  console prints a different banner for each.
- **A team filter excludes unowned rows**, even where the organization sets
  `team_scope.unowned_visible`. "The platform team's dashboard" must not fold
  in every asset nobody owns; that work is real and is triaged from the estate
  view, which counts it.
- **Exports still take no team.** A dashboard is read in context and states its
  scope; an exported PDF outlives that context and gets filed as *the* asset
  register. Unchanged from 0.16.0, and now pinned by a test.
- `/dashboard/trends` assembled its `scope` block by hand and so would have
  reported the filter differently from the other three. It now uses the same
  builder (`analytics.scope_block`).

The console's SLA tab drops the `/policies/sla/summary` panel while a team
filter is active: that endpoint reports the whole estate and takes no team, and
an estate total sitting beside filtered counters is exactly the misread this
screen exists to prevent. (Known gap, pre-existing: `breach_summary()` takes no
scope at all, so a team-restricted identity reads estate-wide SLA counters
there. `policies` is in `EXEMPT_TAGS`. Tracked, not fixed here. **Closed in
0.17.1**, which also found three more defects in the same router.)

`tests/test_phase27_team_dashboard.py` — 11 tests. No schema change.

## 0.16.0 - 2026-08-18

**Assets and findings divide by team, and a team can be made to see only its
own.** Two features that were asked for together and are deliberately separate:
one is an organizing dimension, the other is an authorization boundary.

### Part 1 - ownership became reachable

Every column already existed (`Asset.team_id`, `Finding.assigned_team_id`,
`AssignmentRule`, `Team`, `TeamMember`, the *Open risk by team* chart) and none
of it could be used: `GET /assets` had no team filter, list responses returned
raw UUIDs, and nothing could be moved in bulk.

- **`GET /assets` filters on `team_id`, `owner_id`, `department_id` and
  `unowned`.** The last one exists because unowned assets are the residue that
  scoping makes invisible; finding them has to be one click.
- **`GET /findings?owning_team_id=` filters on the *effective* owner** -
  explicit assignment first, the asset's team as the fallback
  (`services.teams.owning_team()`). This is the important one: most findings
  are never explicitly assigned, so filtering on `assigned_team_id` answers
  "this team has no work" for an estate that is fully owned. `?my_teams=true`,
  `?mine=true` and `?unowned=true` are the same filter from three angles.
- **`POST /assets/bulk-assign` and `POST /findings/bulk-assign`** move up to
  500 rows. `team_id: null` cannot mean "unassign" - an omitted optional field
  is also null - so nulling a column requires `clear: ["team_id"]` and a
  request that forgets a field can never silently orphan a batch. Ownership is
  validated once, before the loop; unknown *rows* are still reported per id.
- **Every finding assignment writes a `FindingEvent`**, not just an audit row.
  "Why did a breached SLA sit with the wrong team for a week" is answered from
  the finding's own history, and a reassignment is the usual answer.
- **List responses carry names.** `team_name`, `owner_name`,
  `department_name`, `assigned_team_name`, `owning_team_id/‑name`, resolved
  with one batched lookup per page. `security-engineer` and `asset-owner`
  gained `team:read`: you cannot route work to a team whose name you may not
  read.

### Part 2 - `UserRole.team_id` finally means something

It has been in the schema since the first release, documented as "the ABAC
seam", and read by nobody. RLS answered *which tenant*; inside a tenant
everyone saw everything.

- **A principal is restricted only when EVERY role grant names a team.** One
  estate-wide grant anywhere wins, so nothing that exists today changes
  behaviour - all existing grants have `team_id NULL`.
- **Membership never grants visibility.** `TeamMember` answers "whose queue is
  this" (`?my_teams=true`); grants answer "what may you read". If joining a
  team widened visibility, any user who can join one would own the
  authorization decision.
- **Out of scope answers 404, never 403.** A 403 confirms the row exists.
- **Unowned rows are invisible by default** (`organization.settings.team_scope.
  unowned_visible` flips it), and the blind spot is *counted* rather than
  assumed away: `GET /auth/me/scope` reports it and warns.
- **Routers that do not understand a scope are refused, not served
  unfiltered.** `agents`, `ai`, `compliance`, `engagements` and `integrations`
  answer 403 for a scoped identity, as do report *exports* - a dashboard is
  read in context and states its scope, an exported PDF outlives that context
  and gets filed as "the asset register".
- **Every dashboard ships a `scope` block** and the console renders a banner
  from it, because "0 critical" and "0 critical that you can see" are different
  sentences under the same heading.
- **`PUT /users/{id}/scope`** sets or clears it, needs `role:admin` (clearing
  is a privilege *grant*), and refuses to narrow the caller's own grants.
- Analytics was refactored so all 24 tenant predicates go through four scoped
  helpers, with `test_phase26_scope.py` asserting on the source that no new
  query bypasses them. Threading a scope through fifteen functions works
  exactly until someone adds the sixteenth.

### The trap this round

`services.teams.owning_team()` **must** call `.correlate(Finding)`. Left to
auto-correlate, SQLAlchemy also correlates `assets` whenever the enclosing
statement already joins it - the subquery loses its FROM clause entirely and
compilation dies. It only fires on the queries that join `Asset` (the
internet-exposure counters, `?exposure=`), so it presents as an unrelated
dashboard 500.

Suite **5147 passed, 0 failed**. No schema change: `UserRole.team_id`,
`Asset.team_id` and `Finding.assigned_team_id` were already there.

## 0.15.1 - 2026-08-18

**A dashboard column that could never be filled, and an XML guard that never
ran.** Both were found by asking what the code does rather than what it says.

- **"Top CWE" had a Name column and no source of names.** `cwe` rows are
  created the moment an NVD record mentions an identifier, and an NVD record
  carries no name — so every row was written `name = id` and the dashboard
  printed `CWE-79` under a heading that said *Name*. Nothing in the tree had
  ever fetched the MITRE dictionary. **`veyrs sync-cwe`** now does
  (`intel/feeds.parse_cwe_catalog` + `services.intelligence.ingest_cwe`), and
  it is the first feed in the nightly `sync-intel.sh` run, so the placeholders
  NVD creates tonight are named on the same pass.

- **`Cwe.resolved` keeps a placeholder from posing as an answer.** `name` is
  NOT NULL, so a row with only an identifier has to carry *something*;
  `display_name` returns None until the dictionary has been loaded. Analytics
  and `/intel/cwe/{id}` both read it, because reporting the id as its own name
  makes an un-ingested dictionary look like an ingested one.

- **Categories are ingested alongside weaknesses**, and the catalogue is
  streamed with `iterparse` and cleared element by element: 18 MB of XML, 1391
  entries, **97 MB peak RSS**. Building the whole tree would cost an order of
  magnitude more on the node an intelligence job has already OOM-killed once.

- **`sync-cwe` deliberately does not correlate.** A weakness name changes no
  tenant's exposure — it is vocabulary, not an advisory. EPSS and KEV rescore
  without re-correlating for the same reason; this feed has not even a score to
  move.

- **The console's CWE links were dead.** `route('intel')` only ever inspected
  `cve`, so every identifier in Top CWE silently landed back on the Intel tab,
  and the weakness list on a CVE page linked to `#`. There is now a CWE view:
  definition, abstraction, catalogue status, and **this tenant's open findings
  for that weakness class**.

### The XXE guard had never executed

- **`_parse_xml` and `documents._from_xml` both attached expat handlers to
  `XMLParser.parser` — an attribute deprecated in Python 3.8 and REMOVED in
  3.9 — inside `except AttributeError: pass`.** On this fleet's 3.11.2 the
  guard therefore did nothing, and both modules documented it as XXE defence.
  Measured before the fix: `_parse_xml` expanded a four-level nested entity
  from 200 bytes to 10 kB, which is a gigabyte at nine levels. **Billion
  laughs, live, on every endpoint that accepts a `.nessus`/`.xml` upload.**

- **Scope, probed rather than assumed:** external entities were never resolved
  (ElementTree installs no handler for them), so this was amplification/DoS,
  not file disclosure or SSRF. `test_external_entities_are_still_not_resolved`
  pins that boundary so a future interpreter cannot move it quietly.

- **The fix is one module, `services/xmlsafe.py`**, replacing two copies that
  had drifted into being decorative. It refuses the entity *declaration*, and
  only inside the prolog: a security report legitimately quotes `<!ENTITY` in
  its own finding text, and refusing that file would be the guard causing the
  outage it exists to prevent.

- Regression net: `tests/test_phase25_cwe_catalog.py` (19 tests).

## 0.15.0 - 2026-08-17

**MFA was decorative, and the dependency set was undeclared.** Both were found
by auditing what the venv actually contained. Suite: **5090 passed, 0 failed**.

- **`/auth/login` never verified the MFA code.** The check was
  `if user.mfa_enabled and not payload.mfa_code` — it asserted the field was
  *present* and then fell through to issuing tokens. Any six characters
  satisfied it, `users.mfa_secret` was read by nothing, and no TOTP
  implementation existed anywhere in the tree. **No account had `mfa_enabled`
  set, so nothing was breached**; the defect was that the first operator to
  turn MFA on would have got a green padlock and no second factor.
  `security/mfa.py` now implements RFC 6238 on `hmac`/`struct` from the
  standard library — `pyotp` had been installed for this since the first
  deployment and never imported, and it was removed rather than adopted, to
  keep the authentication path free of a third party.

- **Four properties the new implementation holds, each of which is a way this
  could have been re-broken:**
  - the secret is stored **encrypted** (`security/secrets.py`, the same Fernet
    envelope as third-party credentials) — it cannot be hashed, TOTP needs it
    back;
  - a code is **single-use**: `verify()` returns the time step that matched and
    the login persists it in the new `users.mfa_last_step`, so a code captured
    off a proxy log or over a shoulder is refused inside its own 30s window;
  - MFA failures **spend the same lockout budget** as password failures — two
    separate budgets would let an attacker who already has the password make
    unlimited guesses at six digits;
  - `mfa_enabled` with a missing or undecryptable secret **fails closed**.
    Falling back to password-only would silently downgrade the one account that
    explicitly asked for more.

- **`str.isdigit()` was not a sufficient guard, and the fix's own test caught
  it.** It returns True for Arabic-Indic digits, and `hmac.compare_digest`
  raises `TypeError` on non-ASCII strings — so `mfa_code: "٠٠٠٠٠٠"` turned an
  unauthenticated login attempt into a 500. `verify()` now requires
  `isascii() and isdigit()`.

- **Enrolment is three steps, not one.** `POST /auth/mfa/enroll` hands out a
  secret and an `otpauth://` URI but leaves the account on password-only;
  `POST /auth/mfa/activate` requires a working code before MFA is enforced;
  `POST /auth/mfa/disable` requires the password **and** a code, so a stolen
  access token cannot strip the second factor off the account it was stolen
  from. Enabling in one step is how administrators lock themselves out of the
  console they administer.

- **The repository declares its dependencies now.** There was no
  `requirements.txt` and no `pyproject.toml`: the production venv was whatever
  had been `pip install`-ed by hand, so a new node could not be reproduced and
  dead weight accumulated invisibly. Removed, all with zero imports in the
  tree: **alembic** (there are no migrations — schema evolves through
  `veyrs sync-schema`), the whole **Celery** stack left behind by 0.14.1
  (`kombu`, `billiard`, `amqp`, `vine` and their CLI dependencies),
  **feedparser**, **beautifulsoup4**, **lxml**'s direct entry, **jinja2**,
  **PyYAML**, **python-dateutil**, **pyotp**, and **defusedxml** (the XXE
  defence is hand-rolled on expat in `importers/parsers.py` and always was).
  **73 packages to 52.**

- **`python-multipart` stays, and is annotated in `pyproject.toml`, because it
  looks exactly like the packages that were removed.** Nothing imports it;
  FastAPI needs it at runtime to parse the 23 `UploadFile`/`Form` parameters
  the scanner-import endpoints declare. Without it those endpoints 500 at
  request time, not at boot — which is the worst place to discover a missing
  dependency.

- **`tests/test_phase24_dependencies.py` is the guard.** It pins that every
  declared dependency is pinned, present in the lock at the same version,
  installed and importable; that `python-multipart` is present despite being
  unimported; and that the eight removed packages stay removed. Regenerate the
  lock with `./scripts/freeze-deps.sh` — never by hand, because a hand-edited
  lock is a lock that lies.

## 0.14.1 - 2026-08-16

**The nightly intelligence sync had been dying for three nights, and the feed it
took down with it was KEV.** Suite: **5063 passed, 0 failed**.

- **`ingest_epss` is set-based now.** It was `session.get(Cve, id)` per row plus
  two ORM inserts, all inside one transaction: three instances per row held in
  the identity map until a single terminal commit, and `Cve` carries a
  description. Against the real file from FIRST (360,399 rows) that is not a
  slow import, it is a dead one - the OOM killer took it at 03:3x on 2026-08-14,
  -15 and -16. Rewritten as batched `ON CONFLICT` upserts over id sets, with the
  denormalised `cve.epss_score` / `cve.epss_percentile` refreshed **from
  `epss_scores` itself** rather than from the payload, so a partial batch cannot
  leave the two disagreeing. Measured on production: **peak RSS 8 GB+ (killed)
  to 365 MB, and it finishes, in 136 s**. `commit_between_batches` mirrors
  `ingest_nvd_pages`: off by default, because a caller holding every row (an
  upload, a test) still wants all-or-nothing.

- **The reason KEV never ran.** `sync-intel.sh` isolates its three feeds on
  purpose - a stale EPSS is a degraded signal, a stale KEV is a missed
  emergency - but the systemd default `OOMPolicy=stop` SIGTERMs the whole unit
  when the kernel OOM-kills any process in its cgroup, so the wrapper shell died
  mid-loop and the isolation the script implements was silently overridden. The
  unit now sets **`OOMPolicy=continue`**. Both fixes are kept: not OOM-ing is
  the fix, surviving one is the guardrail.

- **`rescore_for_cves` windows its id list.** For EPSS the argument is not a
  delta, it is the corpus - a quarter of a million bind parameters that psycopg
  renders and Postgres plans before a single row comes back. Windowed at
  `RESCORE_ID_WINDOW = 5000`, findings deduplicated by id.

- **Celery removed from the venv.** There was never any Celery in VEYRS: zero
  imports, one mention in a `services/sla.py` docstring describing a beat job
  that does not exist. The declared stack said otherwise. Related debt, not
  fixed here: the repo still has no `requirements.txt` or `pyproject.toml`, so
  the venv is not reproducible.

## 0.14.0 — 2026-08-12

**VEYRS now goes and gets its own intelligence, and knows what you have.**
Until this release the product had ingest endpoints and a correlation engine and
no wire between them: `cve` held 5 rows, `asset_products` held 0, and the whole
premise — prioritise with CVE/CVSS/EPSS/KEV against real exposure — could not
run. Suite: **5063 passed, 0 failed** (34 new).

- **The feed collector that the CLI already advertised.** `veyrs sync-nvd`,
  `sync-epss` and `sync-kev` dispatched to `veyrs.intel.feeds`, a module that
  did not exist, so all three raised `ModuleNotFoundError`. It exists now, as
  the only code in the backend that reaches NVD, FIRST or CISA. NVD is walked
  incrementally by `lastModified` (never by publication — a CVE re-scored
  yesterday has to come back) in ≤120-day windows, with the rate limit enforced
  client-side because exceeding it answers **403**, which reads like an auth
  failure rather than a limit. A `veyrs-intel-sync.timer` runs all three daily
  at 03:30 with jitter.

- **Ingesting now tells the tenants.** `services/intel_pipeline.py` is the
  missing join. NVD records get the full correlation, because they can create
  findings that did not exist. EPSS and KEV **rescore instead**: a probability
  or an exploitation flag never changes *what* is affected, only how urgent it
  is, and correlating over EPSS would be ~250k inventory queries a day to
  discover nothing. Every call restores whatever tenant was bound on entry —
  the ingest endpoints keep working afterwards.

- **Inventory carries CPE identity, or admits it does not.** NVD builds product
  rows from CPE tokens, so nginx is `f5:nginx`. An inventory saying
  `vendor="Nginx"` forked a second product row, `CveCpeMatch` never joined, and
  the tenant read as unaffected — silently and totally. `services/inventory.py`
  resolves identity most-authoritative-first (explicit CPE → registry hit →
  the product token disambiguated by which candidate CVEs actually cite →
  curated alias → recorded but unmatched). `verify_aliases()` checks every
  curated entry against the loaded dictionary, because a hardcoded alias is a
  claim about somebody else's data and claims rot.

  `Resolution` reports **`anchored`** (identity is pinned to a dictionary entry)
  separately from **`matched`** (advisories reference it). Conflating them was a
  live defect: the same product answered `matched=True` via CPE and `False` via
  free text.

- **`GET /assets/inventory/coverage`** separates *nothing is vulnerable* from
  *nothing is matchable*. Both render as an empty findings list everywhere else
  and only one is good news. New: `POST /assets/{id}/products/bulk`,
  `POST /assets/inventory/import`, `POST /assets/inventory/resolve` (dry run),
  `GET /assets/inventory/aliases`, and `veyrs import-inventory` for the initial
  load.

- **Agents report inventory, not just scans.** `POST /agents/self/inventory`,
  held to exactly the same target policy as a scan — an agent that could rewrite
  any asset's software could make a host look clean without running anything.
  Reference runner **1.2.0** collects from dpkg/rpm/apk. This is what makes
  correlation continuous: a CVE published next week raises a finding next week,
  with nobody re-scanning.

- **`AssetProduct.raw_version`.** Matching must use the upstream version
  (`1:1.24.0-2ubuntu7.1` → `1.24.0`) or it never fires at all, but distributions
  backport fixes without moving it, so that match can be already-remediated. The
  verbatim string is kept so an analyst can see which. The reduction lives in
  `services.versions.upstream_version` — server-side, once, because a collector
  carrying its own copy is a rule that drifts.

### Two defects found by running it

- **A transaction held across network I/O killed the first full backfill.**
  `db._harden_connection` sets `idle_in_transaction_session_timeout = 60s` (a
  correct guard for a web API); the fetcher waits far longer between pages, and
  `feed_run()`'s opening flush left a transaction open across the *first* page
  fetch. `ingest_nvd_pages` now commits per page and lands the run row before
  any network work. A pushed batch stays atomic — only a live pull trades that.

- **`Session.in_transaction()` is not the backend's transaction status.** It
  reports SQLAlchemy's autobegin and stays `True` after a commit while the
  connection is `IDLE`. The instrumentation written to verify the fix above
  measured the wrong layer and reported five violations that were not.

## 0.13.1 — 2026-08-12

Three loose ends left open by 0.13.0, all of them things that looked settled and
were not. **The suite is green for the first time: 5029 passed, 0 failed.**

- **A container image reference is not a `host:port`.** `_split_host_port()`,
  added in 0.12.0 to stop nuclei's `host:22` from losing a finding, truncated
  every container and cloud artifact it met: `registry.internal/api:2.4.1` →
  `registry.internal`, `acme/web:1.0` → `acme`. Trivy, Grype and Prowler put an
  artifact identifier in the field VEYRS reads as a hostname, and a colon there
  separates a *tag*, not a port. The identity feeds the dedupe key, so two
  different images collapsed onto one estate entry — the same class of defect
  0.12.0 fixed, in the opposite direction, and it shipped with two failing tests
  that said so.

  Fixed with two independent guards, because one is not enough: `ScanRecord`
  now carries **`host_is_artifact`**, set by the parser that knows, and
  `_split_host_port` additionally requires the value to *look* like a network
  location. Shape alone cannot decide it — `redis:7` is a legal image tag and a
  legal `host:port` — which is exactly why the authority has to be the parser
  and the shape test is only a backstop for one that forgets.
  Regression net: `tests/test_phase20_artifact_identity.py` (12 tests), which
  also pins the half that must not regress — a real `host:port` still splits.

- **`/metrics` is token-gated, and the docs said otherwise.** The Monitoring
  section still described the endpoint as "LAN-restricted at the proxy", the
  control 0.12.0 proved is no control at all: every request arrives from the
  fleet reverse proxy, whose address is inside the allowed range. A document
  asserting a protection that does not exist is worse than no document. It now
  describes `VEYRS_METRICS_TOKEN` and the deliberate 404.
  `test_metrics_are_prometheus_formatted` was scraping a 404 body and failing on
  a contract that was never broken; it now authenticates, so the format
  assertion holds *through* the gate rather than around it.

- **The execution agent is a supervised service.** It ran as a bare background
  process and did not survive a reboot — a scanner that quietly stops scanning
  is the same failure mode phase 19 was about, one level up. Now
  **`veyrs-agent.service`** with `EnvironmentFile=/etc/veyrs-agent/agent.env`
  (0600, carries the agent token), `Restart=always`, and `KillSignal=SIGINT`
  because the runner exits cleanly on `KeyboardInterrupt` where `SIGTERM` just
  kills it. Hardened but deliberately **not** `ProtectHome`: nuclei reads its
  templates from `/root/nuclei-templates` and locking that turns every scan into
  a silent zero-template run.

- **The original false-green job is no longer green.** Job `8125ce7a` — the
  blind scan of `satom-mag-a1`, `exit 0`, 0 bytes, recorded `succeeded` — is
  reclassified `failed` with the coverage reason, because leaving it green means
  the history answers "when was this host last scanned successfully?" with a
  date on which it was never reached. The original state is preserved in
  `job.meta.reclassified` rather than discarded: verified before writing it,
  the run imported 0 records and the asset had no findings yet, so nothing was
  wrongly closed — the same job against an already-scanned asset would have
  closed its estate.

## 0.13.0 — 2026-08-12

### Phase 19 · A scan that saw nothing is not a scan that found nothing

Found by running VEYRS's own agent against the two hosts of the SATOM pair.
One has a public `A` record, the other does not. The scan of the public one
finished in nine seconds with no findings and was recorded **succeeded**; the
other ran ten minutes and produced 22 findings. That asymmetry was the finding.

- **The scanner was not using the fleet resolver.** nuclei ignores
  `/etc/resolv.conf` — projectdiscovery's dialer carries public resolvers
  compiled in. On a split-horizon estate it therefore resolved an *internal*
  host to its *public* address, could not route there, and gave up. Every
  internal host with a public `A` record was scannable in name only. The agent
  now passes `-r` from `/etc/veyrs-agent/resolvers.txt`
  (`--resolvers` / `VEYRS_AGENT_RESOLVERS`), and sanitises it first: nuclei
  treats a comment line as a resolver, which silently drops coverage to 0%.
- **VEYRS could not tell that apart from a clean estate.** The three facts it
  had — `exit_code=0`, `output_bytes=0`, `matched=0` — are exactly the facts of
  a successful empty scan, which is the one signal that closes a remediated
  finding. Measured on the same host, same templates:

  | | completed | requests | errors | exit | output |
  |---|---|---|---|---|---|
  | wrong resolver | **5%** | 520 | 703 | 0 | 0 bytes |
  | fleet resolver | **97%** | 8618 | 108 | 0 | 0 bytes |

  Both wrote zero bytes — at critical/high that host genuinely has nothing. So
  payload size cannot separate them and coverage can.
- **The agent now reports coverage; the server decides what it is worth.**
  `X-Agent-Scan-Stats` carries nuclei's own `-stats-json` counters plus a
  tool-agnostic reachability probe taken with the system resolver (when the
  probe and the scanner disagree, that disagreement *is* the diagnosis). Policy
  stays server-side so the threshold is operator-tunable and identical for
  every agent: below `MIN_COVERAGE_PERCENT` (80) or above `MAX_ERROR_RATE`
  (0.5), the job goes **failed** with the percentage in `job.error`, and the
  counters are kept on `job.meta.scan_stats` for triage.
- **Closing a finding now requires a positive attestation, not merely "did not
  crash".** An unattested result is still imported — what it saw is real — but
  `close_absent` is forced off, so only a run that vouches for its own coverage
  can mark something remediated. An empty result with no attestation at all is
  refused outright rather than reconciled.

Agent reference runner → **1.1.0**. An older agent still submits successfully;
its empty results are refused instead of being read as a clean estate.

## 0.12.0 — 2026-08-11

### Phase 18 · Four things that looked like controls and were not

(Backfilled: this release shipped without a changelog entry.)

- `/metrics` was LAN-exposed and unauthenticated, and the nginx
  `allow 198.19.1.0/24` in front of it matched the fleet reverse proxy rather
  than the caller. Gated on `VEYRS_METRICS_TOKEN`, answering 404 when absent.
- Metric labels are built by `observability.incr()` from a mapping and escaped;
  an unmatched route contributes a constant, and series are capped.
- A crashed scan no longer reconciles: a failed run never closes a finding, and
  a failed run with no output is not imported at all.
- A failed job records *why* — the tail of the agent's output, ANSI stripped.
- `tests/conftest.py` refuses any database whose name does not end in `_test`;
  the 1,198 fixture orgs a bare `pytest` had written to production were purged.

## 0.11.0 — 2026-08-11

### Phase 16 · Execution agents
- Agents that **run** scanners, not just import them: enrolment, capability
  declaration, target policy, leased dispatch, durable output streaming and
  results that land in the phase-15 ingestion core.
- Trust model inverted relative to the tools this borrows from: the server
  sends `{tool, target, profile, params}` and never a command line; a declared
  tool is not an authorised tool; a target is authorised at queue time **and**
  again against the claiming agent's own policy; reserved ranges (loopback,
  link-local, `169.254.169.254`) need an exact literal allow; names are never
  resolved to match a network rule.
- Separate credential type (`veyrsagent_…`, `X-Agent-Token`). An agent is not a
  principal: it reaches `/agents/self/*` and nothing else.
- Reference runner in `integrations/veyrs-agent/` — one standard-library file,
  `shell=False`, per-tool argv builders with clamped knobs, and a local
  allowlist so a compromised server still cannot redirect it.
- New `agent` permission resource (`read` / `write` / `admin`); the catalogue
  moves 108 → 112.

### Phase 17 · ITSM inbound
- Signed webhook (`hmac-sha256` over `timestamp.body`, 300s replay window) so
  ServiceNow/Jira push status back instead of being polled.
- Advisory by default: an inbound status updates the link and imports comments
  but moves nothing. State changes need an explicit per-connector
  `inbound_transitions` map, and still go through the ticket state machine.
- Unknown org, unknown connector and inbound-disabled all answer the same 404 —
  the endpoint is not a tenant enumeration oracle.

### Fixed
- **A clean scan could not be expressed.** Every parser rejected an empty
  result as a format mismatch, so a scan that found nothing — the only signal
  the platform gets that something was remediated — was reported as a parse
  error. Nuclei, Dependabot and Prowler now treat an empty record set as a
  clean run, and `ImportOptions.allow_empty` accepts a zero-byte payload from
  an agent (off for human uploads, where it is a mistake).
- **The schema reconciler could not add a JSONB column.** `sync-schema`
  reported every new NOT NULL JSONB column on an existing table as needing a
  manual migration, because `default=dict` is a callable that SQLAlchemy wraps.
  It now unwraps `dict`/`list` — and only those two, by identity — so the case
  the guard actually exists for (`lambda: now()`) is still refused.

**4,983 tests pass.**

## 0.10.0 — 2026-08-11

### Phase 15 · Unified ingestion core
Written up retroactively: the phase shipped in commit `785e024` without a
changelog entry, and a gap between 0.9.0 and 0.11.0 would read as a lost
release rather than a missed note.

- Engagement → ScanTest hierarchy with a sighting table, so reimport closes
  only what the test that ran had previously reported.
- **Fixed a production defect**: `_close_missing()` scoped closure to
  `Finding.scanner` across the whole organisation, so a three-host Nessus
  export marked the entire estate's Nessus findings remediated.
- Configurable deduplication (4 algorithms, per-scanner registry). `legacy`
  reproduces the historical key byte-for-byte and stays the default for
  nessus/qualys/greenbone/csv/json, so no existing finding re-keys.
- Endpoint model with the web dimension (method/request/response/params) on the
  finding-endpoint link rather than as a second class of finding.
- RiskAcceptance with approver, expiry and reactivation.
- Parsers 5 → 20: SARIF, Trivy, Grype, Semgrep, Bandit, Gitleaks, Checkov,
  Nuclei, ZAP, npm audit, pip-audit, Dependabot, Prowler.
- `veyrs sync-schema`: an additive reconciler, because `create_all()` creates
  missing tables and silently ignores missing columns. There is no Alembic.

**4,913 tests pass.**

## 0.9.0 — 2026-08-10

First feature-complete build. All ten phases implemented. **4,778 tests pass.**

### Phase 1–2 · Core platform
- CVSS engine: v2, v3.0, v3.1, v4.0 from the published algorithms. Validated
  against **4,382 official vectors** (729 v2 + 2,592 v3 + 1,058 v4).
- Multi-tenancy in two layers: application filters plus PostgreSQL Row Level
  Security on 45 tables.
- RBAC: 108 permissions, 10 built-in roles, validated at import time.
- Argon2id passwords, rotating refresh tokens with reuse detection, API keys,
  three append-only audit logs, structured logging, Prometheus metrics.

### Phase 3 · Intelligence, assets, risk
- Idempotent, watermarked ingestion of NVD, EPSS (with history) and CISA KEV.
- CVE → product → version → asset correlation with CPE-compliant version
  comparison.
- Vulnerability/finding split, 15-state lifecycle, regression reopening.
- Risk engine: four sub-scores, configurable profiles, KEV floors, age penalty,
  compensating-control credit, stored factor-by-factor explanation.
- Declarative assignment rules, SLA policies, escalation ladders.

### Phase 4 · ITSM
- Ticketing with per-type ITIL state graphs; change tickets require approval.
- Workflow engine with an **allow-listed action registry** — no `eval`, no
  tenant-supplied code.
- Notifications in five languages; escalations cannot be muted.

### Phase 5 · Documents, threat intel, knowledge, search
- Extraction from PDF, DOCX, HTML, XML, CSV, JSON with XXE hardening.
- Deterministic entity extraction: CVE, CWE, product, affected and fixed
  versions, CVSS vectors, severity.
- Threat feeds ranked by relevance to your inventory, weighted by source trust.
- Versioned knowledge base; permission-aware search with an optional vector
  layer that degrades to lexical.

### Phase 6 · AI
- Provider abstraction: OpenAI-compatible, Anthropic, Gemini, Ollama, plus a
  deterministic backend that answers from VEYRS data when no model is reachable.
- Gateway enforcing capability→permission mapping, per-provider-class data
  classification ceilings, budget caps, degrade-not-fail, output scanning, and
  an audit row for allowed, degraded **and blocked** calls.
- Guardrails: secret, PII and prompt-injection detection. Luhn-gated card
  redaction so CVE identifiers survive.
- Natural-language search against a closed, published grammar.
- `security/secrets.py`: Fernet envelope encryption for the `*_enc` columns that
  earlier phases declared but nothing wrote.

### Phase 7 · Compliance
- NIST CSF 2.0, CIS Controls v8, ISO/IEC 27001:2022 Annex A, ISO/IEC 27002:2022,
  plus custom frameworks — shipped as identifiers and titles only, with the
  copyright position stated and a disclaimer that cannot be turned off.
- 12 automated signals that report their own derivation. A passing signal reaches
  `partial`, never `implemented`.
- Evidence, control↔object links, frozen assessment snapshots, auto-raised gaps.

### Phase 8 · Integrations
- Importers: Nessus, Qualys, Greenbone/OpenVAS, CSV, JSON. Unidentifiable assets
  are rejected with a reason; absent findings are stale candidates, not closures.
- ITSM connectors: ServiceNow, Jira, webhook. Idempotent push; pull cannot close
  a VEYRS finding.

### Phase 9 · Analytics and reporting
- Executive and technical dashboards, MTTR, SLA attainment, trends, top
  products/assets/teams. Every ratio ships with its denominator; every average
  with its sample size and a reliability flag.
- 8 reports × 4 formats (JSON, CSV, XLSX, PDF) with mandatory provenance.

### Phase 10 · Hardening and deployment
- Two-tier rate limiting, hardened systemd units, nginx vhost, backup/restore
  with checksums and a manifest.
- Live at https://veyrs-docs.example.com.

### Defects found and fixed during development

Each was found by a test or by the deployment, not by reading code:

- CVSS v4 banker's rounding vs FIRST's half-up — 43 of 1,058 vectors wrong.
- `IN (uuid, NULL)` never matches NULL — built-in roles invisible, so every
  login produced **zero permissions**.
- `effective_permissions()` ran before the RLS tenant was bound.
- RLS context lost after `commit()` — handlers saw zero rows in silence.
- Remediated findings could never reopen (checked `closed_at`, which
  `remediated` never sets) — a failed patch vanished from the queue.
- Risk engine crashed on any finding with a CVE attached (`cvss4_version`).
- Rate limiter keyed on `request.state.principal`, which middleware never sees.
- Transient `AiPolicy` returned `None` for every defaulted column, so the prompt
  size guard raised instead of enforcing.
- Ten list endpoints built `Page(page=, size=)` — fields the schema does not
  declare — returning 500 on **every** call.
- PostgreSQL cluster was `SQL_ASCII`; recreated as UTF8.

### Known gaps

- Frontend (Next.js) not built. The API is the interface.
- MFA enrollable but not enforced. SAML prepared, not implemented.
- MISP/OpenCTI modelled as source kinds; pull adapters not implemented.
- No external penetration test. No DR rehearsal. Single-node deployment.
