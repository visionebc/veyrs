---
title: DNS and connections review
purpose: Describe the DNS review module - which logs it reads, how a finding is made and scored, what keeps it quiet, the address lists, the own list, privacy, and its limits.
scope: The optional module `dns_review` (feature package backend/veyrs/features/dns_review, API tag "dns review" under /dns-review, jobs dns_review.review and dns_review.lists, console dns_review.js). Depends on `events`; uses `tip`, `detection` and `cases` when they are on.
version: 0.130.0
verified: 2026-12-30
status: Verified
sources: [backend/veyrs/features/dns_review/__init__.py, backend/veyrs/features/dns_review/engine.py, backend/veyrs/features/dns_review/catalogue.py, backend/veyrs/features/dns_review/lists.py, backend/veyrs/features/dns_review/service.py, backend/veyrs/features/dns_review/jobs.py, backend/veyrs/features/dns_review/api.py, backend/veyrs/features/dns_review/models.py, backend/veyrs/features/events/parsers/dns.py, frontend/console/modules/dns_review.js, tests/test_mod_dns_review_engine.py, tests/test_mod_dns_review.py, tests/test_mod_events_parsers.py]
related: [functional/security-events.md, functional/threat-intelligence-platform.md, functional/detection.md, functional/cases.md]
---

# DNS and connections review

The `dns_review` module ("DNS and connections review", domain "Security
Operations", **off by default**, depends on `events`) reads what the event
store already holds and says, per device, which names and addresses deserve a
look and why. It copies no event. Switched off, its two jobs stop and the API
answers 404; findings, the own list and the address lists stay.

## What it reads

* **DNS questions**: every event with `dns.question.name`. The source kind
  `dns` reads BIND, Unbound, dnsmasq / Pi-hole, the Windows DNS debug log and
  AdGuard Home; `fortigate`, `fortiadc`, `suricata`, `zeek` and `windows` bring
  theirs ([security events](security-events.md#4-parsers)).
* **Connections and sign-ins**: every other event with a source address and a
  destination, or with category `authentication`.

A question and its answer are often two lines; they are counted once. A line
without a client (dnsmasq answers, a server asking the next one) only
completes what is known about the name.

## How a finding is made

The job `dns_review.review` runs every 5 minutes and reviews an organization
once an hour, or when somebody asked for it (`POST /dns-review/review`). It
reads the current UTC day again as a whole, and the first run of a day also
finishes the day before. A finding is one device and one subject on one day.
Its score is the sum of its reasons, 0 to 100: **high** from 70, **medium**
from 40, **low** from 20, below that `info`.

| Reason | Points | When |
|---|---|---|
| On a threat list | 80 | the name, a domain above it, or the address is an active indicator of the `tip` module (60 for an incoming connection) |
| The server or firewall itself calls it dangerous | 70 | AdGuard "malware or phishing", FortiGate botnet verdict |
| Never allowed | 70 | the organization's own list |
| Tor, mining pool | 60 | catalogue of services |
| Proxy, tunnel service | 45 | catalogue |
| VPN, remote control | 40 | catalogue |
| Encrypted DNS outside the company | 25 for the name, 45 for a connection to a known resolver on port 443 or 853 | catalogue |
| DNS server on the Internet asked directly | 40 | port 53 to a public address, by a device that is not a DNS server itself |
| Dynamic DNS name | 20 | catalogue |
| Hidden tunnel | 45 to 70, and 20 for free-text questions | at least 100 different names below one domain, long and random, or mostly TXT / NULL |
| Names made by a machine | 40 to 70, and 15 when most do not exist | at least 5 odd domains that stand out among what the device asks |
| Many names that do not exist | 40 | at least 100 failures in 50 domains, 30 % of all questions |
| Very regular | 20 | the same interval, day and night, to a domain that few devices use |
| New domain | 20 | nobody in the organization asked for it before; only after 7 days of learning, and only next to another reason |
| Tor exit | 70 | the address list |
| VPN provider's address / VPN port | 20 / 25 | the address list; ports 1194 and 51820 |
| Marked country | 40 (25 when only the answer leads there, 20 incoming) | the organization's own countries |
| Successful sign-in from Tor, a VPN or a marked country | 50 more | category `authentication` |

What takes points away is a reason too, so the numbers always add up:

| Reason | Points |
|---|---|
| Every attempt was blocked | half of what is a matter of company policy, a quarter of the rest |
| Asked once or twice, for a VPN, proxy, remote control or tunnel service | -15 |
| 30 % of the devices (at least 5) do the same | up to -20 |
| 30 % of the devices ask for a name on a threat list | -20: it stays medium, because a real wave also touches many devices |

**What the guesses skip.** Shape and rhythm say nothing about a CDN, a cloud,
an antivirus lookup, the telemetry of an operating system or a name inside the
company (`ORDINARY` and `PRIVATE_SUFFIXES` in `catalogue.py`), nor about a
service that a fifth of the devices use. A threat list and the own list do not
skip them.

A finding of medium or more adds one observation to the
[entity risk](security-events.md) of the device, once per device, subject and
day. It never opens an alert by itself.

## What a person does with it

| Button | Effect |
|---|---|
| It is fine | an entry in the own list, for this device or for all, with a reason and an optional end; the finding leaves the page at once, and comes back when the entry is removed or ends |
| Show the events | the last 20 events behind it, and the VQL search that found them |
| Open an alert | an alert of the [detection](detection.md) module with those events as evidence |
| Open a case | a case of the [cases](cases.md) module |
| Create the detection | a **draft** rule for all devices; it does nothing before somebody tests and deploys it |

`POST /dns-review/review-file` judges one uploaded log (50 MB, 300,000 lines)
in memory and stores nothing.

## The address lists

They belong to the installation (`ip_lists`, `ip_ranges`), and only a platform
administrator changes them. The job `dns_review.lists` downloads each one when
it is due, through the outbound proxy and the address check of every other
feed. A download that fails, or a file without one usable range, changes
nothing: the last copy stays. The same file can be uploaded by hand.

| List | Source | Licence | Every |
|---|---|---|---|
| `country` | statistics of the five registries (NRO) | published for anybody to use | 7 days |
| `tor` | bulk exit list of the Tor Project | published for this use | 1 day |
| `vpn`, `hosting` | X4BNet `lists_vpn`, IPv4 | MIT | 2 and 7 days |

**The country is where an address is registered. It is no proof of where the
computer is.** The page says so next to every such finding. No country is
marked by default.

## Privacy

DNS shows what people do. The module has a resource of its own, `dnsreview`:
`read` and `write` are held by the role *DNS Reviewer* and by the organization
administrator, `admin` (marked countries, own DNS servers) only by the latter.
Team-scoped principals are refused. Who looked at which device is written to
the audit log (`dns_review.look`, once an hour per person and device), and so
is every search, file review and decision. Findings are deleted together with
the events (`retention_days` of the events module). All organization tables
carry row level security.

> [!WARNING]
> Who holds `event:read` can still search the raw DNS events. Give that
> permission with the same care.

## Limits

* The whole day is read again each hour: 143,000 questions of 50 devices take
  about 6 seconds and 240 MB. Above one million questions a day the oldest
  hours are left out, and the page says so.
* The registered part of a name is a rule of thumb (`co.uk`, `com.mx`), not the
  Public Suffix List.
* About 2 % of the names people really use look made by a machine; that is why
  one alone is never a finding.
* Behind address translation or a forwarding DNS server, all questions belong
  to one device. Collect the log of the server that the devices ask.
* A program with its own encrypted DNS on an unknown server is seen only by its
  connection, and only if that address is on a list.
* No autonomous system numbers, and no list of newly registered domains.
