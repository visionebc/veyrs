---
title: IP blocking
purpose: Describe how a person blocks and unblocks IP addresses and sites on FortiGate, OPNsense and Cloudflare from VEYRS, as the source or as the destination of the traffic, how the WAF rules of a Cloudflare domain are read and written, and what has to be prepared on each device.
scope: The optional module `ip_blocking` (feature package backend/veyrs/features/ip_blocking, API tag "ip blocking" under /ip-blocking, one job, console module ip_blocking.js and ip_blocking.css). The automatic responses of Sentinel are a separate mechanism, described in Sentinel's own documents.
version: 0.117.1
verified: 2026-12-23
status: Verified
sources: [backend/veyrs/features/ip_blocking/__init__.py, backend/veyrs/features/ip_blocking/models.py, backend/veyrs/features/ip_blocking/places.py, backend/veyrs/features/ip_blocking/service.py, backend/veyrs/features/ip_blocking/api.py, frontend/console/modules/ip_blocking.js, frontend/console/modules/ip_blocking.css, tests/test_mod_ip_blocking.py]
related: [functional/modules.md, functional/README.md, security/authorization.md]
---

# IP blocking

The `ip_blocking` module (name "IP blocking", domain "Network Security", **off
by default**) lets one role see the addresses that are blocked, block one and
unblock one. A person decides every block. It has its own menu group, *Network
security*, with one page for source addresses and one for destinations, and depends on no other module: not on Sentinel, not on the event
platform and not on an AI provider.

## Who

| Permission | Held by | Allows |
|---|---|---|
| `ipblock:read` | `ip-blocker`, `org-admin` | see the blocks, the WAF rules, where each one is in force, and what a FortiGate quarantines by itself |
| `ipblock:write` | `ip-blocker`, `org-admin` | add, edit, deactivate and remove |
| `ipblock:admin` | `org-admin` | the connections, whether each one allows changes, the never-block list, and writing WAF rules |

No other built-in role holds any of them, and the menu entry is only drawn for
people who have `ipblock:read`. Whoever blocks does not decide what may never be
blocked: that is `ipblock:admin`. Somebody whose only role is *IP Blocker* opens
the console on this page.

## Where, and in which direction

| | As source | As destination |
|---|---|---|
| **FortiGate** | an IP address: the FortiOS quarantine. Works at once, changes no configuration, and the FortiGate lifts it at the expiry even if VEYRS is down | an IP address: a member of the address group `VEYRS-blocked-destinations`, which a deny policy uses. VEYRS removes it at the expiry |
| **OPNsense** | an IP address: a member of the alias `VEYRS_blocked_sources`, which a block rule uses. VEYRS removes it at the expiry | an IP address: the same, with the alias `VEYRS_blocked_destinations` |
| **Cloudflare WAF** (one domain, any plan) | an IP address: one custom WAF rule per zone, which stops matching each entry at its expiry | a **site**, by name, in the same rule |
| **Cloudflare Firewall policies** (the whole account, paid) | an IPv4 address: one policy per name of the entries. VEYRS removes it at the expiry | an IPv4 address: the same |

**Only what is connected is offered.** A device that is not connected does not appear in the
form that adds an entry; one connected with *Queries only* appears, and cannot be chosen.
While nothing is connected the list can still be kept.

When both can be blocked, *Block destination IP* asks which of the two is meant:

- **A site, at Cloudflare.** Nobody enters `blog.example.com` from outside; the
  other sites stay open. Cloudflare knows the visitor's address and the name of
  the site, never the address of the server, so it cannot block an IP address as
  a destination.
- **An IP address, at the firewall.** Nothing that passes through the FortiGate,
  the OPNsense or the Cloudflare network firewall reaches it. Behind port forwarding or a virtual IP, a firewall may
  compare the internal address instead of the public one, and private addresses
  are refused here: use a site for a server that is published through Cloudflare.

A site is one exact name: the ones under it are not included. VEYRS blocks it in
the connected zone it belongs to, and asks public DNS (`cloudflare-dns.com`,
without the token) whether the name goes through Cloudflare. If its record is
*DNS only*, or does not exist, the console says *Not blocked* and why.

## Prepare the devices

*Settings › Policies & automation › IP blocking* connects them. **One is enough**:
a FortiGate, an OPNsense, a Cloudflare zone or the firewall policies of a Cloudflare account, or any of them together. Each token is
sealed in the database like every other connector's, and is never returned.

**FortiGate.** A REST API administrator with a token, limited by *trusted hosts*
to VEYRS. Its profile needs to read and write the user/device monitor (the
quarantine) and firewall addresses, and to read firewall policies.

For destinations, create this once (the page shows it ready to copy), and move
the policy above the ones that allow traffic:

```
config firewall addrgrp
    edit "VEYRS-blocked-destinations"
        set member "none"
    next
end
config firewall policy
    edit 0
        set name "VEYRS blocked destinations"
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "VEYRS-blocked-destinations"
        set schedule "always"
        set service "ALL"
        set action deny
        set logtraffic all
    next
end
```

IPv6 destinations need the same group in `config firewall addrgrp6`, set as
`dstaddr6` of the policy. VEYRS never creates the group or the policy; it only
changes the members it added itself. The page says when the group or the policy
is missing, and how many allow policies are evaluated before it.

**OPNsense.** Create this once:

1. *Firewall › Aliases*: two empty aliases of type *Host(s)*,
   `VEYRS_blocked_sources` and `VEYRS_blocked_destinations`.
2. *Firewall › Rules*, floating and above the others: two rules with action
   *Block*, *Quick* on and direction *in*, one with the first alias as its source
   and one with the second as its destination. For IPv6 as well, set the TCP/IP
   version to *IPv4+IPv6*.
3. *System › Access*: a user with only the privileges *Diagnostics: PF Table IP
   addresses* and *Diagnostics: Firewall statistics*, and an API key for it. The
   console asks for the key and its secret.

VEYRS never creates the aliases or the rules. It reads the rules that are loaded,
and says so when none uses the alias. A new block does not cut a connection that is
already open: it goes on until it closes.

**Cloudflare WAF, one domain.** A token limited to the zone, with *Zone Read* and *Zone
WAF Write*. The lists use one rule (`ref` `veyrs_ip_blocking`) and touch no other: the
Free plan has only five. The rule holds about 200 IPv4 addresses, fewer with sites.

**Cloudflare Firewall policies.** The section *Firewall policies* of the Cloudflare
dashboard (Network Firewall, before Magic Firewall) comes with Magic Transit or
Cloudflare WAN. Its policies belong to the account and look at packets, so there is
**no domain**: the connection asks for the *Account ID*. The token needs *Magic
Firewall Write*. VEYRS makes one policy per direction and name (`ref` `veyrs_ip_…`,
shown as `VEYRS: <name>`), puts it first, and touches no other. *Extra condition* is
added to each of them: with `cf.colo.name ne "test"`, a policy reads

```
(cf.colo.name ne "test" and ip.dst in {203.0.113.23/32})
```

It accepts comparisons with `eq` or `ne` joined with `and`; `or` and brackets are
refused, because they could make the policy match everybody. Cloudflare applies these
policies to IPv4 only. An account without Network Firewall answers the check like one
that has no policy yet; the first block says whether it may be used.

For the *Activity* column the token also needs *Analytics Read* (domain) or *Account
Analytics Read* (account). Without it everything else works the same.

### Queries only, or queries and changes

Each connection has an *Access*. With **Queries only** VEYRS reads the device and never
sends it a change, and a token that can only read is enough. Its entries cannot be
sent there: they wait as *Not in force*, and go into force when changes are allowed.
Limiting a connection that already holds blocks leaves them on the device.

### Check now

*Check now* reads the device and shows the outcome: whether it succeeded or what went
wrong, what it can block, whether the activity can be read and, for Cloudflare, every
rule that is there with its ID, state, activity and expression. It writes nothing, so it
cannot say whether the token may write. Each check is in the log.

### What is in the menu

*Block source IP* and *Block destination IP* are in the menu while a FortiGate or an OPNsense is
connected, or a Cloudflare that allows changes. A Cloudflare for queries only takes no block, so
it only adds its own page. The addresses of the lists (`#/ip_blocking`) work in any case.

## What happens to a block

1. The API checks it and writes it to the database. No device is contacted.
2. The `ip_blocking.apply` job (every 60 seconds) applies it and **reads the
   device back**. Only then does the console say *Blocked*. An answer of "OK"
   that the device does not confirm is shown as *Not blocked*, with the reason.
3. Every five minutes it reads each device again: a block that a restart or a
   failover lost is put back, and one that failed is tried again.
4. Unblocking works the same way. A block stays in the list as *Unblocking*
   until the device no longer has it.

An address that no connection can enforce yet is kept and shows *Not in force*:
for example a destination address while no firewall is connected. The first connection
that can enforce it takes it up by itself, unless that connection refuses the
address (see below). Its end does not wait for that.

*Update* at the top of each page does steps 2 and 3 at once and refreshes the
list, for anybody with `ipblock:read`. It connects nothing: it uses the
connections in the settings, and skips a device read less than ten seconds ago.
It and the job take turns on a device.

A block lasts from one hour to thirty days, until a *Custom date* (any one in the
future, in the local time of the browser), or has *No end* and stays until
somebody removes it. *No end* has to be chosen. Adding an address again extends
it and never shortens it; *Edit* sets any other end, and the
device takes it even if it held the address for longer. A longer ban that somebody else set on the
FortiGate is left alone.

Addresses that the FortiGate, one of its administrators or another tool
quarantined are listed apart, as of the last read, and can be unblocked too.

## The fields of an entry

| Field | |
|---|---|
| *Name* | what it is about. In Cloudflare Firewall policies, the entries with the same name and direction are one policy |
| *Requested by* | who asked for it. Who adds it, and when, is recorded apart by VEYRS |
| *Reason*, *For* | why, and until when |
| *Expression preview* | what Cloudflare gets, written by the server with the code that sends it, and how many of the 4,000 characters it takes. It includes what the rule already holds |

An entry that would take the expression over **4,000 characters** is refused and not
saved. The same address cannot be in the list twice under two names.

## The list

*Block source IP* and *Block destination IP* are the same page.

| Action | What it does |
|---|---|
| *Add IPs* | up to 100, one per line, with one reason, one duration and the devices. The ones that are refused stay in the dialog, with why |
| *Edit* | the name, who asked for it, the reason and the end. The row shows who edited it last; the log has every change |
| *Deactivate*, *Activate* | one, or the selected ones. An inactive entry stays in the list and no device refuses its traffic. In Cloudflare Firewall policies, a policy with every entry inactive stays there, switched off. The end keeps counting |
| *Remove* | one address, or the selected ones, with a reason |
| *Update* | see above |
| *Export* | see below |

Each row shows its ID and, at Cloudflare, the ID of the rule that holds it; its name and
reason; whether it is active; where it is in force; who asked for it, who added it and
when; and until when. *Activity (24 h)* is what Cloudflare stopped in the last 24 hours, as of
the last read: requests of that address or site in a domain, packets of the whole policy
in Firewall policies. It is a small chart, one bar per hour; a click opens it larger, with the
value of each hour also as a table. A dash means that it is not known, not that it is zero. *Removed or expired* keeps the rest, with who removed each one, when
and why. The search looks in the address, the name, the reason, who asked for it and who added it.

## The WAF rules of a domain

*Network security › Cloudflare WAF* is in the menu while a Cloudflare domain is connected. It
has the custom rules of each one, in the order in which Cloudflare evaluates them, whoever made
them: order, name, conditions, action, state and *Activity (24 h)*. The name opens the rule, with
its ID. The conditions are the expression in words, the first five and the rest folded; one that
cannot be put in words is shown as it is. The column *Actions* is only there for a connection
that allows changes. They are the ones of
the last read, at most five minutes ago; *Update* reads them now.

With a connection that allows *Queries and changes*, whoever has `ipblock:admin` can:

- *Add rule*: a name, the conditions, and an action (block, managed challenge, JavaScript
  challenge or interactive challenge). *Form* builds the conditions from a field, an operator
  and a value; *Expression* takes the rule language of Cloudflare, and is the only way for what
  the form cannot hold. The rule goes last, so an
  earlier *skip* rule may let a request through before it.
- *Edit*, *Deactivate*, *Activate* and *Remove*, only for the rules made there (`ref`
  `veyrs_waf_…`). The one of the lists is changed from the lists, and the ones made anywhere
  else, at Cloudflare.

A rule is written at once, without the job, and read back; what Cloudflare refuses is shown in
its own words. VEYRS keeps no copy: Cloudflare is the only place where the rules are.
**The never-block list does not apply to these rules**, which is why `ipblock:write` is not
enough: an expression that is too wide stops everybody, also the people who use VEYRS if it is
published in that domain. In that case, deactivate the rule in the Cloudflare dashboard.

| Request | Permission | |
|---|---|---|
| `GET /ip-blocking/waf` | `ipblock:read` | the rules of each domain, as of the last read; with `kind=cf_network`, the policies of each account |
| `POST /ip-blocking/waf/{point_id}/rules` | `ipblock:admin` | add one |
| `PUT`, `DELETE /ip-blocking/waf/{point_id}/rules/{rule_id}` | `ipblock:admin` | change or delete one made in VEYRS |

## The firewall policies of an account

*Network security › Cloudflare Firewall* is the same page for a connected account: every
policy, whoever made it, and is in the menu while an account is connected. It is only for
reading: VEYRS makes its own policies from the lists, and the others are changed at Cloudflare.

Both pages have a filter under each column title (0.120.0): text for the name and for the
condition, a list for the action, the state and the activity. They act while you type and
combine; the line under the table says how many rules are left.

## The log

*Settings › Policies & automation › IP blocking* has the log of everything done: the date,
what happened, the entry or the connection, who asked for it, who did it, and the
details. It covers what people do and what each device did with it. It is a view of the
audit log (`ip_blocking.*`), which keeps the same entries, so the two cannot disagree.
`GET /ip-blocking/log` needs `ipblock:read`.

## Export

*Export* at the top of each page downloads the list as CSV, Excel, Word, JSON or
PDF: every block the search and the state filter select, not only the page on
screen (up to 10,000). In CSV each value has its own column. Every export is in
the audit log.

## What is refused

- an address that is not public, so nobody cuts off the internal network;
- a network: one address at a time; a wildcard, or one page of a site;
- the site of VEYRS itself, and a site outside the connected zones;
- the address the person is connected from;
- the management address of a connected firewall;
- Cloudflare's own networks, once a zone is connected: blocking one cuts every
  visitor who comes through it;
- anything in the never-block list: addresses, networks and sites. A site there also
  protects the ones under it.

## Switching it off, or removing a connection

With the module off no device is contacted. Blocks in a Cloudflare zone and in the
quarantine of a FortiGate still end at their expiry, if they have one; the others
stay on the device until the module is on again. Unblock them first. A connection that still holds blocks cannot be removed
unless it is forced, and then its blocks stay on the device.

Every decision and every change on a device is in the audit log
(`ip_blocking.*`), with who, why, until when and where.
