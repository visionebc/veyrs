---
title: Sources health
purpose: The list of systems that send events to VEYRS. It shows at once when one of them stops sending.
version: current
status: Verified
---

# Sources health

> **Where to find it:** Security operations › Sources health
>
> **Who can use it:** everybody who can read events. Only administrators add, change or delete a source.
>
> **If you do not see it:** an administrator turns on *Security events* in [Settings › Modules](admin-modules.md).

![The systems that send events](img/event-sources.webp)

1. **Add source.** Tell VEYRS about a new system.
2. **Status.** Shows if the system still sends.
3. **Last event.** When the last event came.
4. **Parse error rate.** How many lines VEYRS cannot read. It must be near zero.
5. **Edit / Delete.** Change or remove a source.
6. **Unknown senders.** Addresses that send events, but no source lists them. VEYRS does not accept these events.

## What it is for

A **source** is a system that sends its events: a firewall, a server or a web shop. If a source is silent, you do not see attacks on it. Look at this screen once a day. It takes one minute.

## Add a source

1. Click **Add source**.
2. Fill in the form.
3. Save it. The source is in the list as *Never seen* until the first event comes.
4. Set the system itself so that it sends its events to VEYRS.

![The form for a new source](img/event-sources-add.webp)

1. **Name.** A name that people understand, for example *Branch office firewall*.
2. **Kind.** The type of the system. Leave it on automatic if you are not sure.
3. **Sender IPs and CIDRs.** The addresses that send. A **CIDR** is a whole network, for example `192.0.2.0/24`.
4. **Expected interval (minutes).** How long the source may be quiet. After that it counts as *Silent*.
5. **Enabled.** Without this tick, VEYRS does not accept events from the source.

## Send the records of a DNS server

The [DNS review](dns_review.md) needs them. Ask the person who runs the DNS server to do this:

1. Switch on the log of the questions. The table says where.
2. Send the log to VEYRS as **syslog**. Most products can do this. For a file, a small program such as *rsyslog* or *Fluent Bit* sends it.
3. Add a source here with the address of the DNS server, and choose the **Kind** of the table.

| Product | Switch this on | Kind |
|---|---|---|
| **BIND** | `rndc querylog on` | `dns` |
| **Unbound** (also OPNsense and pfSense) | `log-queries: yes`, `log-replies: yes` and `log-local-actions: yes` | `dns` |
| **dnsmasq** and **Pi-hole** | `log-queries` (Pi-hole does it already) | `dns` |
| **AdGuard Home** | The query log, in its general settings. Send the file `querylog.json` | `dns` |
| **Windows DNS server** | **Debug Logging** in the properties of the server, with *Details* off | `dns` |
| **Windows DNS server**, events | The analytical log *DNSServer*, sent with Winlogbeat or NXLog | `windows` |
| **FortiGate** | The DNS filter in the policy, with *Log all DNS queries and responses* | `fortigate` |
| **FortiADC** | The DNS log of the global load balancing | `fortiadc` |

> [!WARNING]
> These records show what people do on the Internet. Tell the person who is responsible for data protection before you collect them.

## Check that VEYRS can read a line

![Test one line before you add a source](img/event-sources-test.webp)

1. **Sample.** Paste one or more lines of the system.
2. **Kind.** Leave *Auto-detect* or choose the type.
3. **Or parse as a source.** Use the settings of a source that exists.
4. **Test parse.** Starts the test. VEYRS does not store anything.
5. **Result.** *Parsed* means that VEYRS understands the line. *Error* gives the reason.

## What the states mean

| Status | Meaning |
|---|---|
| **Healthy** | The source sends and VEYRS can read it |
| **Degraded** | Events come, but VEYRS cannot read many of them, or it lost some |
| **Silent** | Nothing came for longer than expected |
| **Never seen** | No event came yet |
| **Disabled** | Somebody switched the source off |

> [!WARNING]
> **Delete** stops new events from that source. The events that are already stored stay.

## If something does not look right

| You see | Do this |
|---|---|
| A source is *Silent* | Ask the owner if the system is on. Then check that it still sends to VEYRS |
| A source is always *Silent* at night | It is a quiet system. Click **Edit** and make **Expected interval** longer |
| *Degraded* | Copy one line of that system and use **Test parse** |
| An address in **Unknown senders** is yours | Click **Edit** on the right source and add the address |
