---
title: Security events
purpose: The rules for events. Which networks you trust, how long VEYRS keeps events, and when planned work must not raise an alarm.
version: current
status: Verified
---

# Security events

> **Where to find it:** Settings › Data intake › Security events
>
> **Who can use it:** everybody who can read events can look. Only administrators can change something.
>
> **If you do not see it:** an administrator turns on *Security events* in [Settings › Modules](admin-modules.md).

![The trusted networks](img/events-config.webp)

1. **The tabs.** Trusted networks, Retention and limits, Maintenance windows.
2. **Add trusted network.** Opens a short form.
3. **CIDR.** The network. A **CIDR** is a group of addresses, for example `198.51.100.240/28`.
4. **Reason.** Why you trust it.
5. **Edit.** Change the line. **Delete** next to it removes it.

## What it is for

Some noise is normal: your own scanner, or servers that restart at night. Tell VEYRS about it here, so that your team sees fewer false alarms. You also choose here how long events stay.

## Trust a network

1. Open the tab **Trusted networks**.
2. Click **Add trusted network**.
3. Write the network in **CIDR** and say why in **Reason**.
4. Save. VEYRS marks new events from this network as trusted. Older events do not change.

> [!NOTE]
> Trust only small networks that you control. An attacker inside a trusted network is harder to see.

## Retention and limits

![How long events stay and how points work](img/events-config-retention.webp)

1. **Retention (days).** How long VEYRS keeps events.
2. **Deduplication window (seconds).** Equal events in this time count as one event.
3. **Silent after (minutes).** When a quiet source becomes *Silent*.
4. **Half-life (hours).** The time in which points lose half of their value.
5. **Thresholds per entity type.** The limits for users, hosts, addresses and so on.

Click **Save settings** at the end.

> [!WARNING]
> If you make **Retention (days)** shorter, VEYRS deletes the older events. You cannot get them back.

## Maintenance windows

![Planned work](img/events-config-maintenance.webp)

1. **Add maintenance window.** Plan work for one time or for every week.
2. **Schedule.** The days, the hour and how long it takes.
3. **Scope.** The devices or networks of this work.
4. **Status.** *Scheduled*, *Active now* or *Disabled*.
5. **Next start.** When it begins again.

VEYRS still stores the events of a window, and you can find them. Normally they do not start rules.

## If something does not look right

| You see | Do this |
|---|---|
| You cannot save | You are not an administrator. Ask one |
| Alerts come during planned work | Check **Scope**. The name must be the same as in the events |
| No alert came, but there was an attack | Look if a window was *Active now*. Make windows short |
| The window starts at the wrong hour | Click **Edit** and check **Timezone** |
