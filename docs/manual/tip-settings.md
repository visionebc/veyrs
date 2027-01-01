---
title: Threat intelligence settings
purpose: The rules that decide when an indicator counts, how fast it gets old and when it makes an alert.
version: current
status: Verified
---

# Threat intelligence settings

> **Where to find it:** Settings › Policies & automation › Threat intelligence
>
> **Who can use it:** only an *Organization Administrator* can change them.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![The settings of threat intelligence](img/tip-settings.webp)

1. **Minimum active confidence.** Indicators below this number are not used.
2. **Alert from confidence.** From this number on, a sighting makes an alert.
3. **Raise alerts for confident sightings.** Turns these alerts on or off.
4. **Confidence half-life.** After this number of days, the confidence is half. 0 means that it never falls.
5. **Default lifetime.** How many days an indicator is valid, if its source does not say it. 0 means no end.
6. **Save.** Nothing changes before you click it.

## What it is for

Information about attackers gets old quickly. An address can belong to somebody else next month. These rules keep the list fresh, so that your team does not work on old news. Open this page when you get too many alerts, or too few.

## Get fewer alerts

1. Raise **Alert from confidence**, for example from 75 to 85.
2. Click **Save**.
3. Look at [Sightings](tip-sightings.md) after some days. Sightings that are less sure still appear there, but without an alert.

> [!TIP]
> Change one number at a time. Then you know what helped.

## What the other fields mean

| Field | Meaning |
|---|---|
| **Risk score of a sighting at confidence 100** | How many risk points a computer gets when something bad is seen there. See [Entity risk](entity-risk.md) |
| **Campaign counts as active for (days)** | How long an attack series counts as new |
| **Finding priority points** | Extra points for a [finding](findings.md) that an active campaign uses |
| **Keep sightings (days)** | Older sightings are removed |
| **A domain indicator also matches its sub-domains** | *bad.example.com* counts too, if *example.com* is on the list |

## If something does not look right

| You see | Do this |
|---|---|
| Almost all indicators have **Low confidence** | The minimum is too high, or the half-life is too short |
| There is no alert for a sighting | Its confidence is below **Alert from confidence**, or the box for alerts is empty |
| Files get old too fast | Set the half-life of the file types to 0. A fingerprint of a file does not change its owner |
