---
title: Rule performance
purpose: Shows how fast the rules are and how much they find. Use it to find rules that are slow, broken or too noisy.
version: current
status: Verified
---

# Rule performance

> **Where to find it:** Security operations › Detection rules › Performance
>
> **Who can use it:** everybody who can read alerts. Only roles such as *Detection Engineer* can change a rule.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![The rules in the last 24 hours](img/detection-performance.webp)

1. **Auto-disabled.** Rules that VEYRS switched off because they failed too often.
2. **Runs.** How often the rule worked in the last 24 hours.
3. **Average ms.** How long one run takes. 1000 ms is one second.
4. **Hits.** How often it found something.
5. **Timeouts in a row.** How often it was too slow, one time after the other.

## What it is for

A slow rule costs time that the other rules need. A noisy rule hides the real alarms. Look at this screen once a week, and after you switch on a new rule.

## Repair a slow rule

1. Open **Security operations › Detection rules** and click **Performance**.
2. Look for a high number in **Average ms** or **Max ms**.
3. Click the line. The **Performance** tab of the rule opens.
4. Open the tab **Logic** and make the search smaller. For example, add the name of the source.
5. Save it as a new version and test it. See [One rule](detection-rule.md).

> [!NOTE]
> As a rule, VEYRS switches a rule off after 3 timeouts or 10 errors in a row. It also makes an alert, so you know it.

## What the columns mean

| Column | Meaning |
|---|---|
| **Max ms** | The slowest run |
| **Rows read** | How many events the rule looked at. A big number makes it slow |
| **Alerts** | How many alerts came from the hits. Several hits can be one alert |
| **Errors** | Runs that did not work |

## If something does not look right

| You see | Do this |
|---|---|
| **Auto-disabled** is not zero | Open the rule, read the error, repair it and click **Switch on** |
| Many hits, few alerts | That is normal. Equal hits become one alert |
| Very many alerts from one rule | Raise its limit or add an exception in [Suppressions and exceptions](detection-tuning.md) |
| A rule has zero runs | It is new, or somebody switched it off |
