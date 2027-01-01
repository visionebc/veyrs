---
title: Detection settings
purpose: The common settings for all detection rules. When equal alarms become one, and when VEYRS switches off a bad rule.
version: current
status: Verified
---

# Detection settings

> **Where to find it:** Settings › Policies & automation › Detection
>
> **Who can use it:** only administrators can change these settings.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![The settings for all rules](img/detection-config.webp)

1. **Dedupe window (seconds).** Equal alarms in this time become one alert with a higher count. 3600 is one hour.
2. **Timeouts in a row before a rule is switched off.** Protects the system from slow rules.
3. **How late an event may arrive (seconds).** Rules still look at events that come late. 86400 is one day.
4. **Raise a risk notable….** Makes an alert when the points of an entity go over the limit.
5. **Severity of a risk notable.** How serious that alert is.

## What it is for

The settings are good for most companies. Change them only when you have a reason. Examples are too many equal alerts, or systems that send their events late.

## Get fewer equal alerts

1. Open **Settings › Policies & automation › Detection**.
2. Write a higher number in **Dedupe window (seconds)**. For example, 7200 is two hours.
3. Click **Save**. You read **Settings saved.**

> [!NOTE]
> A **risk notable** is an alert about a person or a computer, not about one event. It comes when many small signs together are too much. See [Entity risk](entity-risk.md).

## What the other settings mean

| Setting | Meaning |
|---|---|
| **Rows a regex rule may read per run** | A limit for rules that search with text patterns |
| **Groups one run may report** | How many different results one run can give |
| **Errors in a row before a rule is switched off** | The same as for timeouts, but for errors |
| **Catch-up per run after a pause** | How much old time a rule checks after a break |
| **Keep run records (days)** | How long you can see the runs in [Rule performance](detection-performance.md) and in the rule |
| **Keep rule hits (days)** | How long you can see what a rule found |
| **Keep test results (days)** | How long the older tests stay |
| **Install the starter rules…** | Puts the ready rules in your list, switched off |

## If something does not look right

| You see | Do this |
|---|---|
| You cannot change anything | You are not an administrator |
| Good rules are switched off often | Look at [Rule performance](detection-performance.md) first. Do not only raise the number |
| Two attacks became one alert | The time in **Dedupe window** is too long. Make it shorter |
