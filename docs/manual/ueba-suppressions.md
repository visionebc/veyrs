---
title: Known-good behaviour
purpose: The list of unusual things that your company allows. They add no risk.
version: current
status: Verified
---

# Known-good behaviour

> **Where to find it:** Security operations › Behaviour analytics › Known-good behaviour
>
> **Who can use it:** *Security Manager* and *SOC Analyst* can read. *Detection Engineer* can add and remove.
>
> **If you do not see it:** an administrator turns on *User and entity behaviour analytics* in [Settings › Modules](admin-modules.md).

![The list of allowed behaviour](img/ueba-suppressions.webp)

1. **Add suppression.** Allow something new.
2. **Entity.** For whom it counts. A star means "any text", for example `svc_*`.
3. **Detector.** Which kind of unusual behaviour is allowed.
4. **Reason.** Why somebody allowed it.
5. **Expires.** The last day. After it, VEYRS warns again.

## What it is for

Some things are unusual but right. A backup runs at night, and a colleague works in another country for a month. Write it here, so that the team does not check it each time. Read this list every few months and remove what is not true any more.

## Allow something

The easy way is **Known good** next to an [anomaly](ueba-anomalies.md). To do it before it happens:

1. Click **Add suppression**.
2. Choose the **Entity type**, for example a user.
3. Write the name in **Entity name or pattern**.
4. Choose the **Detector**. Choose only the one that you need.
5. Write one country or one computer in **Value**, if you know it. This keeps the hole small.
6. Choose a day in **Expires**.
7. Write the **Reason** and click **Add**.

> [!WARNING]
> Each line is a blind spot. If an attacker does the same thing, VEYRS adds no risk. Allow as little as possible, and always set an end.

## Stop allowing it

1. Find the line.
2. Click **Remove**. It is gone at once, without a question.

From now on, VEYRS warns again about this behaviour.

## What the columns mean

| Column | Meaning |
|---|---|
| **Value** | Only this country or this computer is allowed. Empty means all |
| **Hits** | How often it was used. 0 after a long time means that you can remove it |

## If something does not look right

| You see | Do this |
|---|---|
| A warning still comes | The name, the detector or the value is different. Compare them with the anomaly |
| A warning came back after some weeks | **Expires** has passed. Add it again if it is still right |
