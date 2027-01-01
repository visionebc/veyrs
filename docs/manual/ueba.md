---
title: Behaviour analytics
purpose: The list of people and computers, with a number that shows who behaves differently from normal.
version: current
status: Verified
---

# Behaviour analytics

> **Where to find it:** Security operations › Behaviour analytics › Entities
>
> **Who can use it:** *Security Manager* and *SOC Analyst* can read. *Detection Engineer* can also change things.
>
> **If you do not see it:** an administrator turns on *User and entity behaviour analytics* in [Settings › Modules](admin-modules.md).

![People and computers with their risk](img/ueba.webp)

1. **The numbers.** How many people and computers VEYRS knows, and how many unusual things happened in 7 days.
2. **The filters.** Type, order and words. Click **Apply** after a change.
3. **A name.** Click it to open [Behaviour of one entity](ueba-entity.md).
4. **Risk.** From 0 to 100. A high number means a lot of unusual behaviour in the last 7 days.
5. **Baseline.** Shows if VEYRS already knows what is normal for this one.

## What it is for

A thief with a real password makes no classic alarm, because the password is right. But the thief behaves differently: another hour, another country, another computer. VEYRS learns what is normal for each one, and shows you what is not. Look here each day, and start with the highest **Risk**.

> [!TIP]
> An **entity** is anything that acts: a person, a computer, an application, a network device or a technical account.

## Check the highest risk

1. Open **Security operations › Behaviour analytics › Entities**.
2. Find the line with the highest **Risk**.
3. Click the name.
4. Read the list **Anomalies** on its page. It says what was different.
5. Ask the person, or the owner of the computer, if this was planned.
6. Decide on that page: [dismiss it, or mark it as known good](ueba-entity.md).

## How the risk is made

Each unusual thing has a score. The risk is the sum of the open ones of the last 7 days, and never more than 100. When you dismiss one, the risk falls at the next calculation.

## What the words mean

| You see | Meaning |
|---|---|
| **Baselined** | VEYRS has seen enough and knows what is normal |
| **Insufficient baseline** | There is not enough history yet. Do not trust a low risk |
| **Statistical anomaly** | It is different from normal. Often harmless |
| **Suspicious** | It is very different from normal. Look at it |
| **Confirmed malicious** | It is unusual, and another source also says that it is bad. Act now |

## If something does not look right

| You see | Do this |
|---|---|
| **No entities yet** | No records have arrived, or VEYRS has not calculated yet. Check [Event sources](event-sources.md) |
| Everything has **Insufficient baseline** | Wait. VEYRS needs about three weeks of records |
| Many people have a high risk on the same day | Perhaps something changed for everybody, for example a new office. Mark it as [known good](ueba-suppressions.md) |
