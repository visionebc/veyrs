---
title: Behaviour anomalies
purpose: The list of everything unusual that people and computers did. The team decides here what is harmless.
version: current
status: Verified
---

# Behaviour anomalies

> **Where to find it:** Security operations › Behaviour analytics › Anomalies
>
> **Who can use it:** *Security Manager* and *SOC Analyst* can read. *Detection Engineer* can also decide.
>
> **If you do not see it:** an administrator turns on *User and entity behaviour analytics* in [Settings › Modules](admin-modules.md).

![The list of unusual behaviour](img/ueba-anomalies.webp)

1. **Detector.** Show only one kind, for example unusual sign-in times.
2. **Classification.** Show only how serious VEYRS thinks it is.
3. **Status.** The list opens with **Open**: nobody has decided yet.
4. **Dismiss.** It is harmless this time. **Known good** next to it means: harmless, also next time.

## What it is for

This page is the to-do list for unusual behaviour. Each line says who it was, what happened and what is normal. Go through it once a day, and leave no line without a decision.

## Work through the list

1. Choose **Confirmed malicious** in **Classification** and click **Apply**. Do these first.
2. Then choose **Suspicious**.
3. Click a name to see its [page](ueba-entity.md) and its normal behaviour.
4. If you are not sure, ask the person. A short call is often enough.
5. Click **Dismiss** or **Known good**. If it is real, open a [case](cases.md).

> [!WARNING]
> Do not ask by e-mail if you think that the account is stolen. The thief can read the question. Use the telephone.

## What the detectors look for

| Detector | It means |
|---|---|
| **Unusual sign-in time** | Somebody signs in at an hour when they never do |
| **New geography** | A sign-in from a country that is new for this person |
| **Unusual resource use** | Much more activity than usual |
| **Abnormal traffic** | Much more data goes out than usual |
| **Unexpected admin activity** | Administrator work by somebody who does not do this |
| **Communication pattern change** | A computer talks to new places or in a new way |
| **Access to a sensitive system** | Somebody opens an important system for the first time |

**z** in a line says how far it is from normal. A higher number means more unusual.

## If something does not look right

| You see | Do this |
|---|---|
| **No anomalies** | Good, or too early. VEYRS needs about three weeks to learn what is normal |
| The same harmless thing comes each week | Click **Known good**, not **Dismiss** |
| A line is gone | Somebody decided it. Choose **Any** in **Status** |
