---
title: One alert
purpose: Everything about one alarm on one page. What happened, the proof, and the buttons to decide.
version: current
status: Verified
---

# One alert

> **Where to find it:** Security operations › Alerts › click an alert
>
> **Who can use it:** everybody who can read alerts. *SOC Analyst* and *Detection Engineer* can also change them.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![An alert about a stolen password](img/detection-alert.webp)

1. **Assign to me.** You take the work.
2. **Resolve….** You give the answer.
3. **Open the case.** Goes to the investigation. If there is no case, the button is **Open a case**.
4. **Summary.** What the alarm means and which rule made it.
5. **Evidence.** The events that started the alarm.
6. **History.** Who did what. You can write a comment under it.

## What it is for

Here you decide one thing: is this a real attack or not? You do not need to repair anything on this page. If it is real, open a case and work there with others.

## Check an alert

1. Click **Assign to me**.
2. Click **Investigate**. The status changes, so that others see your work.
3. Read **Summary**. **Known false positives** tells you when the alarm is harmless.
4. Look at **Evidence**. Check the time, the person and the address.
5. Ask the person: *was this you?* Write the answer in **Comment** and click **Add comment**.
6. If it is real, click **Open a case**. The status changes to *Escalated*.

## Give the answer

![The window to resolve an alert](img/detection-alert-resolve.webp)

1. **Resolution.** What it was. See the table.
2. **Note.** One sentence that explains why. Others read it next time.
3. **Resolve.** The alert leaves the list of open alerts. You can use **Reopen** later.

| Resolution | When you choose it |
|---|---|
| **True Positive** | It was a real attack |
| **Benign Positive** | It really happened, but it was allowed. For example, a planned test |
| **False Positive** | The rule is wrong. Nothing happened |
| **Duplicate** | Another alert is about the same thing |
| **Not Applicable** | It does not concern you |

## If something does not look right

| You see | Do this |
|---|---|
| The status is *Escalated*, but you did nothing | VEYRS put the alert into a case. Click **Open the case** |
| The number of events grows | It still happens. Do not wait |
| The buttons are missing | Your role can only read. Ask an administrator |
| It is always a false alarm | Open the rule in **Summary** and add an exception. See [Suppressions and exceptions](detection-tuning.md) |
