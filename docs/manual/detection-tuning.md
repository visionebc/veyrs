---
title: Suppressions and exceptions
purpose: Stop false alarms without losing real ones. You tell VEYRS what to ignore, why, and until when.
version: current
status: Verified
---

# Suppressions and exceptions

> **Where to find it:** Security operations › Detection rules › Suppressions and exceptions
>
> **Who can use it:** everybody who can read alerts. Only roles such as *Detection Engineer* can add or delete.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![The suppressions](img/detection-tuning.webp)

1. **Suppressions.** Quiet for some time.
2. **Exceptions.** This is not an attack at all.
3. **Add suppression.** Opens the form.
4. **Conditions.** What an event must look like to be ignored.
5. **Window.** From when until when it works.
6. **Silenced.** How many alerts it stopped.

## Which one do I need?

| | Suppression | Exception |
|---|---|---|
| Use it for | Planned work that ends soon | Something that is normal for you |
| Makes an alert | No | No |
| Adds points in [Entity risk](entity-risk.md) | Yes | No |
| Example | A security test this week | The backup program copies many files |

## Be quiet during a test

1. Open the tab **Suppressions** and click **Add suppression**.
2. Fill in the form.
3. Click **Add**. It works at once.

![The form for a suppression](img/detection-tuning-add.webp)

1. **Name.** What the work is.
2. **Rule.** One rule, or *All rules*.
3. **Conditions.** One on each line. All of them must be true.
4. **Reason.** Why it is safe to be quiet.
5. **Until.** When the alarms come back. Always write a date.

A condition has three parts: field, comparison and value. For example, `source.ip equals 198.51.100.202`. You can also use *not_equals*, *contains*, *prefix*, *suffix*, *cidr* and *in*.

## Add an exception

![The exceptions](img/detection-tuning-exceptions.webp)

1. **Add exception.** Choose the rule and write the conditions.
2. **Conditions.** Keep them small: one server, one program.
3. **Reason.** You must write one.
4. **Expires.** Each exception ends one day. The form suggests 30 days.
5. **Renew 30 days.** Click it if the exception is still right.

> [!WARNING]
> A large exception hides real attacks. Do not make one for a whole network or for all users.

## If something does not look right

| You see | Do this |
|---|---|
| Alerts still come | Check **State**. It must be *Active*. Then compare the conditions with the event, letter by letter |
| Old false alarms come back | The exception ended. Check if it is still right and click **Renew 30 days** |
| **Silenced** is always zero | The conditions never fit. Correct it or delete it |
| You clicked **Delete** | The alarms come again from now on. Add a new one if you need it |
