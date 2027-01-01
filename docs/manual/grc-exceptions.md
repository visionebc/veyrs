---
title: Exceptions
purpose: The security rules you do not follow for now, with the reason and the last day.
version: current
status: Verified
---

# Exceptions

> **Where to find it:** Governance › Exceptions
>
> **Who can use it:** roles that can read governance. A *Compliance Officer* asks for an exception. Only an *Organization Administrator* decides.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The list of exceptions](img/grc-exceptions.webp)

1. **The control.** The rule you do not follow. Click it to open it.
2. **Status.** If it waits, is valid or was refused.
3. **Expires.** The last day. After it you must follow the rule again.
4. **Approve** and **Reject.** Decide about a request.
5. **Revoke.** End an exception before its last day.

## What it is for

Sometimes you cannot follow a rule. For example, an old machine does not accept updates. An **exception** says it openly: why, what you do instead, who agreed and until when. An auditor accepts that much better than silence.

## Ask for an exception

![The window to ask for an exception](img/grc-exceptions-request.webp)

1. **Title.** What you do not do.
2. **Justification.** Why it is not possible now.
3. **Compensating controls.** What you do instead, for example "the machine has no internet".
4. **Risk acceptance.** The decision of the company to live with this risk. You can choose it later.
5. **Expires on.** The last day.
6. **Request exception.** Send it.

Do this:

1. Open the rule. See [One control](grc-control.md).
2. Click **Request exception** and fill in the fields.
3. Click **Request exception** at the end. It appears in this list as *requested*.

## Decide about a request

1. Open **Governance › Exceptions** and find the line *requested*.
2. Click the control and read the reason.
3. Go back and click **Approve** or **Reject**.
4. For **Approve**, choose the **Risk acceptance** if the request has none.

> [!NOTE]
> Nobody can approve their own request. An approval also needs a valid **risk acceptance**. You choose it from a list.

> [!WARNING]
> **Revoke** ends the exception at once. From that moment the rule is open again.

## What the states mean

| Status | Meaning |
|---|---|
| **requested** | It waits for a decision |
| **active** | It is valid until the last day |
| **rejected** | Somebody said no. Follow the rule |
| **expired** | The last day has passed |
| **revoked** | Somebody ended it early |

## If something does not look right

| You see | Do this |
|---|---|
| You cannot approve | You asked for it yourself, or there is no valid risk acceptance |
| The list **Risk acceptance** is empty | Your company has no recorded risk acceptance yet. Ask an administrator |
| It ends earlier than you wrote | It ends with its risk acceptance, if that date comes first |
| It is *expired*, but the problem is still there | Ask for a new one, or follow the rule now |
