---
title: One control
purpose: One security rule with its state, its proofs and the problems that belong to it.
version: current
status: Verified
---

# One control

> **Where to find it:** Governance › GRC posture, click a framework, then click a control
>
> **Who can use it:** roles that can read governance. Adding something needs a role such as *Compliance Officer*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The page of one rule](img/grc-control.webp)

1. **Add evidence.** Add a proof, for example a signed document.
2. **Request exception.** Ask for permission not to follow this rule for some time.
3. **Link a finding.** Connect a security problem to this rule.
4. **Evidence summary.** How many proofs you have, and what they say.
5. **The same rule elsewhere.** Rules of other frameworks that ask for the same thing. Click one to open it.
6. **Evidence.** Every proof with its date.

Below you find **Policies**, **Exceptions**, **Linked findings** and **Treatment plans** of this rule.

## What it is for

An auditor chooses a rule and says: *show me*. This page is your answer. It has the state, who decided it, and the proofs. Prepare it before the auditor comes.

## Add a proof

![The window to add a proof](img/grc-control-evidence.webp)

1. **Kind.** For example a document, a picture of the screen or a ticket.
2. **Title.** What it is, in a few words.
3. **External link.** Where the file is.
4. **Valid until.** The day when it is too old.
5. **Summary.** What it proves.
6. **Add.** Save it.

After you click **Add**, the proof appears under **Evidence**. The state of the rule does not change. You change it in an [assessment](grc-assessments-item.md).

> [!TIP]
> Write in **Summary** what the reader should see. "Restore test of 3 November, all files came back" is better than "backup".

## Connect a problem to the rule

1. Open the [finding](findings-item.md) in another window.
2. Copy its id. It is the last part of the address in the browser.
3. On the page of the control, click **Link a finding**.
4. Paste the id in **Finding id** and write the reason in **Why**.
5. Click **Link**. The finding appears under **Linked findings**.

To see all rules of one finding, click **All controls** in its line. See [Controls of a finding](grc-finding.md).

## What the labels mean

| Label | Meaning |
|---|---|
| **Supporting** | The proof shows that you follow the rule |
| **Contradicting** | The proof shows a problem |
| **Manual** | A person added it |
| **Expired** | It is too old. Add a new one |
| **Coverage** | How many things VEYRS could look at |
| **Mapped from** | The proof was made for a similar rule and counts here too |

## If something does not look right

| You see | Do this |
|---|---|
| The state is *Implemented*, but proofs are *Contradicting* | Talk to the person who checked it. Check the rule again |
| No proof at all | VEYRS cannot measure this rule. Add one by hand |
| You do not see the buttons at the top | Your role can only read. Ask a *Compliance Officer* |
| The finding id is not accepted | Copy the complete last part of the address, without spaces |
