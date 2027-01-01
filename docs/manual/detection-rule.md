---
title: One rule
purpose: The page of one detection rule. Here you write it, test it, let somebody check it and switch it on.
version: current
status: Verified
---

# One rule

> **Where to find it:** Security operations › Detection rules › click a rule
>
> **Who can use it:** everybody who can read alerts. Only roles such as *Detection Engineer* can change rules.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![A rule that waits for approval](img/detection-rule.webp)

1. **Approve.** You agree with the rule. You cannot approve a version that you wrote.
2. **Reject.** Send it back with a note. It is a draft again.
3. **Testing.** Try the rule with old events.
4. **Versions.** Compare the old and the new text.
5. **What it detects.** The rule in plain words.
6. **Lifecycle.** Who wrote it, who approved it and when.

## Write a new rule

1. Open **Security operations › Detection rules** and click **New rule**.
2. Fill in the form.
3. Click **Create draft**. The rule does not work yet.

![The form for a new rule](img/detection-rule-new.webp)

1. **The type.** *VQL threshold* is the easiest: it counts events.
2. **Name.** Say what it finds.
3. **VQL query.** The search. Try it first in [Event search](events.md).
4. **Group by.** Count for each person, computer or address.
5. **Threshold.** From which number it is suspicious.
6. **Run every (s).** How often VEYRS looks, in seconds. 300 is five minutes.

## Test it and switch it on

1. Open the rule and click **Start testing**.
2. Open the tab **Testing** and click **Run the test**.
3. Click **Submit for review**. This needs a test without errors.
4. Another person opens the rule and clicks **Approve**.
5. Click **Deploy**. From now on the rule makes alerts.

![The test of a rule](img/detection-rule-testing.webp)

1. **Historical range.** Test with real events. **Pasted sample events** uses lines that you paste.
2. **From.** `-24h` means the last 24 hours.
3. **Run the test.** VEYRS does not make alerts in a test.
4. **Passed.** The test has no error. Read how many hits it found.
5. **Earlier tests.** The older results.

> [!TIP]
> Many hits in one day are too many. Raise the threshold before you ask for the review.

## What the other tabs show

| Tab | What you find |
|---|---|
| **Logic** | The search and its numbers. **Save as a new version** keeps the old one |
| **Performance** | How long each run takes |
| **Hits** | What it found. **Add an exception for this rule** stops a false alarm |

## If something does not look right

| You see | Do this |
|---|---|
| **Submit for review** does not work | Run a test of this version first |
| You cannot approve | You wrote this version. Ask a colleague |
| You want to change a live rule | Click **Start tuning** first. The live version works until you deploy the new one |
| The rule makes too much noise | Click **Switch off**. Then change it in peace |
