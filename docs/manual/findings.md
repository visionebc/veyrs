---
title: Findings
purpose: The list of work. Each line is one security problem on one device, with the person who fixes it and the date it must be ready.
version: current
status: Verified
---

# Findings

> **Where to find it:** Work › Findings
>
> **Who can use it:** everybody who can read findings. Changing them needs a role such as *Security Engineer* or *Team Lead*.

![The list of findings, grouped by CVE](img/findings.webp)

1. **Filters.** Show only what you need. **State** can show only new findings. **KEV** can show only holes that criminals use now.
2. **Owner.** The list under **Owner** shows the findings of one team. Every column has its own filter under its name.
3. **Grouped / List.** *Grouped* puts the devices under each problem. *List* shows one line for each finding. **Group by** puts together the same CVE, asset, team or severity.
4. **The arrow.** Opens and closes a group. Click the CVE number to open the page of that problem. Click a device to see a short summary.
5. **Tick boxes.** Choose several findings to change them together.
6. **Export.** Save the list as a file.

## What it is for

Use this screen to answer one question: *what do we have to fix first?* The most dangerous problems are at the top. You do not need to know anything about hacking to work with it.

> [!TIP]
> A **CVE** is the public number of a security hole, for example CVE-2021-41773. The same CVE on three servers is **three findings**, because somebody has to fix three servers.

## Fix the first problem of the list

1. Open **Work › Findings**.
2. Choose your team in the list under **Owner**. The list gets shorter at once; there is no button to press.
3. Look at the first line. It has the highest **Risk**.
4. Click the name of the device. A short summary opens under it.
5. Click **Open the finding**.
6. Read **Fix plan**. It says which version to install.
7. Do the work on the device. Then come back and change the state. See [One finding](findings-item.md).

## Give work to a team

![The window to assign findings to a team](img/findings-assign.webp)

1. **Team.** Tick the boxes of the findings and click **Assign to team…**. Then choose the team here.
2. **Reason (recorded on each finding).** Write one sentence, so that everybody knows why.
3. **Assign.** The findings change at once. The reason stays in the history of each finding.

To open the work orders too, tick the findings and click **Create tickets…**. Each finding gets one ticket. A finding that already has an open ticket keeps it.

## What the columns mean

| Column | Meaning |
|---|---|
| **Severity** | How bad the hole is in general |
| **Risk** | How bad it is *for you*, from 0 to 100. A test computer gets a lower number than your web shop |
| **CVSS** | The public score of the hole, from 0 to 10. It is the same for everybody |
| **EPSS** | The chance that somebody uses this hole in the next 30 days |
| **KEV** | A red mark next to the name. Criminals are using this hole right now. Fix it first |
| **SLA** | The time that is left. *Overdue* means the date has passed |
| **Owner** | The team or person who has to fix it |
| **Age** | Days since VEYRS found it |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Remove the filters. If it is still empty, VEYRS does not know your devices yet: start with [Inventory](assets.md) |
| A finding has no owner | Choose **No owner at all** in **Queue**, tick the findings and assign a team |
| A finding is wrong: the device does not have this problem | Open it, click **Transition…** and choose **False Positive**. Write why |
| Too many lines | Choose **Known exploited** in **KEV**. Start with those |
