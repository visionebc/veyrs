---
title: Your first day
purpose: One complete example, from a new problem to a closed ticket. Follow it with a real problem of your own list.
version: current
status: Verified
---

# Your first day

You work in a team that repairs servers. This example takes you from the first look to the finished work. It takes about 15 minutes, plus the time of the repair.

You need a role that can change findings and tickets, for example *Team Lead* or *Security Engineer*.

## Step 1: look at the state of things

1. [Sign in](signin.md).
2. Open **Overview › Dashboards**.
3. Look at the numbers at the top. They show how much work is open and how much is late.

![The dashboard](img/dashboard.webp)

You do not need to understand every chart. [Dashboards](dashboard.md) explains the numbers.

## Step 2: find the first problem

1. Open **Work › Findings**.
2. Choose your team in the list under **Owner**.
3. Look at the first line. It is the most dangerous problem of your team.

![The list of findings](img/findings.webp)

Two signs mean *do this first*: the red word **KEV** (criminals use this hole now), and a red date (it is late).

## Step 3: understand it

1. Click the name of the device, then **Open the finding**.
2. Read **Context**: which device it is and when it must be ready.
3. Scroll down to **Fix plan**. It says which version to install.

![The fix plan of one finding](img/findings-item-fix.webp)

If a word is new, look in [Words you will meet](words.md). You can also click **✦ Explain**, if your company uses the AI.

## Step 4: say that you are working on it

1. Click **Ticket**. If there is none, click **Create ticket**.
2. On the ticket, click **Transition…**.
3. Choose **In Progress** and click **Transition**.

![One ticket](img/tickets-item.webp)

Now everybody can see that somebody works on it, and nobody does it twice.

## Step 5: repair the device

This happens outside VEYRS. Install the version from the **Fix plan** on the device.

> [!WARNING]
> Make a backup before you install something on a server. If the server is important, agree on the time with its owner.

If you cannot finish today, click the **+** next to **Comments** on the ticket and write why.

## Step 6: close the work

1. Open the ticket again and click **Transition…**.
2. Choose **Resolved**.
3. Write in **Resolution** what you did, for example *Installed version 2.4.62*.
4. Click **Transition**. The finding changes to **Remediated** on its own.

Somebody checks the repair, or the next scan does it. Then the finding is closed.

## Step 7: look at the result

Open **Overview › Dashboards** again. The number of open problems is smaller.

## You learned

| You can now | Read more |
|---|---|
| Find the most dangerous problem | [Findings](findings.md) |
| Read how to repair it | [One finding](findings-item.md) |
| Show others what you do | [One ticket](tickets-item.md) |
| See if things get better | [Dashboards](dashboard.md) |

## If something does not look right

| You see | Do this |
|---|---|
| Your list is empty | Nobody gave devices to your team. See [Give devices to their teams](assets.md) |
| The state you want is not in the list | You cannot skip steps. Choose the next possible state first |
| The device cannot be repaired | Tell your team lead. An administrator can [accept the risk](findings-item.md) for some time |
