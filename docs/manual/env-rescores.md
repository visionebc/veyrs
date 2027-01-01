---
title: Compensating controls
purpose: The findings whose danger was calculated again, because another protection is already in place.
version: current
status: Verified
---

# Compensating controls

> **Where to find it:** Work › Compensating controls
>
> **Who can use it:** everybody who can read risks can look. Only a *Security Manager*, an *Executive / CISO* or an administrator can save a new calculation.

![The list of findings with a new calculation](img/env-rescores.webp)

1. **Download CSV.** Saves the list as a table for a spreadsheet, for example for an audit.
2. **CVSS.** The public score, and after the arrow the score on this device.
3. **Controls.** The protections that make the attack harder.
4. **Why.** The reason, written by the person who did it.
5. **KEV-floor exception.** A special permission with an end date. See the table below.
6. **Blocked by the IPS of a FortiGate.** Findings whose attack a firewall stops today. See below.
7. **Proven protection.** Results of real protection tests.

The last two need the product FORGE, which an administrator connects.

## What it is for

A **compensating control** is a protection that helps while the hole is still open. Example: a database has a security hole, but the firewall lets only two servers reach it. The danger is real, but smaller. This screen shows every place where somebody made that decision, and why. An auditor will ask for it.

## Calculate a finding again

You start on the finding, not on this screen.

1. Open the [finding](findings-item.md), click **More** and then **Re-score…**. This window opens.

![The window to calculate the score again](img/env-rescores-form.webp)

1. **Compensating controls.** Tick the protections that really exist. The small **i** explains each one.
2. **The lists.** Say what is different on this device. Example: with **Modified Attack Vector** on *Adjacent*, the attacker must be in the same network.
3. **The result.** **Base** is the public score. **Environmental** is the score on this device. It changes while you choose.
4. **Why.** Write the reason. It is printed in the report.
5. **Save re-score.** The finding gets the new risk and appears in this list.

> [!TIP]
> You are not sure what to choose? Click **✦ Propose with AI**. Check every value before you save.

> [!WARNING]
> Tick only protections that somebody has checked. A wrong tick hides a real danger.

## See what a FortiGate already blocks

A FortiGate is a firewall. Its **IPS** knows many attacks and stops them on the way. VEYRS asks every 15 minutes which of your open findings it stops.

![The findings that a FortiGate blocks](img/env-rescores-ips.webp)

1. **Finding.** The hole and the device that has it. Click it to open the finding.
2. **IPS.** **Blocked by the IPS** means that the attack is stopped on every way in. VEYRS lowers the risk. **Partly blocked** means that something still gets past. The risk stays the same.
3. **Protected networks.** The firewall, the network behind it, and below it what still gets past.
4. **Signatures.** The name of the attack in the firewall.

You do not tick anything here. If the firewall stops blocking the attack, the line disappears and the risk goes up again.

> [!WARNING]
> The finding stays open. The firewall gives you time, but only the update closes the hole.

## What the words mean

| Word | Meaning |
|---|---|
| **WAF** | A filter in front of a website |
| **IPS** | A device that stops known attacks in the network |
| **EDR** | A program on the computer that stops attackers |
| **Network Segmentation** | Only a few devices can reach this one |
| **MFA** | A second proof at sign-in, for example a code on the phone |
| **Not Reachable** | Nobody can reach the weak part |
| **Vendor Mitigation Applied** | The protection that the manufacturer recommends is active |
| **Config Workaround** | A setting closes the way in |
| **KEV floor** | Criminals use this hole now. Its risk cannot go below a minimum, unless somebody approves an exception with an end date |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Nobody has calculated a finding again. That is normal at the start |
| The score is lower, but **Risk** is still high | The risk also counts how important the device is, and whether criminals use the hole |
| The protection does not exist any more | Open the finding, click **Re-score…** and then **Remove re-score** |
| You cannot save | Your role is not allowed to. Ask your Security Manager |
