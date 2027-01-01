---
title: Settings of the DNS review
purpose: The countries that your company marks, its own DNS servers, and the public lists that say what an address is.
version: current
status: Verified
---

# Settings of the DNS review

> **Where to find it:** Settings › Policies & automation › DNS and connections review
>
> **Who can use it:** *Organization Administrator*. The address lists belong to the whole installation: only a *Platform Administrator* changes them.
>
> **If you do not see it:** an administrator turns on *DNS and connections review* in [Settings › Modules](admin-modules.md).

![The settings of the DNS review](img/dns_review-config.webp)

1. **Marked countries.** VEYRS marks no country by itself. You decide.
2. **Reason.** It is shown with each finding, so write it clearly.
3. **DNS servers of the company.** The servers that your devices may ask.
4. **Address lists.** Public lists that say what an address is.
5. **State.** *Ready* is good.
6. **Download now / Load a file / Switch off.** What you can do with one list.

## Mark a country

1. Write the code of the country, for example `AQ`. A code has two letters.
2. Write the **Reason**, for example *We have no business there*.
3. Click **Add**.

From the next review on, VEYRS shows the connections to addresses that are registered there.

> [!TIP]
> The country of an address says where it is **registered**. It is no proof of where the computer is. Use it as a hint, never as the only reason.

## Name your DNS servers

VEYRS knows a DNS server inside your network by itself when three or more devices ask it. Add a server here if your company uses one on the Internet. Then VEYRS does not show it as a problem.

## Work without Internet

1. Download the four files on another computer. The address is under the name of each list.
2. Bring them to your computer.
3. Click **Load a file** beside the right list.

VEYRS uses the last good copy until you load a new one.

## What the lists are

| List | What it says |
|---|---|
| **Country of registration** | In which country an address is registered |
| **Tor exits** | Addresses of Tor, a network that hides people |
| **VPN providers** | Addresses that companies rent to VPN services |
| **Hosting providers** | Addresses of rented servers, not of homes or offices |

## If something does not look right

| You see | Do this |
|---|---|
| **Last download failed** | Read the text below it. Often the firewall blocks the address. The last copy still works |
| **Older than 30 days** | Click **Download now**, or load a file |
| **Empty** | The list was never loaded. Findings about countries, Tor and VPN addresses are missing until then |
