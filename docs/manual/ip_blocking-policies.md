---
title: Cloudflare Firewall policies
purpose: The firewall rules of your whole Cloudflare account, to read and check.
version: current
status: Verified
---

# Cloudflare Firewall policies

> **Where to find it:** Network security › Cloudflare Firewall policies
>
> **Who can use it:** only *IP Blocker* and *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *IP blocking* in [Settings › Modules](admin-modules.md) and connects an account in [Settings › IP blocking](ip_blocking-config.md).

![The list of policies](img/ip_blocking-policies.webp)

1. **Rule.** Its name. The mark **VEYRS** means that it comes from the block lists here.
2. **When it matches.** The addresses and the direction.
3. **Then.** What happens, for example *Block*.
4. **Activity (24 h).** How many packets it stopped in the last day. A packet is a small piece of traffic.

## What it is for

[WAF rules](ip_blocking-waf.md) protect one website. These policies protect the whole network that you have at Cloudflare. This page only shows them. Use it to check that a block is really there, and in which place.

## Check that a block is there

1. Open **Network security › Cloudflare Firewall policies**.
2. Click **Update** to read Cloudflare again.
3. Find the name that you gave to the block.
4. Click **View** to see all its addresses.
5. Look at **Activity (24 h)**. A number above 0 means that it stops something.

## Change a block

You do not change it on this page.

1. Open [Block source IP](ip_blocking.md) or [Block destination IP](ip_blocking-destination.md).
2. Find the same name.
3. Change it there. VEYRS changes the policy for you.

VEYRS makes one policy for each name and direction. If you use the same name for ten addresses, you get one policy with ten addresses. A policy without the mark **VEYRS** was made by somebody at Cloudflare. Change it there.

## If something does not look right

| You see | Do this |
|---|---|
| A block is not in the list | Wait a minute and click **Update**. Check also in **Where** if it was made for this account |
| A policy above lets the address in | Cloudflare reads from the top. Ask the person who manages the account to change the order |
| **No account is connected** | An administrator connects it in [IP blocking settings](ip_blocking-config.md) |
