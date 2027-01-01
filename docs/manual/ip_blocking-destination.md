---
title: Block destination IP
purpose: The list of addresses and websites that nobody may reach.
version: current
status: Verified
---

# Block destination IP

> **Where to find it:** Network security › Block destination IP
>
> **Who can use it:** only *IP Blocker* and *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *IP blocking* in [Settings › Modules](admin-modules.md) and connects a device in [Settings › IP blocking](ip_blocking-config.md).

![The list of blocked targets](img/ip_blocking-destination.webp)

1. **Add IPs or sites.** Block a new target.
2. **Search.** Find an address, a site, a name or a person.
3. **IP address or site.** What nobody may reach.
4. **State.** The switch turns a block off and on.
5. **Where.** Which device does the work.

## What it is for

[Block source IP](ip_blocking.md) stops traffic that comes from an address. This page stops traffic that goes to one. Use it in two cases:

- A bad program in your network talks to its owner. Block the address of the owner.
- One of your own websites must be closed for a time. Block the site.

## Block an address outside

1. Click **Add IPs or sites**.
2. In **What to block**, choose **An IP address, at the firewall**.
3. Write a **Name** and the addresses, one on each line.
4. Choose how long in **For**.
5. Write who asked for it and the **Reason**.
6. Click **Add**. It works within a minute.

Nothing that passes through the firewall reaches this address any more. Everything else stays open.

## Close one of your websites

1. Click **Add IPs or sites**.
2. Choose **A site, at Cloudflare**.
3. Write only the name, for example `blog.example.com`.
4. Fill in the other fields and click **Add**.

> [!WARNING]
> Nobody can open this website from outside until you take the block back. Your other sites stay open.

## Take back a block

Click the switch in **State** to stop it for a while. Click **Remove** and write the reason to end it. The history keeps the line.

## Which one you need

| You want | Choose |
|---|---|
| Stop an attacker who comes to you | [Block source IP](ip_blocking.md) |
| Stop your computers from talking to a bad server | **An IP address, at the firewall** |
| Close your own website | **A site, at Cloudflare** |

## If something does not look right

| You see | Do this |
|---|---|
| A site is refused in the form | Write only the name, without *https://* and without a path. The site must belong to a connected domain |
| One of the two choices is missing | No device for it is connected. An administrator adds it in [IP blocking settings](ip_blocking-config.md) |
| The computer still talks to the address | Old connections can stay open. Restart the program or the computer |
