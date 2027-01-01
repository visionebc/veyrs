---
title: Network access
purpose: The list of addresses that VEYRS must reach, for the person who runs your firewall.
version: current
status: Verified
---

# Network access

> **Where to find it:** Settings › Platform › Network access
>
> **Who can use it:** the administrators of the main organization.

![The short list and the news feeds](img/admin-network.webp)

1. **The short list.** The addresses on the Internet that VEYRS needs in daily work.
2. **Refresh all feeds now.** Get the newest security news at once.
3. **Last success.** When each source answered for the last time.

## What it is for

A **firewall** decides which connections may leave your network. VEYRS needs a few of them, for example to get the list of new security holes. Such a source is called a **feed**. Here you see each address and what stops without it.

## Ask for the right firewall rules

![The details of each address](img/admin-network-list.webp)

1. **Destination.** The address and the port to open.
2. **What for.** Why VEYRS needs it.
3. **Need.** How important it is.
4. **Setting.** The name of the option on the server, for specialists.
5. **Without it.** What stops, and what you can do instead.

Do it like this:

1. Copy the short list from the top of the screen.
2. Send it to the person who runs the firewall. Say that the connections only go **out**.
3. When the rules are ready, click **Refresh all feeds now**.
4. Wait and look at **Last success**. A date of today means that the way is open.

> [!NOTE]
> A refresh can take more than one hour. You can close the page; the work goes on.

## What the marks mean

| Mark | Meaning |
|---|---|
| **required** | VEYRS does not work well without it |
| **recommended** | Without it the data gets old |
| **optional** | Only one small function needs it |
| **off here** | This installation does not use it. No rule is needed |
| **mirror** | The data comes from a copy in your own network |

## If something does not look right

| You see | Do this |
|---|---|
| **Last success** is old | The firewall may block the address. Ask for a rule with the name from **Destination** |
| Everything fails | Your network may need a proxy. See [Outbound proxy](admin-proxy.md) |
| A certificate error | The firewall opens the traffic to check it. See [Trust store](admin-truststore.md) |
| You want other times for the news | See [Feeds](feeds.md) |
