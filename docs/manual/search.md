---
title: Search
purpose: One search for everything in VEYRS: devices, problems, tickets, documents and articles.
version: current
status: Verified
---

# Search

> **Where to find it:** the bar at the top of every page. The keys **Ctrl** and **K** open it too.
>
> **Who can use it:** everybody. You find only what your role can read.

![The search window with results for "vpn"](img/search-palette.webp)

1. **The text box.** Type a word, a name or a number.
2. **All results.** Opens a page with more results.
3. **A result.** The kind, the name and a short explanation.
4. **The keys.** The arrows move, Enter opens and Esc closes.

## What it is for

Use it when you know the name of something, but not where it is. That can be a device, a ticket number or the number of a security hole. It is often faster than the menu.

## Find something

1. Press **Ctrl** and **K**, or click the bar at the top.
2. Type at least a part of the name, for example `vpn`.
3. Move to the result with the arrow keys.
4. Press Enter. The page opens.

## See all results

![The page with all results](img/search.webp)

1. **Open the palette.** Opens the small search window again, for a new word.
2. **Type.** What kind of thing it is.
3. **Match.** The name. Click it to open the page.
4. **Context.** A few words that help you to choose.

In the small window, choose the first line, **All results for** your word. This page shows up to 10 results of each kind. The small window shows up to 5.

Below the list you can see **Semantically related**. These are texts about the same subject, also when they use other words.

## What the kinds mean

| Kind | Meaning |
|---|---|
| **Cve** | A security hole with a public number |
| **Vulnerability** | The same hole, when it exists in your company |
| **Finding** | The hole on one of your devices. See [Findings](findings.md) |
| **Asset** | A device or a server. See [Inventory](assets.md) |
| **Ticket** | A task for somebody. See [Tickets](tickets.md) |
| **Document** | A file that somebody added |
| **Knowledge** | An article of your colleagues. See [Knowledge Base](knowledge.md) |
| **News** | A security message from outside |

## If something does not look right

| You see | Do this |
|---|---|
| No results | Type less. `apache` finds more than `apache web server 2.4` |
| A note that something was not searched | Your role cannot read that kind of data. Ask an administrator if you need it |
| A result without a link | It has no page of its own, for example a news message |
| A colleague finds more than you | Your colleague can read more teams or more kinds of data |
