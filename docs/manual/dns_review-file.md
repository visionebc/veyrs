---
title: Review a file
purpose: Look at one log file of a DNS server or a firewall, once, without connecting anything.
version: current
status: Verified
---

# Review a file

> **Where to find it:** Security operations › DNS review › Review a file
>
> **Who can use it:** *DNS Reviewer* and *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *DNS and connections review* in [Settings › Modules](admin-modules.md), and gives you the role *DNS Reviewer* in [Administration › Users](admin-users.md).

![The result of one file](img/dns_review-file.webp)

1. **Log file.** Choose the file on your computer. It can have up to 50 MB.
2. **Review.** Starts the work. It takes some seconds.
3. **What was read.** How many questions, connections and devices are in the file.
4. **The findings.** The same as on the [first page](dns_review.md), without the buttons.

## What it is for

Perhaps you want to try the DNS review before you connect a server. Or somebody sends you a file from another office. VEYRS reads the file once. It stores nothing: when you leave the page, the result is gone.

## Where to find the file

| Product | The file |
|---|---|
| **AdGuard Home** | `querylog.json`, in the folder `data` of the program |
| **Pi-hole** | `/var/log/pihole/pihole.log` |
| **BIND** | The query log, often `/var/log/named/query.log` |
| **Unbound** | The log of the system, with `log-queries` or `log-replies` switched on |
| **Windows DNS server** | The file of **Debug Logging**, in the properties of the server |
| **FortiGate** | **Log & Report**, the DNS log or the traffic log, button **Download** |

## If something does not look right

| You see | Do this |
|---|---|
| **No DNS question and no connection was found** | It is another kind of file. Compare it with the table |
| Some lines **were not understood** | A few are normal. If it is most of them, look at the example on the page |
| **Only the first 300,000 were read** | Cut the file into smaller ones |
