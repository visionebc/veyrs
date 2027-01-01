---
title: DNS and connections review
purpose: The names and addresses that your devices asked for and that deserve a look, with the reasons in plain words.
version: current
status: Verified
---

# DNS and connections review

> **Where to find it:** Security operations › DNS review › What needs a look
>
> **Who can use it:** *DNS Reviewer* and *Organization Administrator*. Nobody else, because this page shows what people do.
>
> **If you do not see it:** an administrator turns on *DNS and connections review* in [Settings › Modules](admin-modules.md), and gives you the role *DNS Reviewer* in [Administration › Users](admin-users.md).

![What needs a look, device by device](img/dns_review.webp)

1. **The numbers.** How many findings are serious, and how many questions VEYRS read today.
2. **The filters.** The period, how serious, and a device or a name. Click **Apply** after a change.
3. **A device.** Each box is one computer, telephone or server. The box with the most serious finding is at the top.
4. **A finding.** What the device asked for, how often, when, and if it was blocked.
5. **The reasons.** Why VEYRS shows it. Each reason adds points. Together they are never more than 100.
6. **The buttons.** What you can do with it.

## What it is for

Before a computer opens a web page, it asks a **DNS server** for the address of that name. It is like a telephone book. Bad programs ask too. So the list of questions shows many problems early: a bad program, a hidden VPN, a remote control tool that nobody ordered. VEYRS reads the questions and the connections, and shows you only the ones that deserve a look.

> [!WARNING]
> These records show what people do on the Internet. Look only when you have a reason. VEYRS writes down who looked at which device.

## Look at the first finding

1. Open **Security operations › DNS review**.
2. Read the finding at the top, and its reasons.
3. Click **Show the events** if you want to see the records behind it.
4. Ask the person who uses the device if they know it.
5. Decide with one of the buttons.

| Button | Use it when |
|---|---|
| **It is fine** | You know what it is, and the company accepts it |
| **Show the events** | You want to see the records |
| **Open an alert** | The team must look at it. It appears in [Detection](detection.md) |
| **Open a case** | It is real, and you want to write down the work. It appears in [Cases](cases.md) |
| **Create the detection** | VEYRS must watch for it on all devices. You get a draft in [Detection rules](detection-rules.md). It does nothing before somebody tests it and switches it on |

## Say that something is fine

![The form to accept a finding](img/dns_review-allow.webp)

1. **What is fine.** The whole domain, or only one name.
2. **For.** Only this device, or all devices.
3. **Reason.** Why it is fine. Another person will read this in a year.
4. **Until.** The last day. Leave it empty if there is no end.
5. **It is fine.** VEYRS stops showing it. You find it in the [Own list](dns_review-rules.md), and you can remove it there.

## What the numbers mean

| You see | Meaning |
|---|---|
| **High** (70 or more) | Look today |
| **Medium** (40 to 69) | Look this week |
| **Low** (20 to 39) | It is good to know. Often harmless |
| **For information** (less than 20) | You see it when you choose **For information** in the filter **From** |

A minus in front of a number means that something speaks **against** a problem. For example: everything was blocked, or many devices do the same.

## What the reasons mean

| Reason | In simple words |
|---|---|
| It is on a **threat list** | Somebody who studies attacks knows this name as dangerous |
| **Names made by a machine** | Bad programs try many names without sense, until one answers |
| **Hidden tunnel** | Somebody can send data out of the company inside the questions |
| **DNS outside the company** | The device asks another telephone book, so you do not see its questions |
| **VPN, proxy or Tor** | The traffic is hidden, and no control of the company can see it |
| **Remote control** | Somebody outside can use the computer |
| **Very regular** | A program calls home every few minutes, day and night |
| **Marked country** | The address is registered in a country that your company marked |

> [!TIP]
> The country of an address says where it is **registered**. It is no proof of where the computer is. A company of one country can use an address of another one.

## If something does not look right

| You see | Do this |
|---|---|
| **No DNS log arrives** | Connect your DNS server: [Sources health](event-sources.md) says how |
| All findings are of one device | That device is perhaps your DNS server, and it asks for the others. Send the records of the DNS server itself |
| The same tool on many devices | If the company uses it, click **It is fine** and choose **All devices** |
| A note about threat lists | An administrator turns on *Threat intelligence platform* and adds a [feed](tip-feeds.md) |
| You want the result now | Click **Review now**. It takes up to five minutes. Without a click, VEYRS looks once an hour |
