---
title: Threat Intel
purpose: What the world knows about security holes, and which of them touch your devices.
version: current
status: Verified
---

# Threat Intel

> **Where to find it:** Intelligence › Threat Intel
>
> **Who can use it:** everybody who can read vulnerabilities, for example *Security Engineer*, *SOC Analyst*, *Asset Owner* or *Read Only*. The **News** tab needs the right to read intelligence, for example *Security Manager* or *Executive*.

![The list of CVEs that affect your devices](img/intel.webp)

1. **Age of the data.** Each label shows when VEYRS last read that source. A warning colour means the last run needs attention.
2. **The four numbers.** They count your holes, the ones that criminals use and your known products. The last one is the age of the newest data.
3. **Tabs.** **CVE** is the full list. **CISA KEV** is the list of holes in use by criminals. **News** has articles.
4. **What you look at.** Choose **Affecting you**, **Software you run** or **Whole catalogue**.
5. **Filters.** Type a CVE or a word. You can also show only exploited holes or high scores.
6. **The CVE.** Click it to read everything about it. See [One CVE](intel-item.md).

## What it is for

Open this screen when you hear about a new security hole and ask: *does it touch us?* It compares public lists with the software on your devices. For the daily work, use [Findings](findings.md) instead.

> [!TIP]
> A **CVE** is the public number of one security hole. **KEV** is a public list of holes that criminals already use. More words are in [Words you will meet](words.md).

## Check if a CVE from the news affects you

1. Open **Intelligence › Threat Intel**.
2. Click **Whole catalogue**.
3. Type the number in the first filter, for example `CVE-2024-21762`.
4. Look at **Your assets**. It is the number of your devices with this problem.
5. Click the CVE to see the names of the devices.

## The CISA KEV tab

![The list of holes that criminals use now](img/intel-kev.webp)

1. **CISA KEV.** Open this tab to see only holes that are in use.
2. **Affecting you.** Keep this choice to see only what touches your devices.
3. **The CVE.** Click it to open its page.
4. **Due.** The date the American security agency gives its own offices. It is a good example for you too.
5. **Required action.** What the agency tells them to do.

## The News tab

![Security articles with their CVE numbers](img/intel-news.webp)

1. **News.** Open this tab to read articles.
2. **Published.** The day the article came out.
3. **The title.** Click it to read the article on its own website.
4. **CVEs.** The holes the article talks about. Click one to open its page.

## What the choices and columns mean

| Name | Meaning |
|---|---|
| **Affecting you** | You have an open finding. VEYRS compared the version |
| **Software you run** | The hole names a product you have. The version is not compared |
| **Whole catalogue** | Every CVE that VEYRS knows |
| **CVSS** | How bad the hole is in general, from 0 to 10 |
| **EPSS** | The chance that somebody uses the hole in the next 30 days |
| **Age** | Days since the CVE was published |

## If something does not look right

| You see | Do this |
|---|---|
| "No software inventory" | VEYRS does not know your programs yet. Start with [Inventory](assets.md) |
| A label at the top has a warning colour | Open [Threat intel feeds](feeds.md) and read the error of the last run |
| A CVE is not in the list | Click **Whole catalogue** and search again |
| **Your assets** shows 0 but you have the product | Check in the [Inventory](assets.md) that the version of the program is known |
