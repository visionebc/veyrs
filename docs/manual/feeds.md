---
title: Threat intel feeds
purpose: The public lists VEYRS reads, how often it reads them, and what happened each time.
version: current
status: Verified
---

# Threat intel feeds

> **Where to find it:** Settings › Intelligence & AI › Threat intel feeds
>
> **Who can use it:** roles that can read intelligence, for example *Security Manager* or *SOC Analyst*. Only an *Organization Administrator* adds a source or changes the schedule.

![The list of news sources](img/feeds.webp)

1. **Add source.** Write down a new source of security news.
2. **Sources.** The list you see now.
3. **Feed runs.** Every time VEYRS read a public list, with the result.
4. **Schedule.** How often VEYRS reads each list.
5. **Last fetched.** The last time articles of this source arrived.

## What it is for

A **feed** is a public list that VEYRS reads by itself. New security holes appear every day, so old data is dangerous. Open this screen to check that the lists are fresh, or to change how often VEYRS reads them.

## See if the last run went well

![The runs of the feeds, with one that failed](img/feeds-runs.webp)

1. **Feed.** The name of the list.
2. **Status.** The result of the run.
3. **Seen.** How many records the list had.
4. **Created.** How many of them were new.
5. **Error.** Why a run failed.

Do this:

1. Open **Feed runs**.
2. Look at **Status** in the first lines. They are the newest.
3. If one failed, read **Error**. VEYRS tries again at the next turn.

## Change how often a list is read

![The schedule of the four main lists](img/feeds-schedule.webp)

1. **Keep this feed refreshed.** Remove the mark to stop reading this list.
2. **You want.** Choose how often, from every hour to every 30 days.
3. **Actually in force.** What VEYRS really does. If several organizations share VEYRS, the shortest time wins.
4. **Last success.** When the list last arrived without problems, and when the next turn is.

Do this:

1. Open **Schedule**.
2. Choose a time in **You want**.
3. Click **Save schedule**. The change works from the next hourly turn.

> [!WARNING]
> If you stop a list, VEYRS does not learn about new holes from it. Your numbers look good, but they are old.

## Add a source of news

![The window to add a source](img/feeds-add.webp)

1. **Name.** A name that people recognise.
2. **Kind.** What it is, for example news (*Rss*) or a national security office (*Cert*).
3. **URL.** The address of the source.
4. **Add.** Save it. It appears in the list.

The articles you can read are in [Threat Intel](intel.md), on the **News** tab.

## What the four main lists are

| List | What it gives you |
|---|---|
| **CWE** | The types of mistakes in programs |
| **NVD** | Every CVE with its description and score |
| **EPSS** | The chance that somebody uses a hole soon |
| **KEV** | The holes that criminals use now |

## If something does not look right

| You see | Do this |
|---|---|
| A run failed | Read **Error**. Often VEYRS cannot reach the internet: see [Settings › Network access](admin-network.md) and [Settings › Outbound proxy](admin-proxy.md) |
| "Due at the next tick" | Nothing is wrong. VEYRS reads the list within the next hour |
| **Actually in force** is not what you chose | Another organization asked for a shorter time |
| No **Add source** button | Only an administrator can add one |
| You want the data now | Use **Refresh all feeds now** in [Settings › Network access](admin-network.md) |
