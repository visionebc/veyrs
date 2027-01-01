---
title: Intelligence feeds
purpose: The services that send new addresses and names of attackers to VEYRS, and if each one works.
version: current
status: Verified
---

# Intelligence feeds

> **Where to find it:** Security operations › Threat intelligence › Feeds
>
> **Who can use it:** everybody who can read the threat intelligence can look. Only an *Organization Administrator* can add, change and start a feed.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![The list of feeds](img/tip-feeds.webp)

1. **Add feed.** Connect a new service.
2. **Health.** Shows if it works. See the table below.
3. **Next run.** When VEYRS asks again.
4. **Last result.** What the last delivery brought, or the reason why it failed.
5. **View runs.** The list of all deliveries.

## What it is for

A **feed** is a list from outside that changes every day. Partners, public groups and companies publish them. VEYRS reads each one on its own timetable and fills [Indicators](tip.md). Open this page when the list is empty or old.

## Add a feed

You need the address of the service. Often you also need a name and a key from it.

![The form for a new feed](img/tip-feeds-add.webp)

1. **Name.** The name that you will see in the list.
2. **Kind.** How the service speaks. Its instructions tell you.
3. **Every (minutes).** How often VEYRS asks. 1440 is once a day.
4. **Source reliability (A-F).** How much you trust the service. A is the best.
5. **URL.** The address of the service.
6. **Authentication.** How VEYRS signs in there, if this is necessary.

Then do this:

1. Save the feed.
2. Click **Sync now** in its line. After a short time you see **Feed synchronised.**
3. Look at **Last result**.

> [!NOTE]
> For the kind *TAXII 2.1*, click **Discover collections** after you save. Copy the id of the list that you want. Then click **Edit** and write it in **Kind options** as `{"collection_id": "the id"}`.

## What Health means

| You see | Meaning |
|---|---|
| **Healthy** | The last delivery was good |
| **Failing** | The last delivery did not work |
| **Stale** | No good delivery for a long time |
| **Never run** | It is new and has not started |
| **Disabled** | Somebody switched it off |

## If something does not look right

| You see | Do this |
|---|---|
| **The sync failed.** | Read **Last result**. Often the key is old or the address is wrong |
| It fails for every feed | VEYRS cannot reach the Internet. Check [Proxy](admin-proxy.md) |
| A feed brings many wrong alarms | Click **Edit** and give it a lower reliability or a lower confidence |
| You deleted a feed, but its indicators are still there | This is normal. They stay until they expire |
