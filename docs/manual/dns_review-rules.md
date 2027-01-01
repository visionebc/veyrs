---
title: Own list of the DNS review
purpose: What your company accepts, and what it never allows.
version: current
status: Verified
---

# Own list of the DNS review

> **Where to find it:** Security operations › DNS review › Own list
>
> **Who can use it:** *DNS Reviewer* and *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *DNS and connections review* in [Settings › Modules](admin-modules.md), and gives you the role *DNS Reviewer* in [Administration › Users](admin-users.md).

![The two lists of the company](img/dns_review-rules.webp)

1. **Add.** Write a new line.
2. **Never allowed.** VEYRS always shows these, as **High**.
3. **It is fine.** VEYRS does not show these any more.
4. **Reason.** Why the line is there.
5. **Until.** The last day. After it, the line does not count any more.
6. **Remove.** The line goes away. What it hid is shown again.

## What it is for

VEYRS does not know the rules of your company. Here you write them down. The button **It is fine** on the [first page](dns_review.md) also writes into this list.

## Forbid a name

![The form for a new line](img/dns_review-rules-add.webp)

1. **It is.** Choose **Never allowed**.
2. **Domain, address or network.** For example `games.example.com`. It counts for all names below it too.
3. **Only for this device.** Leave it empty for all devices.
4. **Reason.** For example the number of the company rule.
5. **Until.** Leave it empty if there is no end.
6. **Add.** From the next review on, VEYRS shows each device that asks for it.

> [!NOTE]
> VEYRS **shows** who asks for a forbidden name. It does not block it. To block it, use your DNS server or your firewall.

## If something does not look right

| You see | Do this |
|---|---|
| **Ended** | The last day is over. Remove the line, or add it again with a new day |
| A name is still shown after you accepted it | Look at the column **For**. Perhaps the line counts only for another device |
