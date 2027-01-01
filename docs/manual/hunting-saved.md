---
title: Saved queries
purpose: Searches that are worth keeping. Yours, and the ones that your colleagues share.
version: current
status: Verified
---

# Saved queries

> **Where to find it:** Security operations › Threat hunting › Saved queries
>
> **Who can use it:** everybody who can read hunts. Only the owner or an administrator can change or delete a query of somebody else.
>
> **If you do not see it:** an administrator turns on *Threat hunting* in [Settings › Modules](admin-modules.md).

![The list of saved searches](img/hunting-saved.webp)

1. **Name.** The name, and under it the search text.
2. **Visibility.** *Shared* means that everybody in the company sees it. *Private* means only you.
3. **Make private / Share.** Change who sees it.

## What it is for

A good search takes time to write. Keep it here and use it again next week. Share it, so that your colleagues do not have to write it again.

## Keep a search

You save a search where you write it:

1. Open a [hunt](hunting.md).
2. Write the search in **VQL** and click **Run** to test it.
3. Click **Save query**.
4. Give it a name and choose **Private (only me)** or **Shared with the organization**.
5. Click **Save**. It appears in this list.

## Use a saved search

1. Open **Security operations › Threat hunting › Saved queries**.
2. Select the search text under the name and copy it.
3. Open a hunt, paste the text in **VQL** and click **Run**.

## Share a search

1. Find your query in the list.
2. Click **Share**. The mark changes to **Shared** at once.
3. To take it back, click **Make private**.

> [!WARNING]
> **Delete** removes the query for everybody who uses it. You cannot get it back.

## If something does not look right

| You see | Do this |
|---|---|
| The query of a colleague is not in the list | It is private. Ask your colleague to click **Share** |
| You cannot change a query | It belongs to somebody else. Copy its text and save your own |
| You do not see the buttons | The search text is long. Move the table to the right |
