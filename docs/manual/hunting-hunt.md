---
title: One hunt
purpose: The work page of one hunt. Here you search, keep the proof, write notes and say how it ended.
version: current
status: Verified
---

# One hunt

> **Where to find it:** Security operations › Threat hunting › Hunts, then click a hunt
>
> **Who can use it:** everybody who can read hunts can look. *SOC Analyst* and *Detection Engineer* can work on it. Only an *Organization Administrator* can delete it.
>
> **If you do not see it:** an administrator turns on *Threat hunting* in [Settings › Modules](admin-modules.md).

![A hunt with a search and its result](img/hunting-hunt.webp)

1. **Conclude.** Finish the hunt and say what came out.
2. **The tabs.** *Queries* is the search. *Evidence* is the proof. *Notes and findings* is your diary. *Timeline* shows who did what.
3. **VQL.** The search text. VQL is the search language of VEYRS.
4. **Run.** Search now, in the time chosen on the left. The result appears below.
5. **Pin result as evidence.** Keep this result as proof.
6. **Open in editor.** Put a search that belongs to this hunt back into the box.

## What it is for

Everything about one idea stays on this page. Another person can continue your work tomorrow, and can see why you decided something.

## Search and keep the proof

1. Write a search in **VQL**, or click **Open in editor** next to a linked query.
2. Choose the time, for example **Last 7 days**.
3. Click **Run**. A table with the result appears.
4. Click **Pin result as evidence**.
5. Write a title and a note, and click **Pin**. VEYRS searches again and keeps up to 500 lines. They do not change any more.
6. Click **Link to hunt** if you want to use the same search again here.

**Save query** keeps the search for other hunts too. See [Saved queries](hunting-saved.md).

## Read the proof

![The proof kept in this hunt](img/hunting-hunt-evidence.webp)

1. **Evidence.** The title and the note. Click the line to see the kept lines.
2. **Rows.** How many lines were kept.
3. **Pinned.** The day and the hour.

When you open it, **Checksum verified** means that nobody has changed the proof.

## Write notes

![The notes of the hunt](img/hunting-hunt-notes.webp)

1. **Add a note.** Write what you did or what you learned.
2. **Note or Finding.** Choose *Finding* for something important.
3. **Add.** The note appears below, with your name and the time.

## Finish the hunt

![The window to finish a hunt](img/hunting-hunt-conclude.webp)

1. **Outcome.** What came out: *True positive*, *No finding* or *Inconclusive*.
2. **Case severity.** How serious it is. It is used only when you open a case.
3. **Summary.** One or two sentences for people who were not there.
4. **Open a case.** Tick it if something bad happened and somebody must act. It works only with *True positive*.
5. **Conclude.** The hunt is finished. **Reopen** starts it again.

> [!WARNING]
> **Delete** removes the hunt with its searches, its proof and its notes. You cannot get them back. Use **Conclude** to finish a hunt.

## If something does not look right

| You see | Do this |
|---|---|
| **Query error** | Read the text next to it. It says which word VEYRS does not understand |
| 0 rows | Choose a longer time. Check the names in the search |
| **Checksum mismatch** | The kept proof was changed. Do not use it, and tell an administrator |
| The case was not opened | Choose *True positive*. The cases module must be on too |
