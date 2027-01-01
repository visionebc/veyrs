---
title: AI Assistant
purpose: Ask a question in your own words and get an answer from the data of VEYRS.
version: current
status: Verified
---

# AI Assistant

> **Where to find it:** Intelligence › AI Assistant
>
> **Who can use it:** roles with the right to use the assistant, for example *Security Manager*, *Security Engineer* or *SOC Analyst*. A person who sees only some teams cannot use it.

![A question and its answer](img/ai.webp)

1. **Tabs.** **Ask** gives a written answer. **Natural-language search** gives a list.
2. **The question.** Write it here, in your own words.
3. **Ask.** Send the question.
4. **The answer.** The line below it says which model wrote it.
5. **VEYRS data behind this answer.** Click it to see the facts the answer uses.

## What it is for

Use the assistant when you know what you want to know, but not where to find it. For example: "Which devices should we fix first?" It only reads what you may read. It never changes anything.

> [!WARNING]
> An AI model can be wrong. Before you decide something important, open **VEYRS data behind this answer** and compare.

## Ask a question

1. Open **Intelligence › AI Assistant**.
2. Write one question. Name the device or the CVE if you can.
3. Click **Ask** and wait. It can take a minute.
4. Read the answer and check the facts behind it.

Good questions:

- Which devices on the internet have a problem that criminals use?
- What is CVE-2021-41773 and do we have it?
- What should the Web Team do this week?

## Get a list instead of a text

![A question turned into a list](img/ai-search.webp)

1. **Examples.** Click one to try it.
2. **Your sentence.** Describe the list you want.
3. **Search.** Start the search.
4. **Compiled query.** How VEYRS understood you. Check it first.
5. **The list.** The records that match, with severity and risk.

Do this:

1. Click **Natural-language search**.
2. Write what you want, for example "critical findings on the internet".
3. Click **Search**.
4. If the line above the list is not what you meant, use other words.

## What the words mean

| Word | Meaning |
|---|---|
| **Capabilities** | The kinds of help the assistant can give |
| **via** | The model that answered |
| **Severity** | How bad a problem is in general |
| **Risk** | How bad it is for you, from 0 to 100 |

## If something does not look right

| You see | Do this |
|---|---|
| The answer is short and has only facts | No model is available now. VEYRS answered with its own data. The facts are correct |
| The answer is refused | A rule of your company stopped it. The reason is in [AI providers & policy](aiconfig.md) |
| The answer does not know a device | You may not have the right to read it, or the name is different in the [Inventory](assets.md) |
| The list is not what you wanted | Use simple words: a severity, a team, "internet", "exploited" |
