---
title: Event search
purpose: Search everything your systems wrote down, such as sign-ins, blocked traffic and attacks. Use it to see what really happened.
version: current
status: Verified
---

# Event search

> **Where to find it:** Security operations › Event search
>
> **Who can use it:** everybody who can read events, such as *SOC Analyst*, *Detection Engineer* and *Security Manager*. You cannot change an event here.
>
> **If you do not see it:** an administrator turns on *Security events* in [Settings › Modules](admin-modules.md).

![Search for failed sign-ins on one server](img/events.webp)

1. **VQL query.** Write here what you look for. **VQL** is the search language of VEYRS.
2. **Time range.** How far back you look. *Custom range* opens two boxes, **Earliest** and **Latest**.
3. **Recent queries.** Your last searches. Choose one to use it again.
4. **Run.** Starts the search. The keys Ctrl+Enter do the same.
5. **Filter fields.** Find the name of a field. Click a field to put it into your query.
6. **A result.** Click the line to see everything about that event.

## What it is for

An **event** is one line that a system writes when something happens. Examples are a sign-in, a wrong password or a blocked connection. All your systems send their events to VEYRS. Open this screen when you ask *who did what, where and when?*

## Find failed sign-ins on a server

1. Open **Security operations › Event search**.
2. Type `event.outcome=failure host.name=files-transfer` in **VQL query**.
3. Choose **Last 24 hours** in **Time range**.
4. Click **Run**. The number of rows and the table appear under the query.
5. Click a line. The window **Event detail** opens.

![The details of one event](img/events-detail.webp)

1. **Message.** What happened, in one sentence.
2. **Asset.** The device in your inventory, if VEYRS knows it.
3. **Normalized document.** The same event with the standard field names. You can use every one of these names in a query. **Raw record** under it is the original line.

## Count and draw

Add a second part after the sign `|`. It works on the result of the first part.

- `event.outcome=failure | stats count by user.name` counts the failures of each person.
- `event.outcome=failure | timechart count` draws them over time.
- `event.outcome=failure | fields ts, user.name, message` shows only three columns.

## How to write a query

| You type | It finds |
|---|---|
| `user.name=charlie.weber` | Events of this person |
| `user.name=charlie*` | Names that begin with *charlie*. The star means "anything" |
| `source.ip=203.0.113.0/24` | Every address of this network |
| Two conditions with a space | Events where both are true |
| `OR` between two conditions | Events where one of them is true |
| `NOT` before a condition | Events where it is not true |

## If something does not look right

| You see | Do this |
|---|---|
| **Query error** | Look at the sign `^` in the message. It shows the place of the mistake |
| **No events match** | Choose a longer **Time range**. Then check that the system still sends in [Sources health](event-sources.md) |
| **Truncated** | There are too many results. Choose a shorter time or add a condition |
| A click on a line opens nothing | The line is a count, not one event. Remove the second part of the query |
| A column is missing | Click **Columns** above the table and tick it |
