---
title: Scheduled reports
purpose: Reports that VEYRS makes and sends by e-mail on fixed days, without anybody thinking of it.
version: current
status: Verified
---

# Scheduled reports

> **Where to find it:** Reporting › Schedule
>
> **Who can use it:** everybody who can read reports. Only a *Security Manager*, a *Compliance Officer* or an administrator can send a report to other people.

![The schedules and the reports they made](img/report-schedule.webp)

1. **New schedule.** Plan a report.
2. **When.** The day and the time of the report.
3. **Next run.** The next date. *Paused* means that it waits until you continue it.
4. **Last run.** The last date, and if it worked.
5. **Actions.** Send it now, pause it, continue it or delete it.
6. **History.** Every report that was made. **Download** gives you the same file again.

## What it is for

Some people want the same report every Monday. Plan it once here, and nobody has to remember it. VEYRS makes the file on time and sends it by e-mail. The people also get a message in their [Notifications](notifications.md).

## Plan a report

![The form for a new schedule](img/report-schedule-new.webp)

1. **Name.** A name that your readers understand.
2. **Report.** One of the reports of the [Report catalogue](dashboards-reports.md).
3. **Format.** *PDF* for reading, *Excel* for working with the numbers.
4. **Frequency.** Every day, week or month.
5. **Time.** The hour in your own time zone.
6. **Recipients.** The people who get it.

Follow these steps:

1. Click **New schedule**.
2. Type a **Name**, for example *Weekly summary for the management*.
3. Choose the **Report** and the **Format**.
4. Choose the **Frequency**. For *Weekly* you also choose the day of the week. For *Monthly* you choose a day from 1 to 28.
5. Choose the **Time**.
6. Tick the people in **Recipients**, if you see that list. Without it, the report goes to you only.
7. Click **Schedule report**. The new line shows the date in **Next run**.

## Test a schedule

1. Find the line and click **Run now**.
2. Wait until the new line appears in **History**.
3. Click **Download** and read the file.

> [!WARNING]
> **Run now** sends the report to all its recipients at once. **Delete** removes the schedule immediately and does not ask first. To stop it for some time, use **Pause**.

## What the words mean

| Word | Meaning |
|---|---|
| **ok** | The report was made |
| A red word | It did not work. Put the mouse on it to read why |
| **Paused** | Nothing is sent until you click **Resume** |
| **Delivered** | How many messages went out. One person can get two: one by e-mail and one in VEYRS |

## If something does not look right

| You see | Do this |
|---|---|
| The report is in **History**, but no e-mail came | Look in the spam folder. Then ask an administrator if e-mail works in VEYRS |
| The e-mail has no file | The file is larger than 10 MB. Download it from **History** |
| A schedule is **Paused** and nobody did it | Its owner may have lost the right to read reports. Make a new one with your account |
| You do not see the schedule of a colleague | You see only your own, unless you may send reports to others |
