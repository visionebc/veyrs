---
title: Settings
purpose: Everything an administrator prepares once, in five groups, and in which order to do it.
version: current
status: Verified
---

# Settings

> **Where to find it:** the word **Settings** at the foot of the menu
>
> **Who can use it:** you see only the pages that your role may open. Most of them are for the *Organization Administrator*.

![The Settings screen](img/settings.webp)

1. **Settings.** Opens this screen.
2. **Search settings.** Write a word, for example *password*. The menu shows only the pages about it.
3. **The groups.** Click one to open or close it.

## What it is for

Here you tell VEYRS how to work: where the devices come from, who can enter, and what happens on its own. You do most of it once. People who only repair devices do not need this part.

## Prepare a new installation

Do it in this order. Each step needs the one before.

1. **Your company.** Write its name and language in [Organization](admin-org.md).
2. **The teams.** Add the groups of people who do the work in [Teams](admin-teams.md).
3. **The people.** Create an account for each person in [Users](admin-users.md) and choose a role.
4. **The devices.** Add them by hand in [Inventory](assets.md), or connect the system that already has them in [Asset sources](admin-sources.md).
5. **The knowledge about holes.** Look in [Threat intel feeds](feeds.md) that every source shows a recent date.
6. **The deadlines.** Decide how many days a team has in [SLA & Policies](policies.md).
7. **The scanner.** Let VEYRS look at the devices in [Vulnerability scanner](scanner.md), or bring the results of another scanner in [Data sources](integrations.md).
8. **The extra parts.** Turn on what you need in [Modules](admin-modules.md). Start with few.

After this, the first [Findings](findings.md) appear.

## What the groups mean

| Group | What is inside |
|---|---|
| **Data intake** | How devices, problems and tickets come into VEYRS |
| **Intelligence & AI** | The sources about security holes, and the AI models |
| **Policies & automation** | Deadlines, responsibilities, risk numbers, and what happens on its own |
| **Access** | Who can enter, and what each person may do |
| **Platform** | The installation itself: network, certificates, programs and updates |

More groups can appear when an administrator turns on a module.

## If something does not look right

| You see | Do this |
|---|---|
| **Settings** shows only a few pages | Your role does not include the others. Ask an administrator |
| You do not find an option | Use **Search settings**. It also finds words inside the pages |
| A change has no effect | Many changes work from the next run. Look at [Jobs](jobs.md) for the last run |
