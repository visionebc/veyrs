---
title: SOAR settings
purpose: The limits for all playbooks, the button that stops them all, and the addresses that let other systems start one.
version: current
status: Verified
---

# SOAR settings

> **Where to find it:** Settings › Policies & automation › SOAR settings
>
> **Who can use it:** only an *Organization Administrator* can change them.
>
> **If you do not see it:** an administrator turns on *Security orchestration (SOAR)* in [Settings › Modules](admin-modules.md).

![The settings of the playbooks](img/soar-config.webp)

1. **Stop all playbooks.** The emergency button.
2. **Concurrent runs.** How many may work at the same time.
3. **Authorized-automated steps also need an approval in front of them.** With this tick, no playbook changes something without a person.
4. **Save.** Nothing in the fields changes before you click it.
5. **New webhook.** Make an address for another system.

## What it is for

A playbook works fast. If it does something wrong, it does it fast too. Here you set the limits before that happens. You also find the button for the bad day.

## Stop everything

1. Click **Stop all playbooks**.
2. Confirm.
3. Each run stops before its next step. No new run can start.
4. Find the cause in [Runs](soar-runs.md).
5. Click **Allow runs again** when it is repaired.

> [!WARNING]
> While the playbooks are stopped, nobody does their work. Tell your team, so that people look at the alerts themselves.

## Let another system start a playbook

A **webhook** is an address that another system calls to tell VEYRS something.

1. Click **New webhook** and give it a name.
2. Copy the secret. You see it only once.
3. Give the secret to the person who sets up the other system.

**New secret** replaces it. The old one stops to work at once.

## What the fields mean

| Field | Meaning |
|---|---|
| **Runs per hour** | More than this do not start. It protects you from an endless circle |
| **Keep finished runs** | After this number of days, the diary of a run is removed |

## If something does not look right

| You see | Do this |
|---|---|
| No playbook starts | Check if they are stopped here |
| Playbooks stop in the middle | A step waits for a yes. Open [Approvals](soar-approvals.md) |
| You lost the secret of a webhook | Click **New secret** and write the new one in the other system |
