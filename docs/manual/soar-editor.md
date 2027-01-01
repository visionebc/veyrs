---
title: Playbook editor
purpose: The drawing of one playbook. You add steps, connect them, test the drawing and publish it.
version: current
status: Verified
---

# Playbook editor

> **Where to find it:** Security operations › Playbooks, then click a name
>
> **Who can use it:** *Security Manager*, *SOC Analyst* and *Auditor* can read. *Detection Engineer* can change.
>
> **If you do not see it:** an administrator turns on *Security orchestration (SOAR)* in [Settings › Modules](admin-modules.md).

![The drawing of a playbook](img/soar-editor.webp)

1. **Validate.** Check if the drawing is complete.
2. **Save draft.** Keep your changes. They do not run yet.
3. **Publish.** Make a new version. From now on, this one runs.
4. **The tabs.** The drawing, the rules that start it, and the old versions.
5. **Steps.** Everything that a playbook can do. Click one to add it.
6. **The chosen step.** Its name and its details.

## What it is for

Here you decide what happens, and in which order. Each box is one step. The lines show the way. You can try things safely: until you click **Publish**, the old version runs.

## Add a step

1. Click a step in **Steps**. A new box appears.
2. Drag the box to a free place.
3. Drag from the dot on the right edge of a box to the next box. A line connects them.
4. Click the new box and fill in its details.
5. Click **Apply**.
6. Click **Validate**. Wait for **The draft validates.**
7. Click **Save draft**.

## Make it the version that runs

1. Click **Publish**.
2. Write in **Notes** what you changed.
3. Confirm. The number of the version goes up by one.

> [!WARNING]
> If the playbook is switched on, the new version works with real alerts at once. Put an approval before each step that changes something.

## Go back to an old version

![The list of versions](img/soar-editor-versions.webp)

1. **Version.** The number.
2. **Published.** When, and by whom.
3. **Notes.** What was changed.
4. **Diff with draft.** Shows the differences. **Copy into draft** next to it takes the old version back into the drawing.

After **Copy into draft**, click **Publish** to use it.

## What the kinds of steps mean

| Kind | Meaning |
|---|---|
| **Read-only** | Only looks something up |
| **Analytical** | Thinks about what it knows, for example compares |
| **Recommendation** | Tells people what to do |
| **Authorized automated** | Changes something by itself |
| **Requires approval** | Proposes a change to Sentinel. A person must say yes first |

## If something does not look right

| You see | Do this |
|---|---|
| **Validate** shows a list of errors | Each line names a step. Click this box and repair it |
| Your change does not work | You only saved it. Click **Publish** |
| A box has no line to it | Nothing starts it. Connect it, or click **Delete step** |
