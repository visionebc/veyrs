---
title: One threat object
purpose: What VEYRS knows about one attacker, campaign or bad program, and how it is connected with the others.
version: current
status: Verified
---

# One threat object

> **Where to find it:** Security operations › Threat intelligence › Threat objects, then click a name
>
> **Who can use it:** *Security Manager* can read. *SOC Analyst* and *Detection Engineer* can change. Only an *Organization Administrator* can delete.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![One threat object with its relationships](img/tip-object.webp)

1. **Graph.** A drawing of the connections.
2. **Add relationship.** Connect it with another object or an indicator.
3. **Delete.** Remove the object and its connections.
4. **Relationships.** What it uses, what it attacks and who is behind it.

## What it is for

One address says little. This page shows the whole picture: this group uses this program, and the program talks to this address. If you see one of them in your company, you know what else to look for.

## Follow the connections

1. Read **Relationships** from left to right, for example *uses* or *attributed-to*.
2. Click a name to open it.
3. Click **Graph** to see everything in one drawing. See [Threat graph](tip-graph.md).
4. When you reach an address or a file, look at its **Sightings**. They tell you if it was in your company.

## Connect two objects

1. Open the second object and copy its **STIX id**. This is its long unique name.
2. Go back to the first object and click **Add relationship**.
3. Choose the **Direction**: *This object → other* or *Other → this object*.
4. Choose the **Relationship**, for example *uses*.
5. Paste the id in **Other STIX id**.
6. Click **Add**. The connection appears in the list and in the drawing.

> [!WARNING]
> **Delete** removes the object and all its connections. You cannot get them back.

## What the relationships mean

| You see | Meaning |
|---|---|
| **uses** | The group works with this program or method |
| **attributed-to** | People believe that this group is behind it |
| **targets** | It attacks this |
| **indicates** | This trace points to it |
| **communicates-with** | The program talks to this address |
| **variant-of** | A new version of an older program |
| **related-to** | They are connected, but nobody says how |

## If something does not look right

| You see | Do this |
|---|---|
| **This id is not stored in this tenant.** | You copied a wrong id, or the other object is not in VEYRS. Copy it again from its page |
| No relationships | Add the first one, or wait for the next delivery of a [feed](tip-feeds.md) |
