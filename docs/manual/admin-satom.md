---
title: SATOM
purpose: Connect SATOM with VEYRS, so that SATOM tells VEYRS which programs and devices it has, puts the VEYRS client on its Linux servers, and can be checked for security holes.
version: current
status: Verified
---

# SATOM

> **Where to find it:** Settings › Data intake › SATOM
>
> **Who can use it:** people who can read agents can see it. Only an administrator changes it.

![The connection with SATOM](img/admin-satom.webp)

1. **Enabled.** The switch of the connection.
2. **SATOM addresses.** The address of each SATOM server. Only these may report.
3. **Linux servers of SATOM.** Whether SATOM may put the VEYRS client on its Linux servers.
4. **Last report.** When SATOM last sent its list, and how many programs were in it.
5. **New pairing code.** Makes a new secret code for the connection.
6. **Profile and Schedule.** How deep and how often VEYRS scans SATOM.
7. **SATOM permission.** Whether SATOM allows the scan.

## What it is for

SATOM is a separate product that manages network and security equipment. If your company does not use it, you do not need this page. If it does, SATOM is also a server with programs that can have holes. This connection puts it in the same list as your other devices.

## Connect SATOM

1. Tick **Enabled**.
2. Write the addresses in **SATOM addresses**, with commas between them.
3. Click **Save**. A window shows the **pairing code**, a secret that joins the two products.
4. Copy the code now. It is shown only once.
5. In SATOM, open **Settings › Integrations › VEYRS**. Turn it on, enter the address of VEYRS and paste the code.
6. Come back here later. **Last report** shows a date when it works.

## Bring the devices of SATOM into the inventory

SATOM sends the list of its devices by itself. Nothing is imported until you choose. Click **Choose which devices of SATOM are imported** and follow [Asset sources](admin-sources.md).

## Allow the Linux servers of SATOM

SATOM also manages Linux servers. It can install on them the small VEYRS program that reports their installed packages. That program is called the **client**.

1. Tick **Linux servers of SATOM** and click **Save**.
2. In SATOM, open the server and look for the **VEYRS** card. Click **Install client**.
3. The server appears in your [Inventory](assets.md), with its packages and their problems.

From the same card SATOM can update or remove the client, and ask for a scan of the server.

> [!WARNING]
> With this switch on, whoever has the pairing code can add servers and start scans of them. Turn it on only if you use it.

## Scan SATOM

1. In **Nuclei scans of SATOM**, tick **Enabled**. **Nuclei** is the name of the scan tool.
2. Choose the **Scanner**, the **Profile** and the **Schedule**. Click **Save**.
3. In SATOM, somebody must allow the scan once.
4. When **SATOM permission** says *Allowed by SATOM*, click **Scan now** or wait for the schedule.

> [!WARNING]
> **New pairing code** stops the old code at once. SATOM cannot report until you paste the new one there.

## What the permission means

| You see | Meaning |
|---|---|
| **Not requested** | The scan is off here |
| **Waiting for SATOM to allow it** | Somebody must allow it in SATOM |
| **Allowed by SATOM** | VEYRS may scan |
| **Revoked by SATOM** | SATOM took the permission back. Nothing is scanned |

## If something does not look right

| You see | Do this |
|---|---|
| **Last report** is empty or old | Check the address and the code in SATOM. If in doubt, make a new code |
| **Blocked** | Active scanning is off. See [Scanning](admin-scanning.md) |
| There is no scanner to choose | Add one in [Scanning agents](admin-agents.md) |
