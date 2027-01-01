---
title: IP blocking settings
purpose: The firewalls and Cloudflare accounts that do the blocking, and the addresses that nobody may block.
version: current
status: Verified
---

# IP blocking settings

> **Where to find it:** Settings › Policies & automation › IP blocking
>
> **Who can use it:** only an *Organization Administrator* can change them.
>
> **If you do not see it:** an administrator turns on *IP blocking* in [Settings › Modules](admin-modules.md).

![The connected devices and the never-block list](img/ip_blocking-config.webp)

1. **Connect FortiGate.** Add a device. The other buttons do the same for OPNsense and for Cloudflare.
2. **Connection.** *OK* means that VEYRS can talk to it.
3. **Access.** If VEYRS may only read, or also change.
4. **State.** If the device is ready to block.
5. **Check now.** Test the connection again.
6. **Never block.** Addresses and sites that must stay open.

## What it is for

VEYRS does not block anything itself. It asks your firewall or Cloudflare to do it. Here you connect them, once. One device is enough.

> [!TIP]
> Fill in **Never block** first: your own public addresses, your partners and your important websites. Click **Save** there. Private addresses can never be blocked.

## Connect a device

1. Read **Prepare a FortiGate to block destinations**, **Prepare an OPNsense** or **Prepare Cloudflare** on this page. It tells you what to do on the device first.
2. Click the button of your device, for example **Connect FortiGate**.
3. Write a **Name** and the address or the domain.
4. Paste the key or the token that you made on the device. VEYRS never shows it again.
5. Choose **Allow only queries** for a first test.
6. Click **Save and check**. The line shows **OK** or **Failed**.
7. When the test is good, click **Edit** and choose **Allow changes**.

> [!WARNING]
> With **Allow changes**, the blocks that wait for a device start to work. Look at the list of blocked addresses before you choose it.

## Remove a device

1. Take back its blocks in [Block source IP](ip_blocking.md) and [Block destination IP](ip_blocking-destination.md).
2. Click **Remove** in its line.

You can also remove it with its blocks. They then stay on the device, and VEYRS cannot take them back.

## See who did what

**Log** at the end of the page shows each block, each change and each connection. It says when it was, who did it and who asked for it.

## What State means

| You see | Meaning |
|---|---|
| **Ready** | The device can block |
| **Needs attention** | Something is missing on the device. Read the text next to it |
| **Not read yet** | VEYRS has not asked the device yet |

## If something does not look right

| You see | Do this |
|---|---|
| **Failed** | Check the address and the key. A key can be too old, or allowed only from another address |
| Sources work, but destinations do not | Do the steps in the section *Prepare* of your device |
