---
title: Asset sources
purpose: Lists of devices that somebody else keeps, and that VEYRS reads so that you do not have to type each device.
version: current
status: Verified
---

# Asset sources

> **Where to find it:** Settings › Data intake › Asset sources
>
> **Who can use it:** the *Security Manager* can test and sync a source. Only an administrator adds, changes or deletes one.

![The connected device lists](img/admin-sources.webp)

1. **New….** Three kinds of source: a file, another system that answers with data, or NetBox. The SATOM source appears by itself.
2. **State.** *Enabled* sources are read. *Disabled* ones are not.
3. **Last sync.** The last time VEYRS read it, and a red mark if the last try failed.
4. **Test, Sync, Records, Logs.** Check the connection, read it now, see what it brought, see its history.
5. **Edit, Clear data, Delete.** Change the source, empty it or remove it.

## What it is for

VEYRS must know your devices to find their problems. Many companies already have a list. It can be in **NetBox**, a program for networks. It can also be in a **CMDB**, the official list of equipment. A source reads that list again and again, so your [Inventory](assets.md) stays up to date.

## Connect NetBox

1. Ask the NetBox administrator for the address and an **API token**. This is a key that lets VEYRS read.
2. Click **New NetBox (DCIM / IPAM)**.

![The form of a NetBox source](img/admin-sources-netbox.webp)

1. **Base URL.** The address of NetBox.
2. **API token.** The key. VEYRS stores it encrypted and never shows it again.
3. **By template / By API selection.** Two ways to choose the data. Take *By template*.
4. **Use the standard devices template.** Fills in the normal fields for you.
5. **What syncs.** The list that is read, with a filter. *status=active* reads only active devices.

To finish:

1. Choose how often in **Sync automatically** and click **Save**.
2. VEYRS starts to read. Follow it in [Jobs](jobs.md).

NetBox devices go into the inventory at once.

## Choose the devices of SATOM

SATOM is a product that manages network equipment and Linux servers. It keeps them in groups called **ADOM**, one for each kind of product. When [SATOM is connected](admin-satom.md), it sends its list, and a source called *SATOM* appears here. Nothing is imported until you choose.

1. In the row of SATOM, click **Choose devices**.

![Choosing the devices of SATOM](img/admin-sources-satom.webp)

1. **Every device of every ADOM.** Imports everything, also what is added later.
2. **Choose ADOMs and devices.** Shows the list.
3. **Filter.** Finds a device by its name, address or model.
4. **An ADOM.** Tick it to import all its devices, also the ones added later.
5. **A device.** Tick only the ones you want.

Then click **Save**. The chosen devices are in the inventory at once. When something changes in SATOM, they change here too.

## Accept the records of other sources

The other sources do not change the inventory alone. You look first. To put a record into the inventory is called **promote**.

![The records waiting for your decision](img/admin-sources-records.webp)

1. **Search and filters.** Find the records you want.
2. **Create an asset for each record that matches none.** Tick it if new devices may be added.
3. **Promote selected.** Put the ticked records into the inventory. The button next to it takes all.
4. **Match.** *matched* means the device is already in the inventory. *unmatched* means it is new.

> [!WARNING]
> **Clear data** has two options. *Data only* empties the source. The second option also deletes the devices the source created. VEYRS asks you to type the short name of the source first.

## What the words mean

| Word | Meaning |
|---|---|
| **Inert** | The source is on, but it has nothing to read. Open **Edit** and choose the data |
| **Collects** | Which fields are read |
| **Overrides** | Fields that you connected by hand to a column of the other list |
| **Last attempt failed** | Put the mouse on it to read the reason |

## If something does not look right

| You see | Do this |
|---|---|
| **Last attempt failed** | Click **Test**. If the key is refused, ask for a new one and enter it in **Edit** |
| The sync worked, but the inventory did not change | Open **Records** and promote them |
| A file source has no schedule | This is normal. A file is read when somebody sends a new one |
| There is no SATOM source | SATOM has not sent its list yet. In SATOM, press **Send now** on the VEYRS card of *Settings › Integrations* |
| Devices have no team | See [Import teams](admin-teamimport.md) |
