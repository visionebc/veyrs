---
title: Vendor advisories
purpose: Security notices of the makers of your products. VEYRS checks which of your devices they touch.
version: current
status: Verified
---

# Vendor advisories

> **Where to find it:** Intelligence › Vendor advisories
>
> **Who can use it:** everybody who can read vulnerabilities. To add one you need a role that can change findings and read the inventory, for example *Security Engineer*.

![The list of advisories](img/advisories.webp)

1. **Add advisory.** Enter a new one.
2. **Filters.** Search by a word, or show only some of them.
3. **The title.** Click it to open the advisory.
4. **TLP.** With whom you may share it.
5. **Affected.** How many of your devices have the problem.
6. **In VEYRS.** If the advisory already became work for a team.

## What it is for

An **advisory** is a message of a maker: "this version has a problem, install that one". It often arrives by e-mail, before the public lists have it. Paste the message here. VEYRS tells you in seconds which of your devices are affected.

## Add an advisory

![The form, filled from the pasted text](img/advisories-new.webp)

1. **Paste the advisory.** Put the text of the e-mail or web page here.
2. **Read the text.** VEYRS fills the form. It does not use an AI model.
3. **Title.** Check it, like every field below.
4. **CVEs.** The numbers of the holes. It can be empty if there is no number yet.
5. **Severity.** How bad the maker says it is.
6. **TLP.** Choose the same mark as in the message.

Then go down to the versions:

![The versions and the check of your devices](img/advisories-check.webp)

1. **Product.** The name of the product. There is one line for each group of versions.
2. **Fixed in.** The first version without the problem.
3. **Add a row.** Add another group of versions.
4. **Check the inventory.** See which devices are affected. Nothing is saved.
5. **Add advisory.** Save it.
6. **Inventory check.** The result: every device with its version.

If VEYRS says "This advisory is already recorded", click **Update it** to replace the old text.

## Turn it into work

![The page of one advisory](img/advisories-item.webp)

1. **Check the inventory again.** Repeat the check. Before the first time, this button is called **Integrate with VEYRS**.
2. **Affected assets.** Your devices with this product.
3. **Verdict.** If the device has the problem.
4. **Finding in VEYRS.** The state of the work for this device.
5. **Advisory.** The facts of the message.
6. **Findings.** Links to the work.

Do this:

1. Open the advisory.
2. Click **Integrate with VEYRS**.
3. VEYRS makes one finding and one ticket for each affected device. If they exist already, it uses those.
4. Follow the work in [Findings](findings.md) and [Tickets](tickets.md).

## What the words mean

| Word | Meaning |
|---|---|
| **Affected** | The version of the device is in the list of bad versions |
| **Version unknown** | You have the product, but VEYRS does not know the version. No finding is made |
| **Not affected** | The version is good |
| **TLP:CLEAR** | You may share it with everybody |
| **TLP:GREEN** | Only inside your professional community |
| **TLP:AMBER** | Only people who need it, in your company and its customers |
| **TLP:AMBER+STRICT** | Only people who need it, in your company |
| **TLP:RED** | Only the people who received it |

## If something does not look right

| You see | Do this |
|---|---|
| "No affected-version table was recognised" | Write the versions by hand with **Add a row** |
| A field is wrong after **Read the text** | Correct it before you save |
| *Version unknown* | Add the version of the product in the [Inventory](assets.md), then check again |
| Your device is missing | Compare the name in **Product** with the name in your inventory |
