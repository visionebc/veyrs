---
title: XDR connectors
purpose: Connects VEYRS with other security products, so that their alarms come here too. It also has the limits for attack chains.
version: current
status: Verified
---

# XDR connectors

> **Where to find it:** Settings › Data intake › XDR connectors
>
> **Who can use it:** everybody who can read XDR can look. Only administrators add or change a connector.
>
> **If you do not see it:** an administrator turns on *XDR* in [Settings › Modules](admin-modules.md).

![The connected products](img/xdr-config.webp)

1. **Add connector.** Connect a new product.
2. **Credentials.** *Stored* means that VEYRS has the key. *Missing* means that it cannot sign in.
3. **Status.** The result of the last time VEYRS asked for data.
4. **Pull now.** Asks for new alarms at once. **Edit** and **Delete** are next to it.
5. **Correlation.** The limits that decide what becomes a chain.

## What it is for

A **connector** is a link to a security product that you already use. VEYRS can read from Microsoft Defender, CrowdStrike and Wazuh. You do not need a connector to use XDR. It also works with the events of your [sources](event-sources.md).

## Connect a product

1. Ask the administrator of the product for a key that can only read.
2. Click **Add connector**.
3. Fill in the form and click **Save**.
4. Click **Pull now** and look at **Status**. It must be *OK*.

![The form for a connector](img/xdr-config-add.webp)

1. **Vendor.** The product. The boxes under it change with your choice.
2. **Name.** Your own name for it.
3. **client_secret.** The secret key. VEYRS encrypts it and never shows it again.
4. **Poll every (minutes).** How often VEYRS asks for new alarms.
5. **Enabled.** Without this tick, VEYRS does not ask.

## Change what becomes a chain

| Setting | Meaning |
|---|---|
| **Correlation window (hours)** | How close together the signs must be |
| **Domains a chain needs** | From how many areas the signs must come |
| **Hosts for lateral movement** | On how many computers one account must sign in |
| **Failures before a success is suspicious** | How many wrong passwords come before the good one |

Click **Save** after a change. Small numbers find more, but give more false alarms.

> [!WARNING]
> **Delete** removes the connector and its key. The events that VEYRS already has stay.

## If something does not look right

| You see | Do this |
|---|---|
| *Not configured* | The key is missing. Click **Edit** and add it |
| *Error* | The key is wrong or too old, or the product does not answer. Ask for a new key |
| *Rate limited* | VEYRS asked too often. Write a higher number in **Poll every (minutes)** |
| *Never pulled* | Click **Pull now** or wait a few minutes |
