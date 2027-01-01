---
title: Asset catalog
purpose: The words your company uses to describe its devices. Explain them once, so everybody chooses the same way.
version: current
status: Verified
---

# Asset catalog

> **Where to find it:** Settings › Policies & automation › Asset catalog
>
> **Who can use it:** everybody who can read assets. Only an *Organization Administrator* can save changes.

![The values for data and exposure](img/asset-catalog.webp)

1. **Save.** Keeps all changes of this page.
2. **Data classification.** Four levels that say how secret data is.
3. **What it means here.** Your own explanation. People see it when they edit an asset.
4. **Exposure.** Who can reach a device: the Internet, partners, your network or nobody.

## What it is for

Two people can understand "Confidential" in two ways. Write here what each word means in your company, with examples. Then the information in the [Inventory](assets.md) is the same for all teams.

The **Risk weight** is fixed. A higher number gives a higher risk to the problems of that device.

## Explain a level in your own words

1. Find the level, for example **Restricted**.
2. Write one or two clear sentences in **What it means here**. Name real examples: salaries, card data.
3. Click **Save**.
4. Open an asset and click **Edit**. Your text is behind the small "i".

## Keep the list of tags

![The tags and the protections](img/asset-catalog-tags.webp)

1. **Tags.** One tag on each line. After the bar `|` you can write what it means.
2. **Compensating controls.** Protections in front of a device, and how much each one lowers the risk.
3. **Business services.** This list has its own page: [Business services](bizservices.md).

A **tag** is a small label that you put on an asset, for example `pci | Works with card data`.

> [!NOTE]
> When you remove a tag from this list, assets that have it keep it. The list only decides what people can choose.

## What the controls mean

| Control | In simple words |
|---|---|
| **WAF** | A filter in front of a website |
| **IPS** | A device that stops known attacks on the network |
| **EDR** | A guard program on the computer |
| **Network Segmentation** | The device is in a separate part of the network |
| **MFA** | People need a second proof to sign in, for example a phone |
| **Not Reachable** | Nobody can reach the weak part |
| **Vendor Mitigation Applied** | You did the temporary steps of the maker |
| **Config Workaround** | A setting switches the weak part off |

## If something does not look right

| You see | Do this |
|---|---|
| You cannot save | Ask an *Organization Administrator* |
| **KEV floor** next to *Internet* | It is a rule: holes that criminals use now always get a high risk there |
| A tag is not in the asset window | Write it here on its own line and click **Save** |
