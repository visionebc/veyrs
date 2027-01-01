---
title: One business service
purpose: The state of one service, the reason for it, and the devices and measurements behind it.
version: current
status: Verified
---

# One business service

> **Where to find it:** Exposure management › Business services, then click a service
>
> **Who can use it:** *Security Manager*, *SOC Analyst* and *Executive / CISO* can read it. Changing needs a *Security Manager*. Only an *Organization Administrator* can delete.
>
> **If you do not see it:** an administrator turns on *Business services* in [Settings › Modules](admin-modules.md).

![The state of the web shop](img/bizservices-detail.webp)

1. **Evaluate now.** Measures the service at once. VEYRS also does it by itself every few minutes.
2. **Edit.** Change the name, the owner or the importance.
3. **Delete.** Remove the service.
4. **The numbers.** The health from 0 to 100 and how much of the day it worked. The last number is what a stop costs per hour.
5. **Assessment.** The probable reason, with the facts behind it.
6. **Health score over time.** Each point is one measurement. A deep hole is a stop.

## What it is for

Open this page when somebody says "the shop is slow". In one minute you see since when, and if it looks like a failure or an attack. Read **Assessment** first.

## Tell VEYRS what belongs to the service

![Measurements, devices and other services](img/bizservices-detail-parts.webp)

1. **Add KPI.** Add a measurement.
2. **Test.** Try the measurement now and see its value.
3. **Add asset.** Add a device that the service needs.
4. **Add dependency.** Say which other service it needs.

A **KPI** is a number that says how well something works. Example: the seconds to open a page.

To add a measurement:

1. Click **Add KPI** and write a **Name**.
2. Write the **Query**. This is the question to your measuring system. Ask the person who runs it.
3. In **Bad when the value is**, choose if a high or a low value is bad.
4. Write the limits **Warning** and **Critical**.
5. Save it and click **Test**.

> [!TIP]
> The easy way to add a device: open it in the [Inventory](assets.md), click **Edit** and choose the **Business service**. It then appears here as *from the asset record*.

## What the parts mean

| Part | Meaning |
|---|---|
| **Critical component** | The service stops without this device |
| **Supporting** | The device helps, but the service can work without it |
| **hard** | The service cannot work without the other service |
| **soft** | It works without it, but worse |
| **Security exposure** | The open problems on all devices of the service |

> [!WARNING]
> **Delete** removes the measurements and the history of the service. The devices stay in the inventory.

## If something does not look right

| You see | Do this |
|---|---|
| **Test** shows an error | Check the **Query**, then the [Metrics source](bizservices-config.md) |
| Health is good, but customers complain | You do not measure the right thing. Add another measurement |
| The number of findings is too small | Add the missing devices |
