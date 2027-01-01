---
title: Business services
purpose: The things your company does with computers, such as the web shop, and if they work well right now.
version: current
status: Verified
---

# Business services

> **Where to find it:** Exposure management › Business services
>
> **Who can use it:** *Security Manager*, *SOC Analyst* and *Executive / CISO* can read it. Adding and changing needs a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Business services* in [Settings › Modules](admin-modules.md).

![The map and the list of business services](img/bizservices.webp)

1. **Add service.** Describe a new service.
2. **Metrics source.** Opens the page that says where the measurements come from.
3. **Service map.** Which service needs which other one. A solid line means that it cannot work without it.
4. **Health.** If the service works now.
5. **Assessment.** The probable reason when it does not work.

## What it is for

A manager does not ask "is server 12 fine?". A manager asks "can customers buy?". A **business service** joins the servers behind one such question.

It also answers a hard question fast: *is this a normal failure or an attack?* VEYRS compares the measurements with the security problems of the same servers.

## Add a service

1. Click **Add service**.
2. Write the **Name** that everybody uses, for example *Web shop*.
3. Choose the **Criticality** and the **Data sensitivity**.
4. Write the **Owner**: the person to call when it stops.
5. Write **Revenue per hour** and the **Currency**, if you know them. They show what a stop costs.
6. Save it. Then open it and add its devices and measurements. See [One business service](bizservices-detail.md).

## What the states mean

| Health | Meaning |
|---|---|
| **Healthy** | It works |
| **Degraded** | It works, but badly |
| **Critical** | It does not work, or almost not |
| **Unknown** | Nothing measures it yet |

| Assessment | Meaning |
|---|---|
| **Healthy** | No failure and no attack |
| **Infrastructure failure** | Something is broken. There is no sign of an attack |
| **Security impact** | It works badly and there are signs of an attack. Call the security team |
| **Under attack, no impact yet** | Signs of an attack, but customers do not feel it |
| **Impacted by a dependency** | Another service that it needs has the problem |
| **Not assessed** | No measurement gave a value |

## If something does not look right

| You see | Do this |
|---|---|
| **Unknown** everywhere | Check the [Metrics source](bizservices-config.md) |
| **Unknown** for one service | Open it and add a measurement with **Add KPI** |
| No line between two services | Open one of them and click **Add dependency** |
| **Last evaluated** is old | Open the service and click **Evaluate now** |
