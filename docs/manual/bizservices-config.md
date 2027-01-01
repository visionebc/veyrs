---
title: Business service metrics
purpose: Where VEYRS gets the measurements of your services, and from which number a service counts as bad.
version: current
status: Verified
---

# Business service metrics

> **Where to find it:** Settings › Exposure management › Business service metrics
>
> **Who can use it:** everybody who can read business services. Only an *Organization Administrator* can save.
>
> **If you do not see it:** an administrator turns on *Business services* in [Settings › Modules](admin-modules.md).

![The settings for the measurements](img/bizservices-config.webp)

1. **Metrics URL.** The address of your measuring system.
2. **Bearer token.** The key to read it, if it needs one. It is stored locked and never shown again.
3. **Degraded below score.** Under this number a service is *Degraded*.
4. **Critical below score.** Under this number a service is *Critical*.
5. **Save.** Keeps the settings.

## What it is for

Many companies have a system that measures all their servers. VEYRS can read the systems *Prometheus* and *VictoriaMetrics*. You connect it here once. Then every [business service](bizservices.md) can use its numbers.

## Connect the measuring system

1. Ask the person who runs it for the address and a key that can only read.
2. Write the address in **Metrics URL** and the key in **Bearer token**.
3. Leave **Verify TLS (trust store)** ticked. VEYRS then checks that it talks to the real system.
4. Click **Save**.
5. Open a service and click **Test** next to a measurement. A value means that it works.

## What the other fields mean

| Field | Meaning |
|---|---|
| **Timeout (seconds)** | How long VEYRS waits for an answer |
| **Keep history (days)** | After this time old measurements are deleted |

## If something does not look right

| You see | Do this |
|---|---|
| **Test** shows a certificate error | Add the certificate of your company in [Trust store](admin-truststore.md) |
| **Test** shows a refused access | Write a new key in **Bearer token** |
| Services change between good and bad all the time | Lower **Degraded below score** a little |
