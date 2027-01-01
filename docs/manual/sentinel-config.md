---
title: Sentinel settings
purpose: How much Sentinel may do alone, on which devices, and the button that stops it.
version: current
status: Verified
---

# Sentinel settings

> **Where to find it:** Settings › Policies & automation › Sentinel
>
> **Who can use it:** only an *Organization Administrator* can change them.
>
> **If you do not see it:** an administrator turns on *Sentinel* in [Settings › Modules](admin-modules.md).

![The mode and the emergency button](img/sentinel-config.webp)

1. **Disarm (kill switch).** Stop at once. Sentinel then proposes nothing and does nothing. If it is stopped, the button is **Arm the response engine**.
2. **Operating mode.** How much Sentinel may do. The table below explains it.
3. **Apply.** Use this mode now.

## What it is for

Here you decide how much you trust the machine. Start with **Alert only**: Sentinel watches and tells you. Give it more freedom when its proposals are good.

> [!WARNING]
> **Disarm** and **Arm** work at once, without a question. In the mode **Ultra high**, Sentinel blocks without asking a person. It can also stop good visitors. You must type a sentence before it starts.

## What the modes mean

| Mode | Meaning |
|---|---|
| **Alert only** | It only tells you |
| **Alert and block** | It proposes blocks, and a person approves them |
| **High** | It reacts earlier |
| **Ultra high** | It blocks alone |
| **Custom** | Somebody changed single values |

## Say what each action needs

Click the tab **Action policies**.

![The rules for each action](img/sentinel-config-policies.webp)

1. **Enabled.** If this action may be used.
2. **Level.** 0 only watches. 1 recommends. 2 needs one approval. 3 works alone.
3. **Score floor.** The lowest score for this action.
4. **TTL (min).** After this number of minutes, the action ends by itself.
5. **Save.** Each line has its own button.

## Add a device

Click the tab **Devices**.

![The devices of Sentinel](img/sentinel-config-devices.webp)

1. **Add device.** Write its name, its address and its product.
2. **Events name.** The name that the device uses in its own records. It must be exactly the same.
3. **Capability check.** If Sentinel can work with it.
4. **Check now.** Ask for a new check. It only reads.

## What the other tabs do

| Tab | What you do there |
|---|---|
| **Metrics endpoint** | Connect the system that measures your servers |
| **SATOM peer** | Tell VEYRS about SATOM, so that only one of them reacts |
| **FortiGate list** | Get an address with the blocked sources, for your firewall to read |
| **All settings** | All values, and the list of addresses that nobody may block |

> [!TIP]
> Write your own addresses and those of your partners in the never-block list first.

## If something does not look right

| You see | Do this |
|---|---|
| **never verified** | Click **Check now** and wait a minute |
| **Custom** and you did not expect it | Read which values differ, or choose a mode and click **Apply** |
| The firewall cannot read the list any more | Somebody clicked **Rotate token**. Copy the new address into the firewall |
