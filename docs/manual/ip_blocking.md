---
title: Block source IP
purpose: The list of addresses that may not reach you. You add, change and remove them here.
version: current
status: Verified
---

# Block source IP

> **Where to find it:** Network security › Block source IP
>
> **Who can use it:** only *IP Blocker* and *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *IP blocking* in [Settings › Modules](admin-modules.md) and connects a device in [Settings › IP blocking](ip_blocking-config.md).

![The list of blocked addresses](img/ip_blocking.webp)

1. **Add IPs.** Block one or more addresses.
2. **Update.** Read the devices again.
3. **Search.** Find an address, a name, a reason or a person.
4. **State.** The switch turns a block off and on.
5. **Where.** Which device does the work.
6. **Activity (24 h).** How often the address tried in the last day. Click it to see a chart.

## What it is for

An **IP address** is the number of a computer on the Internet. If one attacks you, you can close the door for it. All its traffic is then refused, in the firewall or at Cloudflare. You do not need to know these devices.

## Block an address

![The form to add addresses](img/ip_blocking-add.webp)

1. **Name.** A short name, for example of the attack. It helps you to find it again.
2. **IP addresses.** One on each line, up to 100.
3. **For.** How long. After this time, the block ends by itself.
4. **Requested by.** Who asked for it.
5. **Reason.** Why. Write also the number of the case, if there is one.
6. **Add.** The block works within a minute.

> [!WARNING]
> Behind one address there can be many people, for example a whole company. Check who it is before you block it. Choose a short time if you are not sure.

## Take back a block

1. Find the address.
2. To stop it for a while, click the switch in **State**. The address stays in the list.
3. To end it, click **Remove** and write the reason.

Within a minute, its traffic is no longer refused. The history keeps the line. Choose **Removed or expired** to see it.

To change several at once, tick their boxes. Then click **Deactivate selected** or **Remove selected**.

## What the list shows

| You see | Meaning |
|---|---|
| **Active** | The address is blocked |
| **Inactive** | Somebody switched the block off |
| **No end** | It stays until a person removes it |
| **Also in quarantine on a FortiGate** | The firewall or another person blocked these, not VEYRS |

## If something does not look right

| You see | Do this |
|---|---|
| **Not in force on the device** | Click **Update**. If it stays, ask an administrator to check the connection |
| An address is refused in the form | It is private, or on the never-block list. This protects your own network |
| A client cannot reach your website | Search the address here and in [WAF rules](ip_blocking-waf.md) |
