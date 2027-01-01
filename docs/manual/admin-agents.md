---
title: Scanning agents
purpose: The small programs that test your devices for VEYRS, the devices they may test, and the Linux servers that report their installed programs.
version: current
status: Verified
---

# Scanning agents

> **Where to find it:** Settings › Data intake › Scanning agents
>
> **Who can use it:** people who can read agents can see it. Only an administrator adds or changes an agent. The *Security Manager* and *Security Engineer* can start scans.

![The agents and the devices they may scan](img/admin-agents.webp)

1. **Add an agent on another machine.** For a network that VEYRS cannot reach.
2. **State.** Whether the agent answers.
3. **Can run.** Its tools. Green ones are allowed, grey ones are not.
4. **Allowed targets.** The only addresses this agent may scan.
5. **Scan now.** Scan one address. Next to it: *Edit*, *New token*, *Disable*, *Delete*.
6. **Devices to scan.** The devices of one agent. Choose the agent in the list next to the title.

## What it is for

An **agent** is a program that waits for work from VEYRS. It scans only what is in its list, and only when somebody asks or a schedule is set. Open this page to add devices, to start a scan or to see why nothing is scanned.

At the top there is also **Scanner on this server**. If your installation has it, click **Turn on** and you need no other machine.

## Scan some devices

1. In **Devices to scan**, choose the agent.
2. Click **Add devices**.
3. Write one device per line: the address, a space and a name. Example: `192.0.2.10 web-server-1`.
4. Click **Add**. VEYRS puts them in the inventory and in the allowed targets.
5. Tick the devices in the table and click **Scan selected**.
6. Choose **Quick** or **Full**, write the **Reason** and click **Scan**.

Follow the scans in [Vulnerability scanner](scanner.md). The problems appear in [Findings](findings.md).

> [!WARNING]
> Scan only devices of your own company. A scan sends many questions to the device and can disturb old equipment.

## Let a Linux server report its programs

This is not a scan. The server tells VEYRS what is installed, and VEYRS compares it with the known holes.

![The servers that report their programs](img/admin-agents-inventory.webp)

1. **Add a Linux server.** Start here.
2. **State.** Whether the server reports.
3. **Packages.** How many programs it reported.
4. **Last report.** When it last did.
5. **New install command.** Makes a new command. The old one stops working.

To add one:

1. Click **Add a Linux server** and write its name or address.
2. Click **Get the command**, then **Copy the command**.
3. Run it on the server as administrator. The server now reports every 6 hours.

> [!WARNING]
> The command and the token of an agent are secret and are shown only once. Do not send them in a chat.

## What the states mean

| State | Meaning |
|---|---|
| **Idle** | The agent is ready and has no work |
| **Offline** | The agent does not answer |
| **Disabled** | Somebody turned it off here |
| **Connected** | The server reports |
| **Not answering** | The server stopped reporting |
| **Not installed yet** | Nobody has run the command on the server |

## If something does not look right

| You see | Do this |
|---|---|
| An agent is **Offline** | Check that its machine is on and has network. Then restart the agent there |
| A scan is refused | The address is not in **Allowed targets**. Use **Add devices** |
| The buttons for scans are missing | Active scanning may be off. See [Scanning](admin-scanning.md) |
| You lost the token | Click **New token** and enter it on the machine of the agent |
