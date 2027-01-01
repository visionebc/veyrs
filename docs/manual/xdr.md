---
title: XDR
purpose: Connects signs from sign-ins, computers, the network and the cloud. It shows an attack as one story, not as many small pieces.
version: current
status: Verified
---

# XDR

> **Where to find it:** Security operations › XDR
>
> **Who can use it:** everybody who can read XDR, such as *SOC Analyst*. *Detection Engineer* can also start the search and close chains.
>
> **If you do not see it:** an administrator turns on *XDR* in [Settings › Modules](admin-modules.md).

![The overview of XDR](img/xdr.webp)

1. **24 hours.** The time that you look at. You can also choose 3 or 7 days.
2. **Correlate now.** Looks for connections at once. Without it, VEYRS does this itself again and again.
3. **Signals by domain.** How many signs each area gave.
4. **Detections by rule.** What kind of attack step VEYRS saw.
5. **Attack chains.** Signs that belong together.
6. **Connector health.** Whether the connected security products answer.

## What it is for

**XDR** means that VEYRS looks at all areas together. An attacker comes through the network, takes a password and then goes to a server. Each area sees only one small piece. Here you see the way from the start to the end.

## Follow an attack

1. Open **Security operations › XDR**.
2. Look at **Attack chains**. The highest **Score** is the most dangerous.
3. Click the name of the person or computer. The page [One attack chain](xdr-chain.md) opens.
4. Read the steps from the top to the bottom.
5. Open the case in [Cases](cases.md) and work there with your team.

## What the words mean

| Word | Meaning |
|---|---|
| **Signal** | One suspicious sign, made from one event |
| **Domain** | The area: *Identity* (sign-ins), *Endpoint* (computers), *Network* or *Cloud* |
| **Attack chain** | Signs from two or more areas about the same person, computer or address |
| **Score** | How dangerous it is, up to 100. More areas give more points |
| **Vulnerable hosts** | Computers in the chain that have open, serious holes |
| **Not configured** | A connected product has no key yet, so it gives nothing |

## If something does not look right

| You see | Do this |
|---|---|
| All numbers are zero | Choose **7 days**. Then check [Sources health](event-sources.md) |
| There are signals, but no chains | That is good news. The signs do not belong together |
| A connector shows *Error* | An administrator opens [XDR connectors](xdr-config.md) |
| **Correlate now** is missing | Your role can only read |
