---
title: One attack chain
purpose: The steps of one attack in the order they happened. It shows the people, the computers and the holes that the attacker can use.
version: current
status: Verified
---

# One attack chain

> **Where to find it:** Security operations › XDR › click a line in **Attack chains**
>
> **Who can use it:** everybody who can read XDR, such as *SOC Analyst*. *Detection Engineer* can also close a chain.
>
> **If you do not see it:** an administrator turns on *XDR* in [Settings › Modules](admin-modules.md).

![The way of one attacker](img/xdr-chain.webp)

1. **Close chain.** You are finished. **Reopen chain** brings it back.
2. **Path.** The areas in order. Here: network, then sign-ins, then a computer.
3. **Entities.** Everybody and everything in the chain. Click one to see its [timeline](xdr-timeline.md).
4. **The dots.** Each dot is one step. Left is earlier and right is later.
5. **Timeline.** The same steps as a list.

## What it is for

Read this page like a story. It tells you where the attacker came in and how far they got. It also tells you which computers you must check now.

## Read a chain

1. Look at **Path**. The first area is the place where it started.
2. Look at **Entities**. Write down every computer. Somebody has to check each one.
3. Read **Timeline** from the top. **Summary** says what happened in each step.
4. Click the link in **Event** to see the original event.
5. Go down to the holes on these computers.

![The holes on the computers of the chain](img/xdr-chain-vulnerabilities.webp)

1. **Related vulnerabilities on the hosts involved.** Open holes on the computers in this attack.
2. **Finding.** Click it to see how to repair it. See [One finding](findings-item.md).
3. **KEV.** Criminals use this hole now. Repair it first.
4. **Risk.** How bad it is for you, from 0 to 100.

> [!TIP]
> Close the chain only after the case is finished. A closed chain says to the others: *nothing to do here*.

## What the columns mean

| Column | Meaning |
|---|---|
| **Security domain** | The area that saw the step |
| **Signal** | The kind of sign, as a short technical name |
| **Severity** | How serious this one step is |
| **Entities** | Who or what was part of the step |
| **Event** | The original event |

## If something does not look right

| You see | Do this |
|---|---|
| Hundreds of equal steps at the start | An attack often begins with many tries. Look for the first step in another area |
| A person who did nothing wrong | The attacker may use their account. Call the person |
| **Close chain** is missing | Your role can only read |
