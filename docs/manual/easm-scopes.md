---
title: EASM scopes
purpose: The names and addresses that VEYRS may look at from the Internet. You must first prove that they are yours.
version: current
status: Verified
---

# EASM scopes

> **Where to find it:** Settings › Exposure management › EASM scopes
>
> **Who can use it:** everybody who can read the external attack surface. Changing needs an *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *External attack surface* in [Settings › Modules](admin-modules.md).

![The list of scopes](img/easm-scopes.webp)

1. **Add scope.** Add a name or a network of your company.
2. **Attest ownership.** Declare with your name that it is yours.
3. **Revoke.** Take the permission back. VEYRS stops looking at it.
4. **Run now.** Start a look at once. You see it only when the scope is *Authorized*.
5. **Check DNS record.** Checks the proof that you put in your domain.

## What it is for

A **scope** is a limit: VEYRS looks here and nowhere else. Looking at computers of other people can be against the law. So nothing starts before you prove that the scope is yours.

> [!WARNING]
> Add only names and networks of your own company. If a provider runs them for you, ask the provider first.

## Add a scope

![The window to add a scope](img/easm-scopes-add.webp)

1. **Kind.** *Root domain* is a name. *Network (CIDR)* is a group of addresses. *ASN* is the number of a whole provider network.
2. **Value.** The name or the network, for example `example.com`.
3. **Profile.** *Full* looks at everything. The others do only one part.
4. **Schedule.** Every how many hours. 0 means only when you click **Run now**.
5. **Exclusions.** What VEYRS must never touch, even inside the scope.
6. **Add scope.** Saves it. Nothing starts yet: first you give the proof.

The other fields limit the speed. You can leave them as they are.

## Prove that it is yours

For a name, use the safe way:

1. Copy the text after **DNS TXT record to publish**.
2. Ask the person who manages your domain to add it as a *TXT record*.
3. Click **Check DNS record**. After the check the state is **Verified**.

For a network, or when you cannot change the domain, declare it:

![The window to declare that a network is yours](img/easm-scopes-attest.webp)

1. **Justification.** Write why it is yours. At least 20 characters.
2. **Expires.** The last day. After it VEYRS stops, and you must declare it again.
3. **Attest.** Your name stays with the declaration.

## What the states mean

| State | Meaning |
|---|---|
| **Pending** | The proof is missing |
| **Verified** | The record in the domain was found |
| **Attested** | A person declared it |
| **Lapsed** | The declaration is too old. Do it again |
| **Revoked** | Somebody took the permission back |

## If something does not look right

| You see | Do this |
|---|---|
| **Not authorized: nothing is probed** | Give the proof again |
| **Run now** has no effect | See **Agents covering the whole scope**. Without an agent nobody can look. See [Agents](admin-agents.md) |
| The record is not found | Wait some hours. A change in a domain needs time |
