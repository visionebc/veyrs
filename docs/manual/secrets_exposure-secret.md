---
title: One secret
purpose: One password or key that was found: where it was, how to make it harmless, and its state.
version: current
status: Verified
---

# One secret

> **Where to find it:** Application security › Secrets exposure, then click a line
>
> **Who can use it:** *Security Engineer* and *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Secrets exposure* in [Settings › Modules](admin-modules.md).

![The page of one secret](img/secrets_exposure-secret.webp)

1. **Details.** When VEYRS saw it first and last. The fingerprint identifies it without showing it.
2. **The list of states.** Choose the new state here.
3. **Change status.** Saves the state you chose.
4. **Remediation.** The steps to make this kind of secret harmless.
5. **Sightings.** Every file and line where it was found.

## What it is for

Use this page to repair one leaked password or key from start to end. It tells you what to do for this type of secret. The full secret is never shown, so you can open the page in a meeting.

## Make a secret harmless

1. Read **Sightings**. It tells you which file uses the secret. Find out who works with it.
2. Do the step **Revoke** in the other system: switch the old secret off.
3. Do the step **Rotate**: make a new one and put it in a safe place, not in the code.
4. Choose **Revoked** or **Rotated** in the list.
5. Click **Change status**.
6. Do the step **Purge history**, so that the old secret leaves the old versions of the code.

> [!WARNING]
> When you switch a key off, programs that use it stop working. Prepare the new key first if a program needs it all day.

## Say that it is not a problem

1. Choose **False positive** or **Accepted**.
2. Write a **Reason**. It is required for these two states.
3. Click **Change status**.

## What the other parts mean

| Part | Meaning |
|---|---|
| **Fingerprint** | A code made from the secret. The same secret always has the same one |
| **Length** | How many characters it has |
| **View finding** | Opens the work item on the device |
| **What an explanation may see** | Shows which facts the AI assistant may read. The secret is not there |

## If something does not look right

| You see | Do this |
|---|---|
| The state does not change | Write a **Reason**, then try again |
| **Sightings** has no finding | The scan had no device. Scan again and choose an **Asset** |
| You do not know what the secret opens | Read the title. It names the type. Ask the owner of the file |
