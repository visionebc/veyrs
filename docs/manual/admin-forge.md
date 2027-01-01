---
title: FORGE
purpose: Connect FORGE with VEYRS, to ask for protection rules and to see which protections were tested and work.
version: current
status: Verified
---

# FORGE

> **Where to find it:** Settings › Data intake › FORGE
>
> **Who can use it:** people who can read agents can see it. Only an administrator changes it.

![The connection with FORGE](img/admin-forge.webp)

1. **FORGE address.** The web address of your FORGE.
2. **FORGE API key.** The key that lets VEYRS in. You create it in FORGE.
3. **Check the certificate.** Leave it ticked. VEYRS then makes sure that it talks to the real FORGE.
4. **Test and save.** Tries the connection and keeps it only if it works.

## What it is for

FORGE is a separate product. It writes rules for a **WAF**, a filter that stands in front of a website and stops attacks. Sometimes you cannot install an update today. Then such a rule can protect the website until you can. With this connection VEYRS can ask FORGE for a rule and can read which protections a test has proven.

If your company does not use FORGE, you do not need this page.

## Connect FORGE

1. In FORGE, create a user only for VEYRS and make an API key for it.
2. To let VEYRS ask for rules, give that user the permission named on the screen below the key. To read results it needs none.
3. In VEYRS, write the address in **FORGE address**.
4. Paste the key in **FORGE API key**.
5. Click **Test and save**.

The title changes to **FORGE is connected**. The tested protections appear in [Compensating controls](env-rescores.md).

## Change the key or disconnect

1. To change the key, write the new one and click **Test and save**. If you leave the field empty, the old key stays.
2. To end the connection, click **Disconnect** and confirm.

> [!NOTE]
> **Disconnect** makes VEYRS forget the key. Nothing changes in FORGE. Delete the key there too if you do not need it any more.

## If something does not look right

| You see | Do this |
|---|---|
| The test says that FORGE does not answer | Check the address. It must start with `https://` |
| The key is not accepted | Make a new key in FORGE and paste it again, without spaces |
| The certificate is not accepted | Your company may use its own certificates. An administrator adds them in [Settings › Trust store](admin-truststore.md) |
