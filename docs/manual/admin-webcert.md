---
title: Web certificate
purpose: The certificate that makes the address of VEYRS safe in the browser.
version: current
status: Verified
---

# Web certificate

> **Where to find it:** Settings › Platform › Web certificate
>
> **Who can use it:** the administrators of the main organization.

![The certificate in use](img/admin-webcert.webp)

1. **Serving HTTPS.** The connection is protected.
2. **Valid until.** The last day of the certificate.
3. **Stop serving HTTPS.** Take the protection away.
4. **A · Request it here, sign it with your CA.** The recommended way.
5. **B · Upload a certificate and its private key.** For a certificate that you already have.

## What it is for

With **HTTPS** nobody can read the traffic between your browser and VEYRS. For this VEYRS needs a **certificate**, a kind of identity card. A certificate authority (CA) signs it. Certificates end after some time. Renew yours a few weeks before that day.

## Get a certificate (way A)

![The three steps of way A](img/admin-webcert-request.webp)

1. Type the address of VEYRS in **Common name** (1).
2. Write other names in **Extra names** (2), one on each line.
3. Click **Generate key and request** (3).
4. Click **Download CSR** (4). This file is the request. It is not secret.
5. Send the file to your certificate authority. You get a certificate back.
6. Choose it in **Certificate file** (5) and click **Check and attach**.
7. Go to **Ready to install** and click **Install**. The new certificate works after about 30 seconds.

> [!WARNING]
> Do not click **Discard** while you wait. It destroys the secret key, and the signed certificate is then useless.

For way B, choose the file, type its passphrase and click **Check and import**. Then install it in the same way.

## Check the result

![Installing, the servers and the redirect](img/admin-webcert-nodes.webp)

1. **Ready to install.** Checked certificates wait here for your click.
2. **App nodes.** Each server says if it uses the new certificate.
3. **Redirect HTTP to HTTPS.** Send people from the open address to the protected one.
4. **Turn on.** Start the redirect, only when the protected address works for everybody.

## What the words mean

| Word | Meaning |
|---|---|
| **CSR** | The request for a certificate |
| **Private key** | The secret half. VEYRS never shows it |
| **PEM**, **PKCS#12** | Two kinds of certificate files |
| **Previous certificates** | Old ones. **Install again** brings one back |

## If something does not look right

| You see | Do this |
|---|---|
| The browser shows a warning | The name in the address must be in the certificate, and your computers must know the authority |
| A check fails | Read the reason beside it. Often the chain is missing: import the authority in [Trust store](admin-truststore.md) |
| One server does not show **Serving HTTPS** | Wait one minute and click **Refresh**. Then read **Detail** |
| Nobody can open VEYRS after **Turn on** | Something in front of VEYRS still uses the open address. Ask the person who runs the server |
