---
title: Trust store
purpose: The certificate authorities of your own company that VEYRS believes.
version: current
status: Verified
---

# Trust store

> **Where to find it:** Settings › Platform › Trust store
>
> **Who can use it:** the administrators of the main organization.

![The certificate authorities that VEYRS trusts](img/admin-truststore.webp)

1. **3 trusted.** How many of your own authorities VEYRS believes.
2. **Expires.** Until when each one is valid.
3. **View.** See the details. **Disable** and **Remove** are beside it.
4. **Import a CA.** Add an authority.

## What it is for

A **certificate** is the identity card of a server. A **certificate authority** (CA) is the office that signs these cards. VEYRS already knows the big public offices. Many companies have an own office for their inner servers. Add it here, and VEYRS can check those servers.

## Add the authority of your company

![The form to import an authority](img/admin-truststore-import.webp)

1. Ask the person who runs your certificates for the **root** certificate. It is a small file and it is not secret.
2. Choose it in **Certificate file** (1), or paste the text in **Or paste PEM** (2).
3. Type a **Name** (3) that people understand.
4. Click **Import** (4). It works everywhere after about 30 seconds.

## Check a server

1. Go to **Test a server** (5).
2. Type the name of the server, for example `dc-01.example.com`, and the port.
3. Click **Test**. If it fails, the answer names the reason.

> [!WARNING]
> **Remove** deletes the authority. VEYRS then refuses the servers that it signed, and those connections stop. Use **Disable** first: you can switch it on again.

## What the words mean

| Word | Meaning |
|---|---|
| **Root** | The highest office. It signs the others |
| **Intermediate** | An office between the root and the servers |
| **valid** | Everything is in order |
| **expires soon** | Ask for the new certificate now |
| **expired** | VEYRS does not accept it any more |
| **PEM** | A certificate as text. It starts with BEGIN CERTIFICATE |

## If something does not look right

| You see | Do this |
|---|---|
| The file is skipped | It is the certificate of a server, not of an authority. Ask for the root certificate |
| **Incomplete chain** | An office in the middle is missing. Import the intermediate certificate too |
| The test says that the name is wrong | Use the name that is written in the certificate, not the IP address |
| **expires soon** | Import the new certificate before that date. The old one can stay until then |
