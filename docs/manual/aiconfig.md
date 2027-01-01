---
title: AI providers & policy
purpose: Which AI models VEYRS may use, which data they may see, and a record of every use.
version: current
status: Verified
---

# AI providers & policy

> **Where to find it:** Settings › Intelligence & AI › AI providers & policy
>
> **Who can use it:** only an *Organization Administrator* changes something here. The **AI audit** tab needs the right to read the audit log.

![The list of AI models](img/aiconfig.webp)

1. **Add provider.** Connect a new model.
2. **Policy.** The rules for your data. **AI audit** is the record of every use.
3. **Placement.** *Local* runs in your own network. *External* means that data goes to another company.
4. **Test connection.** Check that the model answers. **Edit**, **Make default** and **Delete** are next to it.

## What it is for

The [AI Assistant](ai.md) needs a model, a program that writes text. Here you decide which one it is and what it may read. Without a model VEYRS still works: it answers with its own data.

## Connect a model

![The window to add a model](img/aiconfig-add.webp)

1. **Name.** A name for your colleagues.
2. **Kind.** The type of service. *Ollama* is a program for models on your own server.
3. **Base URL.** The address of the service.
4. **Model.** The exact name of the model.
5. **External endpoint.** Tick it if the service is outside your company.
6. **Test connection.** Try it before you save.

Do this:

1. Click **Add provider** and fill in the fields.
2. If the service needs a key, write it in **API key**. A key is a secret text, like a password.
3. Click **Test connection** and wait for the result.
4. Click **Add**.
5. In the list, click **Make default** if it is the main model.

> [!WARNING]
> **Delete** removes the provider at once. VEYRS does not ask again.

## Decide which data a model may see

![The rules for the data](img/aiconfig-policy.webp)

1. **Allow local providers.** Models in your own network.
2. **Most sensitive data a local provider may receive.** Everything above this level is never sent.
3. **Allow external providers.** Models of other companies. Off at the start.
4. **Remove secrets.** Passwords and keys are taken out before the model sees the text.
5. **AI calls per day.** The limit for your organization. 0 means no limit.

After a change, click **Save policy** at the end of the page.

> [!WARNING]
> With **Allow external providers**, data leaves your company. Ask the person responsible for data protection first.

## See what was allowed and what was stopped

![The record of AI uses](img/aiconfig-audit.webp)

1. **Capability.** The kind of help that somebody asked for.
2. **Provider.** The model that was used. *deterministic* means VEYRS answered without a model.
3. **Verdict.** What VEYRS decided.
4. **Reason.** Why it was stopped, or what went wrong.

## What the words mean

| Word | Meaning |
|---|---|
| **Public**, **Internal**, **Confidential**, **Restricted** | How secret data is, from least to most |
| **Block prompt injection** | Stops a text that tries to give orders to the model |
| **Allowed** | The question went to the model |
| **Blocked** | A rule stopped it. Nothing was sent |
| **Degraded** | The model did not answer. VEYRS used its own data |

## If something does not look right

| You see | Do this |
|---|---|
| "The assistant does not use it" | Read the reason below the name. Often the policy does not allow external models |
| **Test connection** fails | Check the address, the name of the model and the key |
| The model is in your network, but the test fails | Tick **Connect without the outbound proxy** |
| Answers stop in the afternoon | The daily limit is used up. Raise **AI calls per day** |
| Long answers never arrive | Raise **Longest wait** |
