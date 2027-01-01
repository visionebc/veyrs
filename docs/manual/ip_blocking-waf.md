---
title: Cloudflare WAF rules
purpose: The rules that Cloudflare uses for the visitors of your websites, in the order in which it reads them.
version: current
status: Verified
---

# Cloudflare WAF rules

> **Where to find it:** Network security › Cloudflare WAF
>
> **Who can use it:** *IP Blocker* can read. Only an *Organization Administrator* can add and change rules.
>
> **If you do not see it:** an administrator turns on *IP blocking* in [Settings › Modules](admin-modules.md) and connects a domain in [Settings › IP blocking](ip_blocking-config.md).

![The list of rules at Cloudflare](img/ip_blocking-waf.webp)

1. **Add rule.** Make a new one.
2. **Rule.** Its name. The mark **VEYRS** means that it was made here.
3. **When it matches.** Which visits it is for.
4. **Then.** What happens to them.
5. **State.** The switch turns the rule off and on.
6. **Activity (24 h).** How many visits it stopped in the last day.

## What it is for

Cloudflare stands in front of your websites. A **WAF rule** tells it which visits to stop. A rule can do more than block an address. It can protect one page, one country or one kind of program. For a single address, use [Block source IP](ip_blocking.md).

## Add a rule

![The form for a new rule](img/ip_blocking-waf-add.webp)

1. **Name.** Say what the rule does.
2. **When a request matches.** Choose the part of the visit, how to compare it, and the value. **Add "and"** makes the rule narrower. **Add "or"** makes it wider.
3. **Action.** What happens. Start with **Managed challenge** if you are not sure.
4. **Save.** The rule works at once.

> [!WARNING]
> A rule that is too wide also stops your own visitors. The never-block list does not protect you here. Open your website after you save. If it does not work, switch the rule off.

## What the actions mean

| Action | The visitor |
|---|---|
| **Block** | sees an error page |
| **Managed challenge** | is checked by Cloudflare. Most real people notice nothing |
| **JavaScript challenge** | waits some seconds, while the browser is checked |
| **Interactive challenge** | must click to prove that they are a person |

## If something does not look right

| You see | Do this |
|---|---|
| Your own visitors are stopped | Switch off the newest rule. Then make it narrower with **Add "and"** |
| **This expression has parts that the form does not have.** | Somebody wrote the rule as text. Choose **Expression** and change it there |
| A rule never stops anything | A rule above it can catch the visit first. Cloudflare reads from the top |
