---
title: SBOM policy
purpose: The rules for the parts of your applications: which licenses you accept and what VEYRS may ask on the Internet.
version: current
status: Verified
---

# SBOM policy

> **Where to find it:** Settings › Application security › SBOM policy
>
> **Who can use it:** *Security Engineer* and *Security Manager* can read it. Only an *Organization Administrator* can save.
>
> **If you do not see it:** an administrator turns on *SBOM* in [Settings › Modules](admin-modules.md).

![The rules for application parts](img/sbom-config.webp)

1. **License policy.** Choose *Allow*, *Warn* or *Deny* for each kind of license.
2. **Internal namespaces.** The names of parts that your own company makes.
3. **Outbound lookups.** Questions that VEYRS may send to public services.
4. **Raise findings.** Sends the problems to the normal work list.
5. **Save.** Keeps the rules.

## What it is for

Your lawyers and your programmers decide once which licenses are fine. VEYRS then checks every application with these rules. The kinds of license are explained in [Software bills of materials](sbom.md).

## Set the rules

1. Under **License policy**, choose a value for each kind.
2. Under **Patterns**, write one line for each private name: the system, a space, the name. Example: `npm @example/*`.
3. Leave **Raise findings** ticked, so that teams get the work.
4. Click **Save**.

## What the choices mean

| Choice | Effect |
|---|---|
| **Allow** | Nothing happens |
| **Warn** | You see it on the SBOM screens only |
| **Deny** | The device of the application gets a finding |
| **Suspicious major version from** | A very high version number is a known trick of criminals. From this number VEYRS warns you |
| **Query OSV online** | Asks a public list of holes about each part |
| **Check public registries** | Looks if a stranger published a part with one of your private names |

> [!NOTE]
> Both online questions are off at the start. When you turn them on, names of your parts leave your company. Ask your security team first.

## If something does not look right

| You see | Do this |
|---|---|
| Too many findings about licenses | Change *Deny* to *Warn* for that kind |
| No holes in any application | Tick **Query OSV online**, save, then click **Re-match** in an application |
| Your own part shows as suspicious | Add its name under **Patterns** |
