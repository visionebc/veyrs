---
title: Words you will meet
purpose: The security words on the screens of VEYRS, each one explained in one or two sentences.
version: current
status: Verified
---

# Words you will meet

You do not have to learn them. Come back here when a word is new.

## The daily words

| Word | Meaning |
|---|---|
| **Asset** | A device or a program of your company: a server, a computer, a firewall. See [Inventory](assets.md) |
| **Vulnerability** | A security hole in a program. A criminal can use it to enter |
| **CVE** | The public number of one security hole, for example CVE-2021-41773. The whole world uses the same number |
| **Finding** | One security hole on one device. The same hole on three servers is three findings. See [Findings](findings.md) |
| **Ticket** | A work order: who does what, and until when. See [Tickets](tickets.md) |
| **Patch**, **update** | A new version of a program that closes the hole |
| **Owner** | The team or person who has to do the work |
| **SLA** | The time you have to repair something. *11 d overdue* means 11 days late |
| **Remediation** | The repair |
| **Module** | A part of VEYRS that an administrator can turn on or off |

## The numbers

| Word | Meaning |
|---|---|
| **CVSS** | How bad a hole is in general, from 0 to 10. It is the same for every company |
| **EPSS** | The chance, in percent, that criminals use the hole in the next 30 days |
| **KEV** | The list of holes that criminals already use. Repair these first |
| **Risk** | How dangerous the problem is for **you**, from 0 to 100. It uses CVSS, EPSS, KEV and how important your device is |
| **Severity** | The same idea in one word: Critical, High, Medium, Low |
| **Criticality** | How important a device is for your company |
| **Exposure** | Whether somebody can reach the device from the internet |

## Devices and programs

| Word | Meaning |
|---|---|
| **IP address** | The number of a device in the network, for example 192.0.2.10 |
| **Port** | A numbered door of a device. A web page usually uses door 443 |
| **Domain** | A name in the internet, for example example.com |
| **Hash** | The fingerprint of a file. Two files with the same hash are the same file |
| **Certificate** | The digital identity card of a web page. It has an end date |
| **SBOM** | The list of ingredients of a program: all the small parts it is made of. See [SBOM](sbom.md) |
| **Secret** | A password or a key. It is dangerous when it stands in a file that others can read |
| **Scan**, **scanner** | A program that looks at your devices and searches for holes |
| **Agent** | A small helper program on another computer that works for VEYRS |

## Watching and reacting

| Word | Meaning |
|---|---|
| **Event** | One line that a device writes when something happens, for example a sign-in |
| **Alert** | An event, or several, that looks dangerous. Somebody has to look at it. See [Alerts](detection.md) |
| **Rule** | The description of what is dangerous. VEYRS compares the events with it |
| **False positive** | A false alarm |
| **Case** | A folder for one investigation: alerts, notes and evidence together. See [Cases](cases.md) |
| **Indicator** | A trace of a criminal: an address, a domain or a hash. See [Threat indicators](tip.md) |
| **ATT&CK** | A public list of the methods that criminals use. Each method has a number, for example T1110 |
| **Hunt** | A search for a criminal who is maybe already inside. See [Threat hunts](hunting.md) |
| **Playbook** | A recipe: steps that VEYRS does one after the other. See [Playbooks](soar.md) |
| **XDR** | Puts together what different protection programs saw. See [XDR](xdr.md) |
| **UEBA** | Learns what is normal for a person or a device, and shows what is not. See [Behaviour analytics](ueba.md) |

## Rules and responsibility

| Word | Meaning |
|---|---|
| **Framework** | A set of security rules, for example ISO 27001 |
| **Control** | One rule of a framework, for example *change passwords after an attack* |
| **Evidence** | The proof that you follow a control |
| **Compliance** | How well you follow the rules. See [Compliance](compliance.md) |
| **Risk register** | The list of dangers that do not belong to one device, for example a supplier that stops. See [Risk Register](risks.md) |
| **Risk acceptance** | The decision to live with a problem for some time. It needs a reason and a date |
| **RACI** | Who does the work, who decides, who is asked and who is informed |
| **Audit** | An official check. The [Audit Log](audit.md) shows who did what |
| **Role** | What a person may see and do in VEYRS. See [Roles](admin-roles.md) |

## Connections to other systems

| Word | Meaning |
|---|---|
| **API key** | A password for a program, not for a person. See [API keys](admin-apikeys.md) |
| **Connector** | The connection to another system of your company |
| **Feed** | A source on the internet that VEYRS reads again and again. See [Threat intel feeds](feeds.md) |
| **ITSM** | The ticket system of your company outside VEYRS, for example Jira or ServiceNow |
| **CMDB** | The list of devices that your company keeps in another system |
| **LDAP**, **Active Directory** | The system that holds the accounts of your company. See [Directory](admin-directory.md) |
| **SSO** | One password for all programs. See [Single sign-on](admin-sso.md) |
| **MFA**, **two-factor** | A second proof when you sign in, usually a number on your phone |
