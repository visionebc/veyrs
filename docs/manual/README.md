---
title: User manual
purpose: How to use every screen of VEYRS, step by step and with pictures. You do not need to know anything about security.
version: current
status: Verified
---

# User manual

This manual is for people who use VEYRS for the first time. Every screen has its own page. Each page says what the screen is for, shows it in a picture with numbers, and takes you through the work step by step.

> [!TIP]
> New here? Read [What VEYRS is](start.md) and then [Your first day](first-day.md). On every screen, the small **i** next to the title opens its page of this manual.

## Start

Read these first. They need about 30 minutes.

| Page | What it is for |
|---|---|
| [What VEYRS is](start.md) | VEYRS in five minutes, for somebody who has never seen it. |
| [Sign in](signin.md) | How to enter VEYRS, and what to do when you forgot your password. |
| [Find your way around](around.md) | The parts of the screen that are the same everywhere, the "i" with the help, and how lists work. |
| [Your first day](first-day.md) | One complete example, from a new problem to a closed ticket. Follow it with a real problem of your own list. |
| [Words you will meet](words.md) | The security words on the screens of VEYRS, each one explained in one or two sentences. |
| [Search](search.md) | One search for everything in VEYRS: devices, problems, tickets, documents and articles. |
| [Notifications](notifications.md) | The messages that VEYRS sends you, for example when somebody gives you work or a deadline has passed. |
| [My account](account.md) | Your own settings: two-factor sign-in, password, e-mail address, language and colours. |
| [Knowledge Base](knowledge.md) | The instructions of your own company: how to repair something, who decides, what to check first. |
| [One article](knowledge-item.md) | One instruction of your company. You read it here, and you correct it when something changed. |

## Overview and reports

See how things are going, and give the numbers to others.

| Page | What it is for |
|---|---|
| [Dashboards](dashboard.md) | The state of your security in numbers and charts. It shows if things get better or worse, and where the most danger is. |
| [Posture dashboards](dashboards.md) | Ready-made pages of charts for each kind of reader. You can also build your own page with the cards you need. |
| [Report catalogue](dashboards-reports.md) | Ready-made reports that you download as a file, for example for the management or an auditor. |
| [Scheduled reports](report-schedule.md) | Reports that VEYRS makes and sends by e-mail on fixed days, without anybody thinking of it. |
| [Compliance](compliance.md) | The sets of security rules that VEYRS knows. Open one to see which rules you already follow. |
| [One framework](compliance-item.md) | The rules of one framework, with the state of each rule and the proof that belongs to it. |
| [Audit Log](audit.md) | The diary of VEYRS. It shows who changed what, and when. Nobody can change or delete a line. |

## Work

The daily work: what is wrong, who repairs it, and until when.

| Page | What it is for |
|---|---|
| [Findings](findings.md) | The list of work. Each line is one security problem on one device, with the person who fixes it and the date it must be ready. |
| [One finding](findings-item.md) | Everything about one security problem on one device: how dangerous it is, how to fix it, who does it and what happened so far. |
| [Tickets](tickets.md) | The work orders of your team: who fixes what, until when, and how far it is. |
| [Ticket board](ticket-board.md) | The board of the tickets, explained column by column. Changes have their own columns. |
| [One ticket](tickets-item.md) | One work order with all its details, the comments of the team and its history. |
| [Vulnerabilities](vulnerabilities.md) | The list of security holes that touch your devices. One line for each hole, not for each device. |
| [One vulnerability](vulnerabilities-item.md) | One security hole with its description and all your devices that have it. |
| [Recent changes](changes.md) | Shows which findings were closed or came back, and why. |
| [Compensating controls](env-rescores.md) | The findings whose danger was calculated again, because another protection is already in place. |
| [Issues](issues.md) | The work orders that live in the ticket system of your company outside VEYRS, for example Jira or ServiceNow. |
| [Risk Register](risks.md) | The list of dangers that no scanner finds: suppliers, people, contracts and processes. |
| [One risk](risks-item.md) | One risk of the register: how big it is, who answers for it and what is done about it. |
| [Change requests](changes-requests.md) | Planned work on your systems, from the idea to the approval, the date and the check. |
| [Change calendar](changes-calendar.md) | A calendar with the times when you may work on systems, and the changes that already have a date. |
| [Remediation intelligence](remediation_plus.md) | Look up a security hole and see how to fix it, how long it takes and what stops during the work. |
| [Remediation scripts](remediation_plus-scripts.md) | Scripts that repair a security hole. A second person checks each one before anybody uses it. |

## Your devices

The list of everything you have to protect.

| Page | What it is for |
|---|---|
| [Inventory](assets.md) | The list of all your computers, servers and network devices. Everything else in VEYRS starts here. |
| [One asset](assets-item.md) | Everything about one device: what it is, who looks after it, what is installed and what is wrong with it. |

## Application security

What your programs are made of, and passwords that stand where they should not.

| Page | What it is for |
|---|---|
| [Software bills of materials](sbom.md) | The list of parts inside each of your applications, and which of those parts are dangerous. |
| [One application (SBOM)](sbom-subject.md) | The parts of one application, the holes in them and what changed since the last version. |
| [Secrets exposure](secrets_exposure.md) | Passwords and keys that somebody left in a file or in program code, where other people can read them. |
| [One secret](secrets_exposure-secret.md) | One password or key that was found: where it was, how to make it harmless, and its state. |
| [Secret scans](secrets_exposure-scans.md) | The diary of all searches for passwords and keys: what was read, what was found and what failed. |

## Exposure management

What a criminal can reach, from the internet and from inside.

| Page | What it is for |
|---|---|
| [Attack paths](attack_paths.md) | A map of the ways an attacker could go, step by step, from the Internet to your most important systems. |
| [Business services](bizservices.md) | The things your company does with computers, such as the web shop, and if they work well right now. |
| [One business service](bizservices-detail.md) | The state of one service, the reason for it, and the devices and measurements behind it. |
| [External attack surface](easm.md) | What a stranger on the Internet can see of your company: names, open doors and certificates. |
| [One host seen from the Internet](easm-host.md) | What VEYRS saw on one computer from outside, and the buttons to put it into your inventory. |
| [Cloud security](cloud.md) | The mistakes in the settings of your cloud, your Kubernetes clusters and your Docker computers. |
| [One cloud analysis](cloud-analysis.md) | The result of one check of a cluster or a Docker computer, with advice for each mistake. |
| [Identity exposure](identity.md) | The accounts that would help an attacker most, and the weak points in your list of users. |
| [Principals](identity-principals.md) | All users, groups, computers and program accounts of your directories in one list. |
| [One account](identity-principals-item.md) | Everything about one account: its rights, where they come from, and its weak points. |
| [Privileged accounts](identity-privileged.md) | Everybody with special rights. This list should be short, and you should know every name. |
| [Identity detections](identity-detections.md) | The weak points in your list of users, the most dangerous first. |

## Intelligence

What the world knows about security holes.

| Page | What it is for |
|---|---|
| [Threat Intel](intel.md) | What the world knows about security holes, and which of them touch your devices. |
| [One CVE](intel-item.md) | Everything VEYRS knows about one security hole, with the devices that have it. |
| [Sources health](intel_plus.md) | Shows which sources of security information work, and which ones you cannot trust today. |
| [One source](intel_plus-source.md) | The state, the settings and the last runs of one source of security information. |
| [Intelligence changes](intel_plus-history.md) | What changed about each security hole, for example a new attack program or a new fix. |
| [Timeline of a CVE](intel_plus-cve.md) | The story of one security hole in dates, from the first day until today. |
| [Why a finding has its score](intel_plus-finding.md) | Shows each fact that raised or lowered the risk of one finding, and the dates behind it. |
| [Documents & Advisories](documents.md) | Files about security that you upload. VEYRS reads them and finds the CVE numbers inside. |
| [Vendor advisories](advisories.md) | Security notices of the makers of your products. VEYRS checks which of your devices they touch. |
| [CVSS Calculator](cvss.md) | A calculator that gives a security hole a number from 0 to 10. |
| [AI Assistant](ai.md) | Ask a question in your own words and get an answer from the data of VEYRS. |

## Governance

Rules, proofs and responsibilities.

| Page | What it is for |
|---|---|
| [GRC posture](grc.md) | Shows how far you are with each set of security rules, for example ISO 27001. |
| [One framework](grc-framework.md) | Every rule of one framework, with its state in your company. |
| [One control](grc-control.md) | One security rule with its state, its proofs and the problems that belong to it. |
| [Controls of a finding](grc-finding.md) | Which security rules one problem breaks, in all frameworks. |
| [Assessments](grc-assessments.md) | The list of your checks. In each one you go through the rules of a framework. |
| [One assessment](grc-assessments-item.md) | The place where you answer the rules of a framework one by one and give the result to an auditor. |
| [Policies](grc-policies.md) | The written security rules of your company, with their versions and the date of the next review. |
| [Risk treatment](grc-treatment.md) | What you do about each risk, who does it and by when. |
| [Exceptions](grc-exceptions.md) | The security rules you do not follow for now, with the reason and the last day. |
| [Audit packages](grc-packages.md) | Ready files for an auditor, with the answers, the proofs and the problems of a check. |

## Security operations

Watch what happens, and react to it.

| Page | What it is for |
|---|---|
| [Event search](events.md) | Search everything your systems wrote down, such as sign-ins, blocked traffic and attacks. Use it to see what really happened. |
| [Sources health](event-sources.md) | The list of systems that send events to VEYRS. It shows at once when one of them stops sending. |
| [Entity risk](entity-risk.md) | A list of people, computers and addresses, with the most suspicious first. It adds up many small signs that say little alone. |
| [One entity](entity-risk-item.md) | The reasons behind the score of one person, computer or address. Each sign has its points, its time and its reason. |
| [Alerts](detection.md) | The list of alarms. Each line is something suspicious that a person has to check. |
| [One alert](detection-alert.md) | Everything about one alarm on one page. What happened, the proof, and the buttons to decide. |
| [Detection rules](detection-rules.md) | The list of rules that make alerts. A rule says what is suspicious and how often VEYRS looks for it. |
| [One rule](detection-rule.md) | The page of one detection rule. Here you write it, test it, let somebody check it and switch it on. |
| [Import Sigma rules](detection-sigma.md) | Bring in detection rules that other people wrote. VEYRS translates them and tells you when it cannot. |
| [ATT&CK coverage](detection-coverage.md) | A map of known attack methods. The colours show which ones your rules can find and which ones they cannot. |
| [Rule performance](detection-performance.md) | Shows how fast the rules are and how much they find. Use it to find rules that are slow, broken or too noisy. |
| [Suppressions and exceptions](detection-tuning.md) | Stop false alarms without losing real ones. You tell VEYRS what to ignore, why, and until when. |
| [Cases](cases.md) | The list of investigations. A case puts everything about one security problem in one place, with one person and a time limit. |
| [One case](cases-case.md) | The page of one investigation. The story, the tasks, the proof and the answer are all here. |
| [XDR](xdr.md) | Connects signs from sign-ins, computers, the network and the cloud. It shows an attack as one story, not as many small pieces. |
| [One attack chain](xdr-chain.md) | The steps of one attack in the order they happened. It shows the people, the computers and the holes that the attacker can use. |
| [XDR detections](xdr-detections.md) | The suspicious patterns of the last 7 days, sorted by the kind of attack step. |
| [Entity timeline](xdr-timeline.md) | Everything that one person, computer or address did, in the order it happened. |

## Hunting and response

Search for a criminal who is already inside, and answer in the same way every time.

| Page | What it is for |
|---|---|
| [Threat hunts](hunting.md) | The list of searches for attackers that no alarm has found. Each line is one question, who works on it and what came out. |
| [One hunt](hunting-hunt.md) | The work page of one hunt. Here you search, keep the proof, write notes and say how it ended. |
| [Quick pivot](hunting-pivot.md) | Search one address, name, file or person in all the records at once, and see if it is a known danger. |
| [Hunting templates](hunting-templates.md) | Ready ideas for a hunt. Each one has a sentence to check and a search that already works. |
| [Saved queries](hunting-saved.md) | Searches that are worth keeping. Yours, and the ones that your colleagues share. |
| [ATT&CK coverage](hunting-coverage.md) | A map of the known attack methods. The colours show which ones you watch, and which ones nobody looks at. |
| [Threat indicators](tip.md) | The list of addresses, names and files that belong to attackers. VEYRS compares it with the records of your company. |
| [One indicator](tip-indicator.md) | Everything about one address, name or file of an attacker. Where the information comes from, who uses it and where it was seen. |
| [Threat objects](tip-objects.md) | The attackers, campaigns and bad programs that VEYRS knows. They explain who is behind an address or a file. |
| [One threat object](tip-object.md) | What VEYRS knows about one attacker, campaign or bad program, and how it is connected with the others. |
| [Threat graph](tip-graph.md) | A drawing of an attacker, its programs and its addresses. You see at once what belongs together. |
| [Sightings](tip-sightings.md) | The list of moments when something from an attacker appeared in your company. |
| [Intelligence feeds](tip-feeds.md) | The services that send new addresses and names of attackers to VEYRS, and if each one works. |
| [DNS and connections review](dns_review.md) | The names and addresses that your devices asked for and that deserve a look, with the reasons in plain words. |
| [New domains](dns_review-new.md) | The Internet names that nobody in your company had asked for before. |
| [Own list of the DNS review](dns_review-rules.md) | What your company accepts, and what it never allows. |
| [Review a file](dns_review-file.md) | Look at one log file of a DNS server or a firewall, once, without connecting anything. |
| [Behaviour analytics](ueba.md) | The list of people and computers, with a number that shows who behaves differently from normal. |
| [Behaviour of one entity](ueba-entity.md) | The normal behaviour of one person or computer, and everything that was different. |
| [Behaviour anomalies](ueba-anomalies.md) | The list of everything unusual that people and computers did. The team decides here what is harmless. |
| [Known-good behaviour](ueba-suppressions.md) | The list of unusual things that your company allows. They add no risk. |
| [Playbooks](soar.md) | The list of automatic plans. A playbook does the first steps of a job in the same way each time. |
| [Playbook editor](soar-editor.md) | The drawing of one playbook. You add steps, connect them, test the drawing and publish it. |
| [Playbook runs](soar-runs.md) | The diary of all playbooks. Each line is one time that a playbook worked, and how it ended. |
| [Playbook approvals](soar-approvals.md) | The questions that playbooks ask. A playbook waits here until a person says yes or no. |
| [Sentinel](sentinel.md) | The attacks on your websites, with a score for each one and a proposal what to do. |
| [One Sentinel incident](sentinel-item.md) | Everything about one attack on a website. Why it has this score, what it touched and what was done. |

## Network security

Stop an address or an attack at the firewall.

| Page | What it is for |
|---|---|
| [Block source IP](ip_blocking.md) | The list of addresses that may not reach you. You add, change and remove them here. |
| [Block destination IP](ip_blocking-destination.md) | The list of addresses and websites that nobody may reach. |
| [Cloudflare WAF rules](ip_blocking-waf.md) | The rules that Cloudflare uses for the visitors of your websites, in the order in which it reads them. |
| [Cloudflare Firewall policies](ip_blocking-policies.md) | The firewall rules of your whole Cloudflare account, to read and check. |

## Settings: start

The administrator starts here.

| Page | What it is for |
|---|---|
| [Settings](settings.md) | Everything an administrator prepares once, in five groups, and in which order to do it. |
| [Jobs](jobs.md) | The list of everything VEYRS does in the background, such as reading a device list or importing a report. You see what is running, what failed and why. |

## Settings: data intake

How devices, problems and tickets come into VEYRS.

| Page | What it is for |
|---|---|
| [Asset sources](admin-sources.md) | Lists of devices that somebody else keeps, and that VEYRS reads so that you do not have to type each device. |
| [Data sources](integrations.md) | The place where security problems come into VEYRS from other scanners, and where tickets go out to other systems. |
| [FORGE](admin-forge.md) | Connect FORGE with VEYRS, to ask for protection rules and to see which protections were tested and work. |
| [Identity directories](identity-config.md) | The lists of users that VEYRS reads: where they are and which account it uses to read them. |
| [Import teams](admin-teamimport.md) | Create your teams from a list that already exists, in NetBox or in the company directory, and give each device to its team. |
| [SATOM](admin-satom.md) | Connect SATOM with VEYRS, so that SATOM tells VEYRS which programs it has, and VEYRS can check SATOM for security holes. |
| [Scanning](admin-scanning.md) | One switch: may VEYRS test your devices itself, or does it only receive the results of other scanners? |
| [Scanning agents](admin-agents.md) | The small programs that test your devices for VEYRS, the devices they may test, and the Linux servers that report their installed programs. |
| [Secret scanning repositories](secrets_exposure-repos.md) | The places with program code that VEYRS searches for forgotten passwords and keys. |
| [Security events](events-config.md) | The rules for events. Which networks you trust, how long VEYRS keeps events, and when planned work must not raise an alarm. |
| [Ticketing](admin-ticketing.md) | One choice for the whole organization: do the work orders live in VEYRS, or in the ticket system your company already has? |
| [Vulnerability scanner](scanner.md) | One page that shows how the scans of VEYRS are going: which scanners answer, what waits in the queue and how the last scans ended. |
| [XDR connectors](xdr-config.md) | Connects VEYRS with other security products, so that their alarms come here too. It also has the limits for attack chains. |

## Settings: intelligence and AI

The sources about security holes, and the AI models.

| Page | What it is for |
|---|---|
| [AI providers & policy](aiconfig.md) | Which AI models VEYRS may use, which data they may see, and a record of every use. |
| [Threat intel feeds](feeds.md) | The public lists VEYRS reads, how often it reads them, and what happened each time. |

## Settings: policies and automation

Deadlines, responsibilities, risk numbers, and what happens on its own.

| Page | What it is for |
|---|---|
| [Asset catalog](asset-catalog.md) | The words your company uses to describe its devices. Explain them once, so everybody chooses the same way. |
| [Automation](automation.md) | What VEYRS does without being asked: open tickets for serious problems and start small chains of steps, called workflows. |
| [Settings of the DNS review](dns_review-config.md) | The countries that your company marks, its own DNS servers, and the public lists that say what an address is. |
| [Behaviour analytics settings](ueba-settings.md) | How long VEYRS learns, how different something must be, and when it makes an alert. |
| [Case settings](cases-config.md) | The rules for investigations. When VEYRS opens a case itself, how much time people have, and who gets a message. |
| [Change management](changes-config.md) | Here you decide when work on systems is allowed, and who approves it. |
| [Detection settings](detection-config.md) | The common settings for all detection rules. When equal alarms become one, and when VEYRS switches off a bad rule. |
| [IP blocking settings](ip_blocking-config.md) | The firewalls and Cloudflare accounts that do the blocking, and the addresses that nobody may block. |
| [Remediation guidance](remediation_plus-guidance.md) | The answers of your own company on how to fix a security hole. They replace the public ones. |
| [Risk register](admin-riskregister.md) | One switch: does your organization keep its list of business risks in VEYRS or not? |
| [Sentinel settings](sentinel-config.md) | How much Sentinel may do alone, on which devices, and the button that stops it. |
| [SLA & Policies](policies.md) | The rules that decide how long a problem may stay open, who is told when it is late, which team gets it and how the risk number is made. |
| [SOAR settings](soar-config.md) | The limits for all playbooks, the button that stops them all, and the addresses that let other systems start one. |
| [Threat intelligence settings](tip-settings.md) | The rules that decide when an indicator counts, how fast it gets old and when it makes an alert. |

## Settings: access

Who can enter, and what each person may do.

| Page | What it is for |
|---|---|
| [Users](admin-users.md) | The people who can sign in: who they are, what they may do and which teams' data they see. |
| [Teams](admin-teams.md) | The groups that own devices and receive the work, with the people responsible and their e-mail addresses. |
| [Roles](admin-roles.md) | The list of roles. A role says what a person may do and what not. |
| [API keys](admin-apikeys.md) | Keys for programs that talk to VEYRS without a person who signs in. |
| [Departments](admin-departments.md) | The departments of your organization, for example Finance or Production. |
| [Directory](admin-directory.md) | Lets people sign in with the user name and password they already use at work. |
| [Password policy](admin-passwords.md) | The rules for passwords and for the second proof at sign-in. |
| [RADIUS](admin-radius.md) | Sign-in through a RADIUS server, for example with a confirmation on the phone. |
| [Single sign-on](admin-sso.md) | One sign-in for all the programs of your company, VEYRS included. |

## Settings: platform

The installation itself.

| Page | What it is for |
|---|---|
| [Diagnostics](admin-diagnostics.md) | A health check of VEYRS itself: what does not work on its servers, and what to do about it. |
| [Installed software](admin-software.md) | The programs that VEYRS itself uses on its server, with their versions. |
| [Module jobs](admin-jobs.md) | The work that the modules do by themselves, again and again, with the time of the last run and the reason if it failed. |
| [Modules](admin-modules.md) | The parts of VEYRS that you can turn on and off, so that people see only what your company uses. |
| [Network access](admin-network.md) | The list of addresses that VEYRS must reach, for the person who runs your firewall. |
| [Organization](admin-org.md) | The name, the language and the sign-in name of your organization. |
| [Organizations](admin-organizations.md) | Separate areas in one installation, for example one for each customer or company of a group. |
| [Outbound proxy](admin-proxy.md) | The way out to the Internet, if your network allows it only through a proxy. |
| [Secret storage](admin-secrets.md) | Shows where VEYRS keeps the passwords and keys of your other systems. |
| [Software update](admin-updates.md) | Shows if there is a new version of VEYRS, and installs it. |
| [Sync schedule](admin-schedule.md) | Everything VEYRS reads by itself from other systems, in one list: how often, when it last worked and what is late. |
| [Trust store](admin-truststore.md) | The certificate authorities of your own company that VEYRS believes. |
| [Web certificate](admin-webcert.md) | The certificate that makes the address of VEYRS safe in the browser. |

## Settings: modules

The settings of the extra parts.

| Page | What it is for |
|---|---|
| [Attack path rules](attack_paths-config.md) | Tell VEYRS how your network is divided and which systems are the most important, so that the map is true. |
| [Business service metrics](bizservices-config.md) | Where VEYRS gets the measurements of your services, and from which number a service counts as bad. |
| [EASM scopes](easm-scopes.md) | The names and addresses that VEYRS may look at from the Internet. You must first prove that they are yours. |
| [SBOM policy](sbom-config.md) | The rules for the parts of your applications: which licenses you accept and what VEYRS may ask on the Internet. |
