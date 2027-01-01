---
title: One case
purpose: The page of one investigation. The story, the tasks, the proof and the answer are all here.
version: current
status: Verified
---

# One case

> **Where to find it:** Security operations › Cases › click a case
>
> **Who can use it:** everybody who can read cases. *SOC Analyst* can also change them.
>
> **If you do not see it:** an administrator turns on *Case management* in [Settings › Modules](admin-modules.md).

![A case about a stolen password](img/cases-case.webp)

1. **Assign to me.** You take the case.
2. **Escalate.** Raises the priority and tells the others. VEYRS asks why.
3. **Resolve….** You have the answer.
4. **The tabs.** Tasks, observables, evidence, timeline, related records and review.
5. **Case.** The story, the people and the time limits.
6. **Vulnerabilities on the involved assets.** Open holes on the same computers. The attacker may use them.

## Work on a case

1. Click **Assign to me**, then **Start** if the case is new.
2. Read **Case** and open the tab **Timeline**.
3. Add tasks and notes while you work.
4. Click **Resolve…**, choose a **Resolution** and write a note.
5. Fill in **Review** if the case needs it. Then click **Close…**.

## Tasks

![The tasks of the case](img/cases-case-tasks.webp)

1. **Add task.** Write what somebody has to do.
2. **The state.** Change it here when the work is done.
3. **Assignee.** Who does it.
4. **Due.** Until when.

## Observables

![The observables of the case](img/cases-case-observables.webp)

An **observable** is a trace, such as an address, a file or a web name.

1. **Add observable.** Write down a trace that you found.
2. **Look up in threat intelligence.** Checks if the trace is known as dangerous.
3. **IOC.** A sure sign of an attack.
4. **Threat intelligence.** What VEYRS knows about it.
5. **Mark as IOC.** Say that it is a sure sign. **Not an IOC** takes it back.

## Evidence

![The files of the case](img/cases-case-evidence.webp)

1. **The file.** Choose it from your computer. It can have up to 20 MB.
2. **What this file is.** One short sentence.
3. **Upload.** Saves the file.
4. **SHA-256.** The fingerprint of the file. It proves that nobody changed it.
5. **State.** You cannot delete a file. You can only withdraw it, with a reason.

## Timeline and notes

![The timeline and the notes](img/cases-case-timeline.webp)

1. **Timeline.** Everything in the order it happened.
2. **An entry.** An alert, an event, a note or a change.
3. **New note.** Write what you found.
4. **Add note.** Saves it.
5. **A note.** You can edit it. VEYRS keeps the earlier text.

## Review

![The review after the case](img/cases-case-review.webp)

1. **What happened.** The story in a few sentences.
2. **Root cause.** Why it was possible. You must fill it in.
3. **Lessons learned.** What you do better next time. You must fill it in.
4. **Follow-up actions.** One on each line: title, owner and date.
5. **Complete the review.** After this you can close the case.

> [!WARNING]
> **Merge cases into this one** moves the alerts, tasks and files here and closes the other cases. You cannot undo it.

## If something does not look right

| You see | Do this |
|---|---|
| The priority went up, but nobody did it | The case is late. VEYRS raises a late case itself |
| You cannot close the case | Resolve it first. Critical and high cases also need a completed review |
| You uploaded the wrong file | Click **Withdraw** and write why. If the button is missing, ask an administrator |
| Another team has to repair something | Click **Open an incident ticket** |
