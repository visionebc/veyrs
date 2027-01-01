---
title: Documents & Advisories
purpose: Files about security that you upload. VEYRS reads them and finds the CVE numbers inside.
version: current
status: Verified
---

# Documents & Advisories

> **Where to find it:** Intelligence › Documents & Advisories
>
> **Who can use it:** roles that can read documents. *Security Engineer* and *Compliance Officer* can upload and change them. Only an *Organization Administrator* can delete one.

![The list of documents](img/documents.webp)

1. **Upload document.** Add a file from your computer.
2. **Filters.** Search a title, or show only one kind, state, team or CVE.
3. **The title.** Click it to open the document.
4. **Status.** Tells you if VEYRS could read the file.
5. **CVEs.** How many holes VEYRS found in the text, and how many a person added.

## What it is for

Makers of products often send a file about a security problem. Keep those files here, so that everybody finds them. VEYRS reads the text for you and shows which CVEs, products and versions it names. A **CVE** is the public number of a security hole.

## Upload a file

![The window to upload a file](img/documents-upload.webp)

1. **File.** Choose the file. You can use PDF, DOCX, TXT, HTML, CSV, JSON or XML.
2. **Title.** A name that people understand.
3. **Owning team.** The team that takes care of it.
4. **Notes.** Anything your colleagues should know.
5. **Upload.** Send the file.

Do this:

1. Click **Upload document**.
2. Choose the file and write the title.
3. Click **Upload**. VEYRS reads the text and compares it with your devices.
4. Open the document to see what it found.

## Look at one document

![The page of one document](img/documents-document.webp)

1. **Edit details.** Correct the title, the kind, the team, the vendor, the CVEs or the notes.
2. **Filing.** Where the document belongs.
3. **Vulnerabilities.** The holes found in the text, and the ones a person added.
4. **Extracted text.** The words VEYRS read in the file.

Below you find **Extracted entities**: products, versions and other facts of the text.

## Add a CVE that VEYRS did not find

1. Open the document and click **Edit details**.
2. Write the number in **Linked CVEs**.
3. Click **Save**. It appears under **Linked by a person**.

> [!WARNING]
> **Delete** removes the file and the text that VEYRS read from it. You cannot get them back.

## What the states mean

| Status | Meaning |
|---|---|
| **Pending** | VEYRS has not read it yet |
| **Processed** | VEYRS read the text |
| **Failed** | VEYRS could not read it |
| **Unsupported format** | VEYRS keeps the file, but does not read this type |

## If something does not look right

| You see | Do this |
|---|---|
| No CVE was found | Look at **Extracted text**. If it is empty, the PDF is probably only a picture. Add the CVE by hand |
| VEYRS does not accept the CVE you wrote | The number is not in the catalogue. Check it in [Threat Intel](intel.md) |
| VEYRS does not accept the vendor | Use a vendor that already exists in your list of software |
| You want VEYRS to look for affected versions | Use [Vendor advisories](advisories.md). There you enter the versions |
