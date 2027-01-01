---
title: Cloud security
purpose: The mistakes in the settings of your cloud, your Kubernetes clusters and your Docker computers.
version: current
status: Verified
---

# Cloud security

> **Where to find it:** Exposure management › Cloud security
>
> **Who can use it:** *Security Engineer* and *Security Manager* can read it. Importing and analysing needs a *Security Manager*. Adding a cluster needs an *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *Cloud security* in [Settings › Modules](admin-modules.md).

![The overview of the cloud](img/cloud.webp)

1. **Overview.** The four tabs of this screen. You start here.
2. **The numbers.** Open problems, and how many clusters and analyses you have.
3. **Most affected assets.** The cloud systems with the most problems.
4. **Import a posture report.** Bring in the result of a checking tool.
5. **Recent posture imports.** The last files, and if they worked.

## What it is for

The **cloud** is computers and disks that you rent from another company. One wrong setting can open your files to everybody. VEYRS reads the settings and shows the wrong ones. It never changes anything in your cloud.

## Bring in a report

Your cloud team checks the cloud with a tool: *Prowler*, *kube-bench*, *Trivy* or *Checkov*. The tool makes a file.

1. In **Report file**, choose the file.
2. Leave **Format** at **Detect automatically**.
3. Write the **Asset name** if the tool is kube-bench or Checkov.
4. Click **Import**. The new problems go to [Findings](findings.md).

## Analyses

![The tab to check a cluster or a Docker computer](img/cloud-analyses.webp)

1. **Analyses.** This tab checks one file at once, without another tool.
2. **Kubernetes RBAC and workloads.** The screen shows the command. Your cloud team runs it and gives you the file.
3. **Docker host.** Give the output of `docker inspect`, the file `daemon.json`, or both.
4. **The list.** All analyses. Click one to open [One cloud analysis](cloud-analysis.md).

**Kubernetes** and **Docker** are systems that run many small programs side by side.

## Clusters

![The tab with the clusters](img/cloud-clusters.webp)

1. **Add cluster.** Give the address and a key that can only read. VEYRS then collects by itself.
2. **Collect now.** Read this cluster at once.

A **cluster** is a group of computers that work as one.

## Discovery

![The tab to add cloud systems to the inventory](img/cloud-discovery.webp)

1. **Discovery.** This tab puts your cloud systems into the [Inventory](assets.md).
2. **Prowler report.** Choose the file.
3. **Preview.** Shows what will be added. Then click **Register these assets**.

> [!TIP]
> Start with **Discovery**, then import the same file in **Overview**. The new assets have no owner and no team: add them in the inventory.

## If something does not look right

| You see | Do this |
|---|---|
| Lines under **Rejected** | The systems are not in the inventory. Do **Discovery** first |
| An analysis has no findings | You did not choose an asset. Do it again and choose one |
| The collection of a cluster failed | Click **Edit** and check the address and the key |
