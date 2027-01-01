# WardFinch Linux host inspections

Use host inspections to check business health and prioritize security decisions. Enable only the reads approved for each Linux host.

## Start with one host

1. Follow [Quick start](quick-start.md) to verify the Center license, SSH host key and a read-only connection. Choose an authorized Linux host. Collection requires no agent installation or remote writes.
2. As an administrator, open **Security Center → Host inspections → New profile**. Select the host, schedules and thresholds. **Preview reads** shows checks, tools and read counts. A preview reads no host data.
3. Check the scope and select **Enable profile** within 15 minutes. Each profile can contain up to 500 Linux assets. A host can have only one profile per schedule. Replacing the host or changing its address or SSH port requires a new review.
4. In **Profiles**, select **Run now** for each enabled schedule. In **Hosts**, open the host and inspect its checks. Allow a second sample for CPU, I/O wait and log continuity. An administrator must confirm a baseline before WardFinch can report drift.

In this example, both test hosts have fresh evidence from every schedule. Open the two findings to check what needs attention.

![Two sample Linux hosts with complete coverage and two open findings](../images/wardfinch-inspections-en-US.png)

## What runs

| Schedule | Reads per host | Evidence |
| --- | ---: | --- |
| Every 5 minutes | 4 | CPU, memory, swap, disk, inode use, I/O wait, load, selected systemd services, process groups and system logs |
| Every 30 minutes | 6 | Local account and privilege changes, collector SSH keys, static SSH policy, critical files, TCP listener counts, firewall summary, connection count and authentication logs |
| Every 6 hours | 3 | OS release, running kernel, boot time, package inventory and key components |
| Daily | 4 | Fresh software reconciliation plus the system reboot marker |
| Every 5 minutes, per selected Web server | 1 | Nginx, Caddy or Apache response counts for the last completed five-minute window |

The four core schedules and three optional Web schedules cover 17 read-only checks and 43 distinct local rules. **Detection rules** shows checks and enrolled host counts. Complete coverage requires fresh evidence from the four core schedules and every selected Web schedule. A host with complete evidence can still have high-risk findings.

### Enable Web checks selectively

Preview each server separately. These schedules start disabled. They require Python 3.7+ on the host system path (`/usr/sbin:/usr/bin:/sbin:/bin`) and read access to a regular file. Nginx and Apache use combined logs at `/var/log/nginx/access.log` and `/var/log/apache2/access.log`. Caddy uses JSON at `/var/log/caddy/access.log` with `ts`, `status` and `request.uri`.

The host reads at most 640 KiB and 5,000 complete lines. The log must reach back before the window. Missing history, a window with no traffic, invalid entries or a clock reversal leave a gap. Only time, counts and gap status cross SSH. IPs, URLs, query strings and log lines stay on the host.

Review a window with at least 10 combined 401/403 responses, 20 responses with 404 across 10 distinct paths, five with 429 or five with 5xx. Query parameters do not distinguish paths. Check deployments and normal traffic before attributing a cause. Recovery requires a complete, later window with traffic below the relevant threshold.

CPU, memory, swap and I/O wait require three consecutive high readings. Disk and inode checks report on one sample. Defaults are 90% for disk, inode use, CPU, memory and swap, and 30% for I/O wait. The disk limit is fixed. Rates restart after interruption or reboot.

## Review versions and updates

**Software** shows installed packages, architecture and the latest change set. Center compares up to 50,000 dpkg or RPM records per host. An unreadable or invalid index leaves the last inventory visible with a warning. A missing process tool can limit runtime coverage while package comparisons remain available.

WardFinch groups the kernel, OpenSSH, OpenSSL, Nginx, Caddy, Apache, MySQL, MariaDB, PostgreSQL, Redis, Docker, Java, Python, Node.js and PHP. A process name alone cannot prove its version. Selected Java, Node.js and Python metadata files can identify installations outside the package manager.

Expand **components without evidence** to see which components still need verification. A component may be installed even when no evidence was collected.

![Software inventory comparing installed and declared Nginx versions on a sample host](../images/wardfinch-inventory-en-US.png)

Optionally maintain a trusted, read-only `/etc/wardfinch/software.tsv` on the host for unmanaged installations. Use four tab-separated fields per line with no header. The first field is `present` or `active`, followed by the component ID, package name or `-`, and version or `-`. For example,

```text
present	java	-	17.0.12
active	nginx	nginx	1.24.0-2
```

Use the same version convention as the installed package. Keep declarations current. WardFinch does not run discovered programs. A declared version difference calls for review. A reboot marker is a separate, timestamped observation for the same boot. Its absence cannot prove all processes are patched.

Set up [signed advisory updates](security-updates.md) before interpreting **Advisories**. Center matches release, architecture and vendor package versions locally, including backported fixes. Review the source and maintenance branch before acting. An expired catalog, unmatched package or unverified version leaves a coverage gap. No production feed is preconfigured.

In **Advisories**, search by package name, source package, advisory ID or CVE. **Affected** lists matching notices that require attention, ordered by severity. **Needs review** shows inconclusive matches. **Unmatched** lists installed package versions without an applicable notice. The counts above the list cover the whole host. One package can match several notices.

Select **KEV** for open vendor matches listed by CISA as exploited in the wild. Check both vendor severity and elevated priority. A missing KEV catalog means unknown. Review package support windows separately from CVEs. Up to 100 entries are shown with expired support first.

Open **External reports** to review an authorized CycloneDX, ECS or SARIF summary. Follow [security integrations](security-integrations.md) to prepare files, set limits and interpret their timestamps.

![Example advisory catalog with one affected package and two packages without a matching notice](../images/wardfinch-advisories-en-US.png)

## Investigate missing evidence

- Check **Hosts → Checks** for missing tools, denied reads, partial data or stale results. Evidence older than two schedule intervals is stale. Confirm the host clock and connection before rerunning.
- System logs can flag OOM kills, disk errors, read-only filesystems, kernel faults, crashes, service failures, clock changes and restarts. WardFinch checks bounded tails of the journal or standard system and authentication logs, up to 301 lines and 640 KiB per read. Inspect the original host logs after rotation, truncation or an overlap gap. A failed read or ambiguous overlap breaks the sequence. WardFinch needs another continuous read before combining authentication counts. Center retains categories, counts, times and continuity fingerprints for these checks.
- Five failures on one host within 30 minutes trigger an authentication finding. Overlapping reads can contribute when the log remains continuous. Repeated failures without reliable times get a separate medium-risk indication. Check the original clock and events before assigning a cause.
- Account checks cover local accounts, sudo/wheel membership and the collecting account's authorized keys. Review SSH includes and conditional settings separately. Network checks use local summaries. Review unavailable evidence with the host administrator before changing permissions.

## Follow up

Open **Findings** to review the host, timestamps, evidence, gaps and related observations within 30 minutes in the same profile. Related activity alone cannot establish cause. High-risk reminders group new findings by batch, destination and language. Sign in to review them. Notifications cannot approve actions. Verify the linked collection receipt and consider the alternative explanation. Missing or mismatched evidence blocks decisions. After a verification request, check for fresh evidence that contradicts the original finding.

Administrators can record a time-limited decision with a reason, up to seven days for maintenance and 30 days for other exceptions. After remediation, request verification, run the relevant schedule and review fresh evidence before resolving. For packages with multiple installed versions, each version needs a matching vendor verdict of fixed or unaffected. Missing evidence cannot close a finding. Daily and seven-day reports use UTC calendar days and export aggregate CSV data. The rule breakdown counts review decisions, false-positive labels and failed verifications. A label count alone cannot measure a false-positive rate.

Disable the profile to stop its reads and withdraw access. This removes the associated external summaries and retains audit history. No host changes are made.
