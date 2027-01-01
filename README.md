# WardFinch

**English** · [简体中文](README_cn.md) · [Implementation plan](docs/en-US/implementation-plan.md) · [V2.1 host inspection progress](docs/en-US/implementation-plan.md#7-v21-host-inspection-backlog)

**License** · Copyright (c) 2026-2030 ShikeLabs. [SLNC-1.0](LICENSE) permits eligible users to study, modify and redistribute WardFinch for non-commercial purposes. AI-related exclusions apply. Commercial use requires [separate written authorization][commercial].

[commercial]: COMMERCIAL.md

**An AI-powered operations and security assistant for small and medium-sized businesses and systems integrators.** Open the Operations Brief to see which systems are healthy and which risks need a decision. WardFinch checks Linux resources, unusual log events, configuration changes and software versions over read-only SSH. It also provides dedicated Nginx and Caddy inspections.

[Quick start](docs/en-US/quick-start.md) · [What WardFinch checks](#what-wardfinch-checks) · [Offline UI tour](docs/wardfinch-preview.html#en-US/brief) · [Architecture and product design review](docs/en-US/design-review.md) · [Architecture and performance](docs/en-US/architecture-review.md) · [Brand mark](docs/brand/preview.html) · [Roadmap](#roadmap)

![WardFinch Operations Brief with separate inspection and identity security results](docs/images/wardfinch-brief-en-US.png)

*Screenshots use synthetic data on the `wardfinch` development branch. Center and Cloud offer English and Simplified Chinese. Existing SmartOps service names, installation paths and `SMARTOPS_*` names are retained. See the [upgrade guide](docs/en-US/upgrade.md) for license migration.*

## From alert to decision

In this example, one inspection is incomplete and three assets have recent authentication records. Choose **View security coverage**, filter by host and select **Open investigation** to inspect the evidence. The same detail is available from **Incidents**.

![An ordered sign-in investigation with evidence references, a missing timestamp and a count of related assets](docs/images/wardfinch-review-en-US.png)

In `diagnosis` and `active`, local checks correlate an SSH password failure, a successful sign-in from the same source and a later administrator group change for that account. Only records with reliable timestamps in the 30 minutes before collection establish the sequence. An open investigation can continue across successful runs for the same host and job. The detail view counts matching assets within the same authorized inspection batch. Verify the account owner and change records before drawing conclusions.

When a change is needed, an operator can request approval for a supported playbook. One administrator other than the requester reviews the change in the console within 30 minutes. After execution, review verification results and the audit history. If the remote outcome is uncertain, verify it before taking further action. WardFinch does not automatically retry the write.

## What WardFinch checks

### Linux host inspections

Administrators select [schedules for each host](docs/en-US/host-inspections.md). Four core schedules and three optional Web schedules cover **17 read-only checks and 43 distinct local rules**. Hosts need no agent.

| Frequency | Schedule | What to look for |
| --- | --- | --- |
| Every 5 minutes | Health and logs | CPU, memory, disk, service status, out-of-memory events, I/O errors and crashes |
| Every 30 minutes | Identity and configuration | Sign-in anomalies, local accounts and privileges, SSH settings, critical files, TCP listeners and firewall summaries |
| Every 6 hours | Software inventory | Distribution, kernel, dpkg or RPM package changes and version evidence for 15 key components |
| Daily | Daily reconciliation | A fresh software inventory and the system reboot marker |
| Every 5 minutes per selected server | Web requests | Nginx, Caddy and Apache counts for 401/403, repeated 404s, 429 and 5xx. Raw requests stay on the host. |

Under **Hosts → Software**, compare installed versions with evidence of running versions for components such as OpenSSH, Nginx and Java. Process names alone cannot establish running versions. Expand **components without evidence** to see what still needs verification.

Search **Advisories** by package, source package, advisory ID or CVE. Center ships without a production advisory feed. Verify the publisher’s public key, then [configure HTTPS updates or import a signed file](docs/en-US/security-updates.md). **A package without a matching advisory has unknown security status.**

Use the **KEV** filter to prioritize open vendor matches with known exploitation. Check package support dates separately. [Security integrations](docs/en-US/security-integrations.md) explains how to prepare signed catalogs, import CycloneDX, ECS and SARIF summaries, and check Agent or MCP settings offline. Imported summaries are for manual review only.

![One affected package and two packages without a matching advisory on a sample Linux host](docs/images/wardfinch-advisories-en-US.png)

### Independent collection templates

The [collection templates](center/backend/app/collector/templates.py) in **Inspections** use [11 built-in rules](aiops_common/rules.py). You can enable these templates separately.

| Supported asset | Built-in detection | Rules |
| --- | --- | ---: |
| Linux host | Failed SSH password logins and high disk usage | 2 |
| Nginx | HTTP 5xx responses, upstream timeouts, inactive service, invalid configuration | 4 |
| Caddy | HTTP 5xx responses, upstream errors, TLS certificate errors, inactive service, invalid configuration | 5 |

Open **Security Center → Detection rules** to check coverage by schedule and by template. Linux collection supports text logs and journald. You can also register databases, containers, network devices and cloud accounts. Dedicated checks require a compatible adapter.

### Daily operations

- **Review findings.** Open **Host inspections → Findings** to see evidence, gaps and related events. Administrators can set a time limit for maintenance or exceptions. After remediation, run the check again to verify recovery with fresh evidence. Export daily or seven-day host inspection summaries as CSV.

- **Host baselines.** Opt in to Linux file checks. Once an administrator confirms the first observation, the brief links subsequent changes to a review page. Restoring an earlier baseline changes only the comparison reference.
- **Compare TCP listeners.** Enable an independent Linux inspection and compare counts by address scope across two runs. Review service changes and firewall rules if wildcard listeners increase. Socket addresses and ports stay on the host.
- **Schedule inspections.** Add assets to an enabled recurring job. The brief tracks the latest scheduled result for each job separately from manual runs. It flags missing log sources, overdue jobs, and incomplete collection.
- **Get notified.** Use [group alerts](docs/en-US/quick-start.md#group-alerts) for DingTalk, WeCom, Lark / Feishu and Telegram. Configure SMTP separately. Sign in to review and act. View a weekly report in either language or export a bilingual HTML copy.
- **Investigate with AI.** Local rules can detect incidents without a model. With managed AI enabled, the brief shows a final analysis only when it matches the current evidence revision.

## Architecture and data boundaries

Customers run [WardFinch Center](deploy/docker-compose/docker-compose.center.yaml) on their own Linux infrastructure. The vendor operates [WardFinch Cloud](deploy/docker-compose/docker-compose.cloud.yaml) for licensing, installation heartbeats, quotas, and model routing.

```mermaid
flowchart TB
    subgraph Local["Customer environment · Center"]
        Jobs["Inspection schedule"] --> Collect["Observation"]
        Collect --> Detect["Rule-based detection"]
        Detect --> Brief["Operations brief"]
        Detect --> Review["Supervisor and diagnosis"]
        Review --> Brief
        Brief -->|Change requested| Approve["Human approval"]
        Approve -->|Approved| Run["Playbook and verification"]
        Run --> Audit["Results and audit history"]
    end
    subgraph Managed["Vendor environment · Cloud"]
        Gateway["Managed AI gateway"]
        License["License and quota checks"] --> Gateway
    end
    Review <-->|Selected context and analysis| Gateway
```

- **Center** stores raw logs and SSH credentials locally. Managed AI sends selected diagnostic context under the configured data policy. Provider API keys stay in Cloud. See [AI credential security](docs/en-US/ai-credential-security.md).
- **Execution** uses signed R1 playbooks and a dedicated action queue. The execution center evaluates requests against versioned risk policies. For approved changes, the agent can call only the authorized registered tool through MCP. The model has no direct shell access. Center verifies the signed license, policy, grant and playbook in Python. Rust Guard currently reports process status.
- **Seven agents** share one runtime. A deterministic supervisor coordinates observation and diagnosis. Detection evaluates rules. Separate agents handle approval, execution with verification and one-way reminders.

Remote changes default to disabled. A write pilot requires `SMARTOPS_REMOTE_WRITES_ENABLED=1` and effective `active` mode. Legacy activations require a replacement code from the Cloud operator and a newly signed token. Follow [Quick start](docs/en-US/quick-start.md) to verify the license public key and SSH host identities.

Agent takeover starts at `off` on a fresh installation. The effective stage is the lower of `SMARTOPS_AGENT_RUNTIME_MODE` and `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE`. Validate each stage in order, `off → shadow → diagnosis → active`. The diagnosis agent requires `diagnosis` or `active` plus the `ai_analysis` entitlement. Approval and execution agents can take over only in `active`. Administrators can check stages and roles under Settings → Configuration → Agent runtime.

## Install and run your first check

1. **Choose the installer.** Customers use `smartops-center-linux-amd64-<version>.run`. The Cloud operator uses `smartops-cloud-linux-amd64-<version>.run` on a separate host. You need Linux amd64, Docker Engine 24 or later, and Docker Compose v2.
2. **Verify before installing.** Use **Releases** in Cloud to generate the first installation command. Compare the publisher checksum, then run `verify --require-signed` and `check --cloud-url` with the provider URL. Follow the [single-file installation guide](docs/en-US/installation.md) for signature verification, configuration, installation, and health checks. Set `SMARTOPS_CLOUD_URL` to the private Cloud API endpoint. Keep both backend APIs, PostgreSQL, and Redis off the public network. See [split deployment](docs/en-US/split-deployment.md).
3. **Connect one asset.** Follow the [Operations Brief guide](docs/en-US/quick-start.md) to confirm licensing and test read-only access to one authorized Linux host.
4. **Enable host inspections.** As an administrator, open **Security Center → Host inspections → New profile**. Select the host and schedules. Choose **Preview reads**, review the permissions and scope, then select **Enable profile**.
5. **Check the evidence.** In **Profiles**, select **Run now** for each enabled schedule. Review missing tools or access under **Hosts → Checks**. CPU, I/O wait and log continuity need at least two samples. A host with complete evidence can still have high-risk findings.
6. **Add templates as needed.** In **Inspections**, create a recurring Linux, Nginx or Caddy job. After its first scheduled run, confirm automatic coverage in the **Operations Brief**.

See the [deployment guide](docs/en-US/deployment.md) for the acceptance checklist and the [upgrade guide](docs/en-US/upgrade.md) for release maintenance.

## Roadmap

A [local test with 100 synthetic hosts](docs/en-US/implementation-plan.md#det-17-capacity-results) covered 24 consecutive five-minute windows. The rerun verified 12,700 check receipts with no missing or duplicate windows and no remaining backlog. Customer network loads and real distribution advisory coverage still need field validation. See the [architecture and performance review](docs/en-US/architecture-review.md).

| Stage | Scope |
| --- | --- |
| Implemented on this branch | Linux and Web inspections, signed advisories, support dates, external report summaries, evidence-based investigations, risk review and bilingual reminders. Remote changes are disabled by default. |
| Further validation and coverage | Distribution catalogs, SSH keys for additional accounts, conditional settings and the accuracy of cross-host correlations. |
| Planned | Database and container checks, per-dependency assessments, certificate and backup checks, and change impact analysis. |

The [specialist detection proposal](docs/en-US/agent-architecture.md#specialist-detection) describes nine specialist detectors sharing one runtime. The nine specialists remain a design proposal.

## Development and release

With Pandoc installed, run `python scripts/build_design_kit.py` from the repository root to create `dist/WardFinch-Design-Kit.zip`. Extract it and open `WardFinch/index.html` in a browser. The offline kit includes the bilingual tour, logo, design and architecture reviews, implementation plan, quick start, host inspections and advisory update guides.

Run checks from the repository root with Python 3.11+, the [Center](center/backend/pyproject.toml) and [Cloud](cloud/backend/pyproject.toml) dependencies, pytest, Rust/Cargo, Node.js, and pnpm installed.

```bash
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
python -m pytest
(cd guard && cargo test)
(cd center/frontend && pnpm install && pnpm run build)
(cd cloud/frontend && pnpm install && pnpm run build)
```

After building both frontends, run the bilingual console checks with a locally installed Chrome. The tests use synthetic data and block external requests. Set `CHROME_BIN` for a custom Chromium path and `WARDFINCH_SCREENSHOTS` to a temporary directory to save screenshots.

```bash
(cd tests/ui && pnpm install --frozen-lockfile --ignore-scripts && pnpm test)
```

Sign-in, coverage and notification tests use SQLite with foreign keys by default. Set `SMARTOPS_TEST_POSTGRES_URL` to a **migrated, disposable and empty Center test database** to repeat them in isolated PostgreSQL transactions. Never use customer databases.

To build signed installers, follow the [release instructions](docs/en-US/release.md). Point `SMARTOPS_RELEASE_SIGNING_KEY` to a private key file outside the repository.

```bash
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

See the [collaboration guide](AGENTS.md) for change requirements and the [demo guide](docs/en-US/demo.md) for a walkthrough.
