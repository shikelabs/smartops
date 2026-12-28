# SmartOps

**English** · [简体中文](README_cn.md)

**Your AI operations steward for Linux infrastructure.** SmartOps runs scheduled checks, groups related events into incidents, and brings urgent decisions to the top of your operations brief. It helps systems integrators and small and midsize teams run Linux hosts, Nginx, and Caddy.

[Install Center](docs/single_package_deployment_guide.md) · [Agent architecture](docs/agent_architecture.md) · [Roadmap](#roadmap)

![SmartOps operations brief showing an Nginx timeout across two gateways and the latest scheduled checks](docs/images/center-brief.jpg)

*Both screenshots show the current Center UI running locally with synthetic assets, incidents, and AI analysis. The consoles use Simplified Chinese.*

## From alert to decision

All three scheduled checks above finished successfully. Two gateways still reported **Nginx upstream timeouts**. A successful check means SmartOps collected the evidence. The service can still have a problem.

Open **查看事件中心** (Incident Center), then **查看详情** (Details). In this example, the analysis suggests comparing application latency with recent releases. There is no proposed server change, so the operator can investigate without approving a playbook.

![Incident details for the same Nginx timeout, including affected assets, possible causes, and suggested checks](docs/images/center-incident.jpg)

When a change is needed, an operator can request approval for a supported playbook. A system administrator reviews the request in the console. After execution, review verification results and the audit history. If the remote outcome is uncertain, verify it before taking further action. SmartOps does not automatically retry the write.

## What SmartOps checks

| Supported asset | Built-in detection | Rules |
| --- | --- | ---: |
| Linux host | Failed SSH password logins and high disk usage | 2 |
| Nginx | HTTP 5xx responses, upstream timeouts, inactive service, invalid configuration | 4 |
| Caddy | HTTP 5xx responses, upstream errors, TLS certificate errors, inactive service, invalid configuration | 5 |

The [collection templates](center/backend/app/collector/templates.py) feed [11 built-in rules](aiops_common/rules.py). Linux collection supports text logs and journald. You can also register databases, containers, network devices, and cloud accounts in the asset inventory. Automated checks require a compatible adapter.

- **Schedule inspections.** Add assets to an enabled recurring job. The brief tracks the latest scheduled result for each job separately from manual runs. It flags missing log sources, overdue jobs, and incomplete collection.
- **Get notified.** Configure messaging channels or SMTP policies for incident notifications. Review activity and Chinese weekly reports in Center.
- **Investigate with AI.** Local rules can detect incidents without a model. With managed AI enabled, the brief shows a final analysis only when it matches the current evidence revision.

## Architecture and data boundaries

Customers run [SmartOps Center](deploy/docker-compose/docker-compose.center.yaml) on their own Linux infrastructure. The vendor operates [SmartOps Cloud](deploy/docker-compose/docker-compose.cloud.yaml) for licensing, installation heartbeats, quotas, and model routing.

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

- **Center** stores raw logs and SSH credentials locally. Managed AI sends selected diagnostic context under the configured data policy. Provider API keys stay in Cloud. See [AI credential security](docs/ai_credential_security.md).
- **Execution** uses signed R1 playbooks and a dedicated action queue. The execution center evaluates requests against versioned risk policies. For approved changes, the agent can call only the authorized registered tool through MCP. The model has no direct shell access. Rust Guard enforces licenses, capabilities, quotas, and signatures.
- **Seven agents** share one runtime. A deterministic supervisor coordinates observation and diagnosis. Detection evaluates rules. Separate agents handle approval, execution with verification, and interaction through linked direct messages.

Agent takeover starts at `off` on a fresh installation. The effective stage is the lower of `SMARTOPS_AGENT_RUNTIME_MODE` and `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE`. Validate each stage in order, `off → shadow → diagnosis → active`. The diagnosis and interaction agents require `diagnosis` or `active` plus the `ai_analysis` entitlement. Approval and execution agents can take over only in `active`.

## Install and run your first check

1. **Choose the installer.** Customers use `smartops-center-linux-amd64-<version>.run`. The Cloud operator uses `smartops-cloud-linux-amd64-<version>.run` on a separate host. You need Linux amd64, Docker Engine 24 or later, and Docker Compose v2.
2. **Verify before installing.** Follow the [single-file installation guide](docs/single_package_deployment_guide.md) for signature verification, configuration, installation, and health checks. Set `SMARTOPS_CLOUD_URL` to the private Cloud API endpoint. Keep both backend APIs, PostgreSQL, and Redis off the public network. See [split deployment](docs/split_deployment_guide.md).
3. **Connect one asset.** From **管家简报** (Operations Brief), open **控制台** (Console). Activate the license, confirm a heartbeat, bind SSH credentials to a supported asset, and test the connection.
4. **Confirm automatic collection.** In **巡检任务** (Inspections), create and enable a recurring job. After the first scheduled run, check its status under **巡检记录** and confirm the asset appears in the brief's coverage count. Configure notification channels if you want alerts outside Center.

For the full acceptance checklist and legacy online package, see the [deployment guide](docs/deployment_guide.md). For an existing installation, see the [upgrade guide](docs/upgrade_guide.md).

## Roadmap

| Stage | Scope |
| --- | --- |
| Available | Operations brief, scheduled collection, shared detection agent, licensed AI diagnosis, human approval, controlled execution, verification, and reporting |
| Design proposal | Nine specialist detectors under the existing detection agent. The proposed first group covers identity, network, and container security. The remaining domains are host security, patch management, databases, web services, performance, and logs. |
| Planned | Correlate findings across hosts, evaluate dependencies before a change, and recheck the affected services after remediation. |

The [specialist detection proposal](docs/agent_architecture.md#专项检测-agent-架构设计) describes how to add these capabilities without creating a separate runtime for every rule. The nine specialists are not deployed today.

## Development and release

Run checks from the repository root with Python 3.11+, the [Center](center/backend/pyproject.toml) and [Cloud](cloud/backend/pyproject.toml) dependencies, pytest, Rust/Cargo, Node.js, and pnpm installed.

```bash
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
python -m pytest
(cd guard && cargo test)
(cd center/frontend && pnpm install && pnpm run build)
(cd cloud/frontend && pnpm install && pnpm run build)
```

To build signed installers, follow the [release instructions](deploy/release/README.md). Point `SMARTOPS_RELEASE_SIGNING_KEY` to a private key file outside the repository.

```bash
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

See the [collaboration guide](AGENTS.md) for change requirements and the [demo guide](docs/demo_delivery_guide.md) for a walkthrough.
