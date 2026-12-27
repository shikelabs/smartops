# SmartOps AI Operations Assistant

**English** · [简体中文](README_cn.md)

SmartOps helps systems integrators and small and midsize businesses monitor Linux infrastructure, investigate incidents, and review proposed changes before execution. Customers run **SmartOps Center** in their own Linux environment. The vendor runs **SmartOps Cloud** for licensing and managed AI.

SmartOps connects collection, detection, diagnosis, human approval, execution, verification, and audit. Agents have specific operational roles. The product does not provide a workflow canvas, a plugin marketplace, or autonomous access to an arbitrary shell.

## Features

Center opens on the **operations brief** (管家简报). It highlights urgent incidents, pending approvals, uncertain execution results, and gaps in scheduled inspections. Select **控制台** for the full console. Configure a recurring job for each asset you want to monitor.

- Organize assets, manage account credentials, and test SSH connectivity.
- Inspect Linux hosts, Nginx, and Caddy on demand or on a schedule, using text logs or journald.
- Store raw logs locally, detect events with rules, and investigate incidents with managed AI.
- Review R1 playbooks, approve actions, and inspect execution results, verification checks, and audit records.
- Track activity in Center, generate weekly reports in Chinese, and connect SMTP and messaging channels.
- Manage licenses, installations, heartbeats, asset quotas, the model catalog, and OpenAI-compatible model routing in Cloud.
- Both consoles default to Simplified Chinese. API field names remain in English for compatibility.

The asset catalog also includes databases, middleware, network devices, containers, cloud accounts, and web services. You can register these assets even if no adapter is available. Automated inspection and execution depend on adapter support.

## Center agents

Center divides operational responsibilities among specialized agents. The runtime uses the lower of the requested stage (`SMARTOPS_AGENT_RUNTIME_MODE`) and the approved stage (`SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE`). Validate each stage before advancing through `off → shadow → diagnosis → active`.

```text
Assets and logs
    -> Supervisor
    -> Observation
    -> Detection
    -> Diagnosis
    -> Approval and human review
    -> Execution and verification
    -> Audit and review
    -> Next observation
```

### Integration status

Existing services, tools, and asynchronous tasks also support these workflows. An agent counts as integrated once it is registered with the production dispatcher and verified through the persistent runtime, tool registry, and operational workflow.

| Agent | Scope | Behavior |
| --- | --- | --- |
| Supervisor | Diagnosis workflow | A deterministic state machine consumes `detection.completed`, diagnosis, and observation events. It schedules bounded subtasks and recovers persisted work. |
| Observation | Integrated | Handles `collection.request.v1`, collection workers, result events, and recovery. |
| Detection | Integrated | Evaluates rules, creates and deduplicates incidents, versions evidence, and routes `detection.completed` to the supervisor. |
| Diagnosis | Licensed | Runs read-only R0 analysis via `diagnosis.analyze.v1` with layered instructions, Center and Cloud validation, and persisted results. Requires `diagnosis` or `active` and the `ai_analysis` entitlement. |
| Approval | Active only | Applies risk policy, captures approval snapshots, and persists the wait for human review. |
| Execution and verification | Active only | Runs signed R1 playbooks with prechecks, execution, and postchecks on a dedicated action queue. |
| Interaction | Licensed | Routes linked direct messages to individual AgentSessions. A deterministic command gate runs before the model. Approval decisions use compare-and-set on `pending`; replies use an outbox. The legacy synchronous path remains in `off` and `shadow`. |

WeChat, QQ, Feishu, DingTalk, and WeCom adapters handle connectivity, signature verification, identity binding, deduplication, and delivery. Each operator's direct chat has its own session with the interaction agent.

`center-worker` and `center-scheduler` run background work. Rust Guard enforces licenses, capabilities, quotas, and signatures. Operational policy and agent orchestration stay separate from these services.

### Requirements for new Center capabilities

Before adding UI, API, or worker code, document the following decisions.

1. Which agent owns the capability, and what state should it reach?
2. What structured context does it read and write? What are the input and output contracts?
3. Which tools may it use? Specify risk levels, idempotency keys, timeouts, and failure handling.
4. Which state transitions require human approval or Guard checks?
5. How will the system record steps, tool calls, safe model input summaries, human decisions, results, and verification evidence?

The Ops Agent Runtime provides sessions, tasks, steps, events, tool calls, lease recovery, and a dedicated service. Build deterministic observation, detection, approval, and execution checks before integrating model-assisted workflows. Keep tools bounded and never grant the model direct server shell access. See [Agent architecture](docs/agent_architecture.md).

## System boundaries

| Customer environment — Center | Vendor environment — Cloud |
| --- | --- |
| Assets, credentials, logs, approvals, execution, and local audit | Licenses, installations, heartbeats, model routing, and cloud audit |
| PostgreSQL, Redis, Guard, workers, and scheduler | PostgreSQL and Cloud API |

- Center stores raw logs and SSH credentials locally. Managed AI sends selected diagnostic context to the Cloud gateway.
- Provider API keys stay in Cloud. Customer browsers, Center, and installation bundles do not receive them.
- Center uses an installation token for managed AI and stores it encrypted locally to resume heartbeats after a restart without registering again.
- Expose only frontend ports publicly. Keep PostgreSQL, Redis, and both backend APIs private.

## Services

**Center Compose** runs PostgreSQL, Redis, Guard, `center-backend`, `center-worker`, `center-agent-runtime`, `center-agent-actions`, `center-scheduler`, `center-im-gateway`, and `center-frontend`.

**Cloud Compose** runs PostgreSQL, `cloud-backend`, and `cloud-frontend`.

For production, deploy Cloud on the vendor side and Center at the customer site. See [Split deployment](docs/split_deployment_guide.md).

## Quick start

### Local checks

Run from the repository root with the development dependencies installed.

```bash
pytest
(cd guard && cargo test)
(cd center/frontend && pnpm install && pnpm run build)
(cd cloud/frontend && pnpm install && pnpm run build)
```

### Build the release bundles

```bash
export SMARTOPS_RELEASE_SIGNING_KEY=/secure/path/smartops-release-key.pem
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

The build produces two standalone installers.

- `smartops-cloud-linux-amd64-<version>.run`
- `smartops-center-linux-amd64-<version>.run`

Each includes amd64 images, Compose configuration, migrations, backup, upgrade, rollback, and health check tools, configuration templates, a release manifest, an SBOM, and signatures. Installers require no source extraction or manual image import. Follow the [single-file deployment guide](docs/single_package_deployment_guide.md) for customer delivery.

### Install Center from the legacy online package

This path remains available for development compatibility. For a first installation, copy the configuration template and follow the [deployment guide](docs/deployment_guide.md) before running the installer. Preserve any existing configuration.

```bash
cp -n deploy/docker-compose/.env.example deploy/docker-compose/.env
# Edit deploy/docker-compose/.env before running the next command.
scripts/install.sh
```

The deployment guide also covers upgrades and initial smoke tests. For split deployments, set `SMARTOPS_CLOUD_URL` to the Cloud API address on the internal or private network, not the public frontend URL.

## Verify the workflow

1. Create a license in Cloud, activate it in Center, and confirm a heartbeat.
2. Add an asset, bind credentials, and test SSH connectivity.
3. Create or run an inspection and confirm that a worker consumes the task and records the result.
4. Review an incident and request AI analysis. Check that only recommendations requiring action enter approval.
5. Approve through the console or a linked messaging channel and run the R1 playbook.
6. Check execution results, verification, activity history, and the Chinese weekly report.

## Documentation

- [Single-file deployment](docs/single_package_deployment_guide.md)
- [Deployment guide](docs/deployment_guide.md)
- [Split deployment](docs/split_deployment_guide.md)
- [Upgrade guide](docs/upgrade_guide.md)
- [Agent architecture](docs/agent_architecture.md)
- [AI credential security](docs/ai_credential_security.md)
- [Demo delivery](docs/demo_delivery_guide.md)
