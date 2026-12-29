# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

For Agent, runtime mode, migration, queue, approval, execution, managed AI, credential, or deployment work, first use `.agents/skills/smartops-development/SKILL.md` and run its invariant checker before completion.

## Build & Test

```bash
# Python (all tests, from repo root)
pytest

# Single test file
pytest tests/test_center_auth.py
pytest tests/test_observation_agent.py

# Rust guard sidecar
cd guard && cargo test

# Frontend (build check — no test runner configured)
cd center/frontend && pnpm install && pnpm run build
cd cloud/frontend && pnpm install && pnpm run build
```

## Run Locally

```bash
# Center backend (main API)
uvicorn center.backend.app.main:app --reload --port 8000

# Center worker — collection queue (Dramatiq task queue)
dramatiq center.backend.app.worker.collection --queues default

# Center worker — agent runtime queue (Dramatiq)
dramatiq center.backend.app.agents.worker --queues agent-runtime

# Center worker — approved write actions (Dramatiq, no automatic retry)
dramatiq center.backend.app.worker.actions --queues agent-actions

# Center scheduler (heartbeat + scheduled jobs + agent dispatch)
python -m center.backend.app.scheduler.service

# Cloud backend
uvicorn cloud.backend.app.main:app --reload --port 8001
```

## Docker Deployment

```bash
# Deploy Center (user-local service)
cd deploy/docker-compose && docker compose -f docker-compose.center.yaml up -d

# Deploy Cloud (license/AI routing service)
cd deploy/docker-compose && docker compose -f docker-compose.cloud.yaml up -d

# Deploy both services together (development/testing)
cd deploy/docker-compose && docker compose up -d
```

## Architecture Overview

SmartOps is a two-service AIOps platform: a customer-local **Center** service that manages assets and executes remediation playbooks, and a **Cloud** service that authorizes licenses and routes managed AI analysis.

Center uses seven logical roles. The durable runtime coordinates bounded observation, detection, diagnosis, approval and verification. Interaction formats one-way reminders.

### Directory Layout

| Directory | Purpose |
|---|---|
| `aiops_common/` | Shared domain primitives — license tokens, playbook engine, rule engine, crypto, secret envelope, approvals |
| `center/backend/` | Center FastAPI app — monolithic `main.py` with all routes; services, models, schemas in `app/` subpackages |
| `center/backend/app/agents/` | Agent runtime — contracts, dispatcher, tool registry, worker, and per-agent implementations |
| `center/backend/app/im/` | Fixed outbound group notification adapters |
| `center/backend/app/scheduler/` | License heartbeat, scheduled collection jobs, and agent dispatch cycle |
| `center/backend/app/worker/` | Dramatiq task queue worker for collection runs and notifications |
| `center/frontend/` | React/Vite/Ant Design admin console for the Center |
| `cloud/backend/` | Cloud FastAPI app — similarly monolithic; license issuance, installation heartbeat, AI model catalog + routing |
| `cloud/frontend/` | React/Vite/Ant Design admin console for the Cloud |
| `guard/` | Rust sidecar — package signature verification and license capability gating |
| `tests/` | pytest suite with `conftest.py` setting `SMARTOPS_AUTH_DISABLED=1` and encryption key |
| `deploy/` | Docker Compose scaffold and release build scripts |
| `scripts/` | Install/uninstall/migration/dev helper scripts (migrate_database.py) |
| `playbooks/` | Default signed Playbooks for Nginx and Caddy (R1 risk level) |
| `rules/` | Default collection rules for Linux, Nginx, Caddy |
| `docs/` | Deployment guide, upgrade guide, design docs, and agent architecture specs |

### Center Service Architecture

The Center runs as multiple processes:

| Process | Command | Purpose |
|---|---|---|
| **center-backend** | `uvicorn center.backend.app.main:app` | Main API server handling HTTP requests |
| **center-worker (collection)** | `dramatiq ...worker.collection --queues default` | Async task executor for collection runs |
| **center-worker (agent)** | `dramatiq ...agents.worker --queues agent-runtime` | Async task executor for agent runtime tasks |
| **center-worker (actions)** | `dramatiq ...worker.actions --queues agent-actions` | Isolated executor for approved write actions; no automatic retry |
| **center-scheduler** | `python -m center.backend.app.scheduler.service` | License heartbeat (every 15 min), job scheduling, and agent task dispatch (every 30 sec) |
| **guard** | `smartops-guard` | Rust sidecar for Playbook/rule signature verification |

### Key Architectural Patterns

**Monolithic FastAPI apps (legacy — being refactored).** Both `center/backend/app/main.py` and `cloud/backend/app/main.py` define all API routes directly in the app module with inline handlers. Service logic lives in `app/services/` as repository classes that take a SQLAlchemy `Session`. The Center is being decomposed into agents that progressively take over responsibilities; legacy endpoints still function during the transition.

**Dependency injection via FastAPI Depends.** Database sessions, SSH runners, AI providers, and license activators are all injected with `Depends(get_session)`, `Depends(get_ssh_runner)`, etc.

**License-based capability gating.** The `_require_capability(capability, session)` helper (center) checks the license state before allowing write operations. The license state is derived from `LicensePolicy.evaluate()` based on expiration, heartbeat status, and `enabled_features`. Capabilities include `asset_write`, `collection`, `playbook_execution`, `ai_analysis`, `weekly_report`.

**Console approval.** One other signed-in administrator reviews the frozen action within 30 minutes. A message can direct the reviewer to the console. The `If-Match` digest protects the reviewed version. The decision, grant, state and work item commit together. Check the effective `active` stage and `SMARTOPS_REMOTE_WRITES_ENABLED=1` before each write. Isolate ambiguous results for manual reconciliation.

**Encrypted secrets.** Credentials, IM webhook URLs, and signing secrets are stored encrypted with AES-GCM via `aiops_common/secret_envelope.py`. Requires `SMARTOPS_CENTER_ENCRYPTION_KEY` env var (32-byte URL-safe Base64 key).

**License tokens.** Cloud signs Ed25519 v2 tokens with an owner-only key at `SMARTOPS_LICENSE_SIGNING_KEY_FILE`. Center revalidates the signature and stored claims against `SMARTOPS_LICENSE_PUBLIC_KEY_FILE` at authorization and heartbeat time. A heartbeat is required every 24 hours to keep a license active.

**Database.** SQLite by default (`smartops-center.db`, `smartops-cloud.db`), PostgreSQL supported via `DATABASE_URL` env var. SQLAlchemy ORM with separate Alembic version tables (`center_alembic_version`, `cloud_alembic_version`). All Center models are in `center/backend/app/models.py`; Cloud models are in `cloud/backend/app/models.py`.

**Database migrations.** Alembic is used for schema migrations. Run `python scripts/migrate_database.py center --database-url <url>` to upgrade the Center database, or `python scripts/migrate_database.py cloud` for the Cloud database.

**Frontend.** The Center and Cloud React apps share identity assets under `frontend_shared/`. Both use Vite + TypeScript + Ant Design. Center has pages for assets, credentials, inspections (collection jobs/runs), events (incidents + approvals), IM integration, notifications, operations history, user management, and system settings. Cloud has model management, model gateway, and license dashboard.

**Runtime enforcement.** Center performs online authorization in Python and verifies the published catalog. The Rust Guard process currently reports startup status. Keep production decisions in Center until an independently tested integration replaces that boundary.

**Group alerts.** DingTalk, WeCom, Lark / Feishu and Telegram only receive fixed reminders. Retain the encrypted legacy configuration on upgrade. No callbacks, polling, chat commands or approval actions are enabled.

**Dramatiq task queue.** Collection runs are enqueued via Redis and processed asynchronously by `center-worker`.

**SMTP notifications.** Email delivery via `SMTPNotificationRepository` with outbox pattern for retry handling.

### Multi-Agent System (in progress)

The Center is being refactored into 7 specialized agents coordinated by the agent runtime:

| Agent | Type Key | Status | Responsibility |
|---|---|---|---|
| Ops 总控 Agent | `supervisor` | Implemented (diagnosis slice), registered | Deterministic incident-diagnosis state machine, task sequencing, recovery |
| 观测 Agent | `observation` | Implemented | Asset data collection via SSH, collection run management |
| 检测 Agent | `detection` | Implemented | Event pattern matching, incident creation, routes `detection.completed` to Supervisor |
| 诊断 Agent | `diagnosis` | Implemented, license-gated registration | AI-powered root cause analysis, routed through Cloud; read-only R0 |
| 审批 Agent | `approval` | Implemented, active-gated | Console decision, policy enforcement, durable continuation |
| 执行验证 Agent | `execution_verification` | Implemented, active-gated | Playbook execution with precheck/execute/postcheck verification |
| 交互 Agent | `interaction` | Deterministic | Render outbound reminders. Drain old chats without dispatching commands or calling models. |

**Agent runtime core** (`center/backend/app/agents/`):

| Module | Purpose |
|---|---|
| `contracts.py` | Agent type definitions, status types, `AgentEventEnvelope`, ID generation |
| `modes.py` | Runtime mode: `off` / `shadow` / `diagnosis` / `active` (env var `SMARTOPS_AGENT_RUNTIME_MODE`) |
| `repository.py` | `AgentRuntimeRepository` — durable state transitions for sessions, tasks, steps, events, leases |
| `runtime.py` | `AgentDispatcher` — routes tasks to registered agent handlers by type |
| `api.py` | FastAPI router at `/api/agent` — runtime status, session list/detail, timeline, cancel/retry |
| `worker.py` | Dramatiq actor on `agent-runtime` queue — claims tasks, invokes dispatcher, maintains heartbeat |
| `tools.py` | `ToolDefinition`, `ToolExecutionContext`, `ToolResult` with risk levels |
| `tool_registry.py` | `ToolRegistry` — policy enforcement, idempotency keys, audit trail per tool call |
| `observation.py` | `ObservationAgent` — collection orchestration and evidence linkage |
| `detection.py` | `DetectionAgent` — incident creation with downstream capability checks |
| `diagnosis.py` | `DiagnosisAgent` — read-only R0 model analysis, local + Cloud validation, analysis persistence |
| `diagnosis_context.py` | Bounded, secret-free diagnosis context assembly |
| `supervisor.py` | `SupervisorAgent` + pure transition table for the incident-diagnosis workflow |
| `supervisor_repository.py` | `SupervisorStateRepository` — optimistic state projection with CAS |
| `supervisor_reconciler.py` | Routes unconsumed `detection`/`diagnosis`/`observation` events into Supervisor tasks |
| `model_factory.py` | License-backed model clients for diagnosis and controlled execution planning |
| `interaction.py` | Fixed incident, approval and test reminders with console destinations |
| `approval.py` | `ApprovalAgent` — risk policy and durable human-approval waiting |
| `execution.py` | `ExecutionAgent` — approval validation and isolated action dispatch |

**Database tables** (in `models.py`): `agent_sessions`, `agent_tasks`, `agent_steps`, `agent_events`, `agent_tool_calls`, `agent_supervisor_states`, `agent_conversation_links`

**Runtime modes** (env var `SMARTOPS_AGENT_RUNTIME_MODE`):

| Mode | Behavior |
|---|---|
| `off` | Legacy collection only — no agent involvement |
| `shadow` | Agent creates sessions/tasks but legacy code executes; agent tracks results |
| `diagnosis` | Observation, detection, Supervisor, and license-gated Diagnosis Agents take over the read/analysis loop; no approval/execution |
| `active` | Enables registered action Agents; unavailable handlers remain on guarded legacy paths |

`diagnosis` mode requires a persisted license granting `ai_analysis` (evaluated from the database, never process-global state) for the Diagnosis handler to register.

New installations default to `off`. Production rollout is gated by `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE`.

### Domain Concepts

- **Asset**: A Linux server reachable via SSH, with optional platform type, node (organizational tree), and credential bindings
- **Credential**: SSH authentication (password or private key) stored with encrypted secrets; supports typed credentials (password/private_key) with asset-specific bindings
- **Collection Job / Run**: Scheduled or manual data collection from assets using SSH command templates; runs are enqueued and executed asynchronously via Dramatiq
- **Incident**: Created when collected log events match detection rules (disk usage, 5xx errors, service failures, etc.)
- **Playbook**: A signed remediation script with precheck/execute/postcheck phases, restricted to R1 risk level in commercial v1
- **Approval**: A registered change requires one independent administrator decision. IM links open the authenticated console.
- **AI Analysis**: Managed AI analysis of incidents, routed through the Cloud service to configured AI models
- **Weekly Report**: Aggregated health/operations report generated manually or on schedule
- Group notifications use only official provider endpoints. Never log webhook addresses, chat IDs or bot tokens.
- **SMTP Notification**: Email alerts for incidents and system events
- **Operations (Audit)**: All significant actions are recorded in `system_audit_logs` with actor, action, object, result, risk level
- **Agent Session**: A top-level agent interaction — created per trigger source (manual or scheduled), tracks overall goal and status across multiple agent tasks
- **Agent Task**: A unit of work for a specific agent type, persisted in `agent_tasks` with lease-based claiming, retry tracking, and idempotency keys
- **Agent Step**: Tracks progress within a task — each step records agent_type, status, and input/output summaries
- **Agent Event**: Immutable event log with sequence numbers, correlation IDs, and causation IDs for debugging agent chains
- **Agent Tool Call**: Audit record of every tool invocation with risk level, input hash, and idempotency check
- **Runtime Mode**: Controls agent takeover level — `off` (legacy), `shadow` (track only), `diagnosis` (observation agent active), `active` (full agent system)

### Common Patterns

- Repositories are instantiated per-request with `Repository(session)` — no global singleton state
- All secrets use `seal_secret()`/`open_secret()` from `aiops_common/secret_envelope`
- Asset import supports CSV and XLSX with two-phase preview-then-commit
- SSH connections resolve credentials from asset-to-credential bindings with fallback to the asset's direct credential
- Collection runs use an active-run unique partial index to prevent duplicate concurrent runs per job
- Test conftest auto-sets `SMARTOPS_CENTER_ENCRYPTION_KEY` and `SMARTOPS_AUTH_DISABLED=1` on every test

### Key Environment Variables

| Variable | Service | Purpose |
|---|---|---|
| `SMARTOPS_CENTER_ENCRYPTION_KEY` | Center | AES-GCM encryption key for secrets |
| `SMARTOPS_CLOUD_ENCRYPTION_KEY` | Cloud | AES-GCM encryption key for secrets |
| `SMARTOPS_CLOUD_URL` | Center | URL of Cloud service for license activation/heartbeat |
| `SMARTOPS_LICENSE_KEY` | Center | License key for activation |
| `SMARTOPS_PUBLIC_BASE_URL` | Center | HTTPS console origin for notification links |
| `SMARTOPS_REMOTE_WRITES_ENABLED` | Center | Default `0`. Use `1` only for an approved change pilot |
| `SMARTOPS_SSH_KNOWN_HOSTS` | Center | File of independently verified SSH host identities |
| `SMARTOPS_LICENSE_PUBLIC_KEY_FILE` | Both | Trusted Ed25519 issuer public keys |
| `SMARTOPS_LICENSE_SIGNING_KEY_FILE` | Cloud | Owner-only Ed25519 issuer key |
| `SMARTOPS_CLOUD_AI_ENDPOINT` | Cloud | AI provider API endpoint |
| `SMARTOPS_CLOUD_AI_API_KEY` | Cloud | AI provider API key |
| `SMARTOPS_CLOUD_AI_MODEL` | Cloud | Default AI model name |
| `DATABASE_URL` | Both | PostgreSQL connection URL |
| `REDIS_URL` | Center | Redis connection URL for task queue |
| `SMARTOPS_AUTH_DISABLED` | Both | Disable authentication (for testing) |
| `SMARTOPS_AGENT_RUNTIME_MODE` | Center | Agent runtime mode: `off`, `shadow`, `diagnosis`, or `active` (default: `off`) |
| `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE` | Center | Gate for progressive agent rollout |
