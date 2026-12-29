# SmartOps Architecture Checklist

## DSH Research Boundary

Before changing Agent Runtime architecture, review `docs/research/dsh/decision-matrix.md`. DSH remains a research reference: it is not a SmartOps production dependency or alternate runtime. Any DSH dependency, Node sidecar, external Agent Provider, dynamic Skill/Preset, or general-purpose tool requires a new approved design and threat model; research decisions cannot enter production code directly.

## Service Boundary

- **Center:** customer-local assets, credentials, collection, incidents, approvals, execution, reports, users, messages, and audit.
- **Cloud:** licenses, installation heartbeats, model catalog/routing, encrypted upstream API keys, and AI usage records.
- Center calls the Cloud AI gateway; upstream provider keys never reach Center or browsers.

## Seven-Agent Model

| Agent type | Boundary | Current integration |
|---|---|---|
| `supervisor` | Sequence diagnosis workflows and recover them | Registered; deterministic incident-diagnosis state machine |
| `observation` | Collect asset evidence | Registered; collection worker executes SSH reads |
| `detection` | Match evidence and persist incidents | Registered; routes `detection.completed` to Supervisor |
| `diagnosis` | Produce structured AI analysis | Registered when persisted license grants `ai_analysis` in `diagnosis`/`active` mode; read-only R0, validated locally and at the Cloud |
| `approval` | Apply risk policy and wait for human decision | Registered; takeover only in `active` |
| `execution_verification` | Revalidate approval and dispatch verified actions | Registered; takeover only in `active` |
| `interaction` | Render one-way group reminders | No model or inbound commands. Retire historical chat tasks without side effects. |

Agent availability is defined by dispatcher registration, not by the presence of a source file or schema.

Diagnosis and Supervisor compose as one durable workflow: Detection publishes
`detection.completed`; the deterministic Supervisor state machine consumes it and
creates bounded `diagnosis`/`observation` child tasks (never approval/execution);
Diagnosis requests at most two supplementary Observation rounds and persists a
final `AIAnalysisRecord`; only the newest final analysis for the current evidence
revision is eligible for manual approval. The Scheduler reconciles unconsumed
`detection`/`diagnosis`/`observation` events into idempotent Supervisor tasks
before dispatch.

Interaction formats fixed incident, approval, recovery and test reminders for DingTalk, WeCom, Lark / Feishu
and Telegram. Keep the provider endpoints constrained and encrypted. Use the existing notification
outbox for incident, approval and verified recovery reminders. Commit with the source decision,
freeze the revision, destination and language, and publish only after commit. Check current
authority and evidence before sending. Bind each receipt to the claimed attempt and release
database connections during external I/O. Limit delivery history to administrators and safe
status fields. Group messages include no raw evidence, credentials, action
parameters or approval tokens. The authenticated console owns all decisions. Old chat tasks
finish without replies, analysis, approval or execution. Preserve historical bindings on upgrade
and stop the retired gateway within the Compose project.

## Durable Identity

Keep these IDs linked through production code: `session_id`, `task_id`, `step_id`, domain object ID, approval ID, action-run ID, and idempotency key. A test must not manually backfill a link omitted by production.

Approval reuse requires matching incident, Playbook, risk, evidence revision, and canonical parameter hash. Execution continues the persisted approval task's Agent session.

## State And Mode Rules

- Runtime modes: `off < shadow < diagnosis < active`; effective mode is capped by the approved stage.
- `shadow` records but does not take over business execution.
- `diagnosis` may take over read/analysis stages only.
- `approval` and `execution_verification` require effective `active` mode.
- Terminal, waiting, retry, cancellation, lease-loss, and uncertain states must be durable and idempotent.

## Queue Topology

| Queue | Producer | Consumer | Retry policy |
|---|---|---|---|
| `default` | collection API, scheduler and incident outbox | `center-worker` | collection policy and bounded notification retries |
| `agent-runtime` | scheduler/runtime enqueue | `center-agent-runtime` | task lease recovery |
| `agent-actions` | execution Agent | `center-agent-actions` | no automatic write retry |

Adding a queue requires both Compose variants, release manifest, health check, install/migration lifecycle, and artifact tests.

## Write-Action Safety

Before action dispatch, require persisted active license capability, approved immutable snapshot, current lease token, bounded timeout, and auditable safe summaries. Transport loss after command send is `uncertain`, never an automatic retry. Keep uncertain asset leases isolated until reconciled.

Operator-created tasks progress from an immutable plan to risk assessment and then controlled execution. The off-mode planner only previews the request. Prefer registered operations and freeze rendered commands, parameters, privilege, asset and credential references, policy, budget, review and expiry. Revalidate these before dispatch. The general remote shell is restricted to R0 observation. R1 and R2 require independent review. R3 and R4 never receive a grant.

- Require effective `active` mode and `SMARTOPS_REMOTE_WRITES_ENABLED=1` for changes. Default to disabled. IM, mail and historical public links cannot authorize a decision. Use a signed-in, enabled administrator distinct from the enabled requester and the exact `If-Match` value from a review under 30 minutes old.
- Claim each decision once. Commit the decision, grant, business status, audit and queued task together before publishing. Recover only unstarted work. Do not replay a running or uncertain action. Reconcile an uncertain action, with or without a plan, using an administrator, a safe note and the matching asset lease. Distinguish lost command receipts from interrupted postchecks.
- Verify the encrypted signed installation record against the current public key set on each authorization and heartbeat. Only Cloud has the license signing key. Keep the independent catalog publisher key offline. Check published playbooks in Center. Use registered SSH host keys on discovery, collection and execution. Run `python -m scripts.sign_catalog` to verify the catalogs.
- Bind one-time follow-up observations to a server-defined Linux check set, the incident and evidence revision, session, task, lease, run, target, permission and 15-minute deadline. Keep the temporary job unscheduled. Only the same investigation receives safe summaries and gaps. Explicit integrity and TCP assignments remain separate.

The R0 remote command gate is asset-platform aware. POSIX targets use the fixed observation-command allowlist; RouterOS targets accept only bounded `print` queries on approved read-only menus such as container status, logs, system clock, and system resources. RouterOS mutation verbs, script expressions, streaming log modes, sensitive output, and file output remain rejected before an ActionRun is created.

Risk-policy configuration is local, versioned, and tightening-only. The published policy may lower asset, tool-call, and grant-TTL limits, but it cannot lower a registered tool's minimum risk, expand R0 beyond read-only, bypass R1/R2 approval, or authorize R3/R4. Every assessment freezes the exact policy version and hash; grant issuance resolves that persisted snapshot and fails closed when it is missing. R4 is the customer-visible offline-disposition tier and never enters the R0-R3 execution authorization tables.

The phase-three HTTP MCP adapter exposes only grant-scoped tools. Initialization negotiates the client protocol version and explicitly advertises a stable tools list. Resource and resource-template discovery return empty collections so clients may complete optional discovery without widening the execution surface. The Runtime resolves that MCP list under the one-time capability, verifies it exactly matches the ExecutionGrant, and presents the same schemas as non-deferred App Server dynamic tools; each dynamic call is relayed back through MCP, so model metadata cannot hide approved tools and Center remains the only executor. Compatible Responses providers may return the validated `payload_json` value as either serialized JSON or an object; the runtime still requires a completed tool call and validates the final safe summary.

## Managed AI Contract

- Agent calls use the shared typed request/response envelope in `aiops_common`.
- Cloud validates structured output and fails closed when it is invalid.
- OpenAI-compatible `json_object` routes receive the exact workload schema in the system contract. Strict Agent workloads may make one bounded schema-correction retry without echoing the rejected model output; a second invalid result still fails closed.
- Request idempotency includes a safe context hash; same key with different context is rejected.
- Budget reservation is atomic and persisted before calling the upstream model.
- Usage and cache records contain metadata and safe hashes, never prompts with credentials.

## Data And Secret Rules

- Center license activation requires a signed-in administrator or a trusted local installer reading standard input in the backend container. Cloud codes are random. Replace retired codes from a private Cloud terminal using an active administrator and fresh MFA. Only future activations change. Recheck signed tokens and current installation scope independently.
- Preserve the initial timestamp and raw location of every log citation. Batch identity reads, reject conflicts and verify replay on SQLite and PostgreSQL with `tests/test_collection_batches.py`.

- PostgreSQL is production; SQLite tests remain supported.
- Center and Cloud each have one linear Alembic head.
- Use portable SQLAlchemy/Alembic types and defaults.
- Encrypt credential and provider secrets with the service's encryption key.
- Asset Memory is bounded, expirable, supersedable, and rejects common token/key formats.
- API responses expose only configured state and masks, never ciphertext or plaintext secrets.

## WardFinch investigation and delivery

- Keep the seven registered roles and existing three queues. Use the shared finding projection for both collection and Detection. Store collection time in UTC, separately from trusted occurrence time and source offset. Preserve immutable citations during replay.
- Reuse only cited precursors from a successful run in the same job, asset and open investigation. Check the current authorization before counting related hosts. Missing, incomplete, expired and inapplicable evidence must remain distinct from a successful check.
- Require a current installation decision at approval and dispatch boundaries. Recheck the server-built snapshot, current final evidence revision, capability, target, risk and parameter binding. Historical approvals without a valid snapshot can be read but require a fresh request to execute.
- File and TCP listener checks require independent, template-bound Linux assignments. Neither is a diagnosis capability. Check the assignment and effective permission before and after a read. Keep socket addresses and ports on the host. Compare only adjacent, complete TCP scope counts for the same job and host within 24 hours. Never infer reachability from counts.
- File integrity requires an explicit Linux inspection job bound to the authorized asset and endpoint. Reject diagnostic follow-ups for this template. Recheck scope before reading, accept only complete current evidence and append one reviewed version with an audit entry. Restoring a reference must leave host files untouched.
- Keep locale a rendering preference. Explicitly persist the delivery language before retries. Flush outbox events before dependent rows in one transaction. Existing channels and emails default to Simplified Chinese.
- Check the current deployment stage again when consuming queued work. Budget reservations, partial results and expired leases cannot authorize actions. Match the incident, revision, task, policy, prompt version and safe context before reusing a diagnosis. Keep raw logs and lease tokens out of analysis metadata and public progress.
- Risk reviews append one decision for the expected review version and evidence revision. Reassess exceptions on expiry or material evidence change. Closing a finding requires a newer positive check of the same authorized target and rule. Never treat missing evidence, partial collection or an uncertain action as recovery.
- Run the WardFinch investigation, coverage, baseline, risk review, analysis and notification tests on SQLite with foreign keys, and against a migrated, disposable PostgreSQL database when available. Verify both offline bundles, read-only preflight, empty backup failure and shutdown failure before migration.

- Keep authentication checkpoints local to each run and asset. Compare only adjacent batches of the same job, asset generation and endpoint. An ambiguous or missing anchor cannot prove continuity. Revalidate assignments and endpoint identity before using new sign-in findings in diagnoses, reports, decisions or execution. After replacement require fresh evidence, even for identical lines.
- Recheck current customer, partner, validity and signed capabilities in Cloud for both heartbeat and managed inference. Center shares one heartbeat path. Explicit denial forces read-only mode. Preserve offline rules on connection failures and reject stale responses.
- Negotiate the diagnosis language through heartbeat capabilities. Pin the trusted installation locale in the prompt version and context digest. A viewer preference cannot change a model request.
- Export sign-in reports only after rechecking evidence fingerprints, ordered citations, incident version and current asset scope. Keep account names, addresses and raw lines out of customer exports.
- For delegated execution, validate the current session, step, task lease, immutable plan, grant, license and asset lease. Preserve an uncertain outcome after dispatch, even if the runtime then rejects the request. Validate response fields before recording success.
- Stop all database writers and verify every archive before migration. Use a disposable PostgreSQL instance to restore both services and verify encrypted records separately with the corresponding keys.

- Scope SSH read transports to one asset and one run. Never lend them to an action. Recheck assignments, credentials, installation permissions and the claim before dispatch and before accepting output. Limit handshakes independently of read concurrency. Reader sessions must not commit evidence. Preserve assignment order and the coordinator's atomic terminal transition.

- Keep release dependencies pinned and hash-checked. Build inventories from the exact saved images and an independently approved offline advisory snapshot. Verify the entire installer against external trust material before execution. Never fetch runtime tools through Agents.
- Compare sign-in evidence locally in diagnosis or active mode only. Verify the original successful batch, fingerprint, timestamp, license and current target bindings. Limit independent file and listener checks to the primary and 31 related hosts with separate assignments. Expose only counts and bounded citations. Do not change the model input, approval scope or host settings.

## Verification

1. Run `python .agents/skills/smartops-development/scripts/check_agent_invariants.py`.
2. Run targeted tests for every changed boundary.
3. Run full `pytest`, Python compile, both frontend builds, and Compose config for release-affecting changes.
4. Inspect `git diff --check`, migration heads, and final `git status` before commit.
