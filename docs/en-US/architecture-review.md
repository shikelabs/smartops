# WardFinch architecture and performance review

[简体中文](../zh-CN/architecture-review.md) · English · [Implementation plan](implementation-plan.md) · [Quick start](quick-start.md)

December 30, 2026 · `wardfinch` · Local changes following `c04b002`. **Keep the Python backend, seven logical agents and one independent approver.** Improve the speed and accuracy of read-only investigations first. Measurements below apply to a specific workload. New components and solo operation remain proposals.

## 1. Responsibilities and boundaries

Center keeps credentials, original evidence, policy and audit records in the customer environment. Cloud issues licenses, checks entitlements, routes managed models and meters usage. Models receive selected context. Center controls approval and asset actions.

| Current design | Decision and next check |
|---|---|
| [Seven roles](../../center/backend/app/agents/worker.py) share a durable runtime | Keep Observation, Detection, Supervisor, Diagnosis, Approval, Execution Verification and Interaction. Use a deterministic supervisor. Add the nine proposed detection domains as modules with shared evidence and scheduling. |
| `default`, `agent-runtime` and `agent-actions` | Isolate collection, orchestration and action execution. Keep authoritative state in the database. Republish unstarted work only. Test broker restarts and backlog recovery next. |
| Incident shortcuts and execution plans | Both use the [decision service](../../center/backend/app/services/approval_decisions.py). Keep transport conversion at the HTTP boundary. Consolidate duplicate authorization and outcome handling with matching denial tests. |
| [Python enforcement](../../center/backend/app/license/guard_client.py) and [Rust Guard](../../guard/src/main.rs) | Guard currently reports startup status. Keep one online authority. Require policy parity, safe failure and rollback tests before relying on any new enforcement service. |
| Activation and review | Public decision links are retired. Center requires an administrator or local installer input for activation. Cloud administrators replace legacy activation codes. Rotation alone does not revoke issued tokens. Reactivation requires fresh approvals. |

### Notifications

[Interaction](../../center/backend/app/agents/interaction.py) formats one-way reminders for DingTalk, WeCom, Lark / Feishu and Telegram. It uses no model. Incidents, optional single-group approval reminders and verified recoveries share a transactional outbox. It records one delivery per incident revision, reason and destination, keeping distinct approval requests separate. Retries use the original language. The worker rechecks evidence before reporting recovery and skips stale approvals. Legacy queued chats end without work or replies.

Administrators can review sanitized delivery status per channel. SMTP remains separate. [Alertmanager](https://prometheus.io/docs/alerting/latest/configuration/#receiver) and [Zabbix](https://www.zabbix.com/documentation/current/en/manual/config/notifications/media) illustrate further options. Evaluate signed outbound webhooks for ticketing, Slack and Teams for international customers, and on-call escalation for urgent events. See the [configuration guide](quick-start.md#group-alerts).

## 2. Who needs to decide

The current flow has **one requester and one other administrator who approves or rejects once**. The first valid decision closes the request. Manual reconciliation is reserved for unresolved outcomes.

| Case | User experience | Limits |
|---|---|---|
| R0 authorized read | No per-read approval prompt | Keep scope, budget, expiry and policy checks. Diagnosis has no write authority. |
| R1 registered change | One independent administrator | Check the action, asset, parameters, evidence and deadline. Expand technical identifiers when needed. |
| R2 restricted change | One independent administrator | Require supported tools and policy. Consider fresh authentication, a smaller target limit and explicit recovery steps. |
| R3 / R4 | Block online execution | Block the operation or require offline handling. Additional votes cannot unlock it. |

Review snapshots expire after 30 minutes. The server checks `If-Match`, evidence, policy, asset, credential references and authority. Material changes require a new request. Remote writes require effective `active` mode and explicit enablement. Check the expected state signed into the playbook even after a zero exit code. Isolate lost receipts and interrupted verification until an administrator records field evidence. See [OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html). Reviewer count is a product choice.

**Form changes in this branch.** Requesters can omit the approval group. Without enabled external notifications, the default channel is the console. Technical identifiers and versions are collapsed. The action, target, requester, parameters, evidence revision and deadline remain visible. Impact and expected recovery conditions from signed templates are a follow-up.

![Single approval review with sample data](../images/wardfinch-approval-en-US.png)

[View the mobile review dialog](../images/wardfinch-approval-mobile-en-US.png)

**Solo operation remains a proposal.** Keep inspection, diagnosis and preview available. An explicit customer opt-in could let the system propose one recoverable, registered R1 operation on one noncritical asset. Require fresh authentication, one conscious confirmation, brief validity, notification and next-day review. Unknown criticality, missing recovery checks, multiple targets and R2 still require an independent reviewer. Avoid shared second accounts.

## 3. Evidence for language choices

The [reproduction test](../../tests/test_collection_batches.py) calls the production result writer. Each of five rounds writes 1,000 synthetic Nginx lines without alerts on one simulated host and replays them. Timing includes local rules, audit and database flush. It excludes SSH, raw compression, final transaction commit and inference. These are local medians in milliseconds on Python 3.11.9.

| Database | New, before → after | Replay, before → after | Log identity queries per batch |
|---|---:|---:|---:|
| In-memory SQLite | 378.83 → 83.00 | 307.44 → 19.64 | 1,000 → 2 |
| PostgreSQL 16.2 over a local socket | 589.10 → 123.12 | 498.22 → 29.53 | 1,000 → 2 |

The [writer](../../center/backend/app/services/collection_results.py) looks up 500 identities at a time, preserves the first timestamp and raw location and rejects conflicting identities within a batch or across replays. Regression tests bound query counts. These numbers cannot establish fleet capacity.

Run `python -m pytest -q -s tests/test_collection_batches.py` for temporary SQLite. Set `SMARTOPS_TEST_POSTGRES_URL` only to a migrated, empty disposable Center database for PostgreSQL.

### Waiting time within one collection job

Run `python tests/verify_collection_capacity.py`. The [simulation](../../tests/verify_collection_capacity.py) uses the current serial collection loop, compression, rules, SQLite writes and commits. Four checks yield 103 events per simulated host. Each check adds a fixed delay of 0 or 20 ms. Times are medians of three runs. The p95 column measures processing time per asset.

| Assets | Batch with no added wait | Batch with 20 ms per check | Delayed p95 per asset |
|---:|---:|---:|---:|
| 10 | 0.198 s | 1.110 s | 114.78 ms |
| 50 | 0.917 s | 5.588 s | 116.90 ms |
| 200 | 4.162 s | 22.703 s | 120.89 ms |

For 200 hosts, process CPU time increased from 4.121 to 4.427 seconds. Fixed waits accumulate in the serial loop. Local fixtures exclude real SSH handshakes, broker traffic, network jitter and tenant contention. These numbers cannot guarantee a production inspection interval.

### Technology choices

| Option | When to use it | Evaluation |
|---|---|---|
| Keep Python | Preferred today. Measure the serial asset loop and SSH connection setup per command. | Try per-asset connection reuse within a single read-only inspection, bounded concurrency across hosts, separate database sessions and per-check authorization. See [asyncio](https://docs.python.org/3/library/asyncio.html). |
| Go collector | Queue delays persist under high connection counts after connection reuse. | Use [goroutines](https://go.dev/doc/effective_go#goroutines) for concurrent I/O. Accept approved check IDs and short-lived references. Test timeouts, cancellation, host identity and lease loss. |
| Rust computation | Profiling identifies sustained CPU load from parsing, normalization or matching. | Try a pure function with [PyO3](https://pyo3.rs/main/). Compare ordering, evidence digests, memory and packaging cost using the same samples. |
| Full rewrite | Technically feasible. Defer investment. | A replacement must preserve migrations, authorization, idempotency, recovery, MFA, bilingual APIs and installed versions. The measurements do not justify that cost. |

Next, keep those three sizes and add a real broker, an isolated SSH test server, variable latency and occasional timeouts. Compare p95 completion, queue wait, database round trips, CPU, peak memory and duplicate actions. Finish before the next scheduled cycle with zero writes after lease loss and zero duplicate changes. Compare a replacement on read-only samples first and keep rollback available.

## 4. Open-source components and delivery

The [release workflow](release.md) now uses Syft, OSV-Scanner and a separate Cosign verifier. TUF and osqueryi remain proposals. Prefer a connected, controlled builder that ships complete verified packages. Plan for any required licensing and managed inference connectivity separately.

| Stage | Candidate | Conditions |
|---|---|---|
| Build | [Syft](https://github.com/anchore/syft) for image-level SPDX or CycloneDX inventories beyond the current basic SPDX file | Bind each inventory to an image digest and release. Check licensing, dependencies, provenance and redistribution terms. |
| Publish and update | [Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) for artifacts or images. Consider [TUF](https://theupdateframework.io/docs/security/) for ongoing updates. | Pin signer identity and digest, reject expired metadata, downgrades and wrong platforms, retain a verified previous version. |
| Software review | [OSV-Scanner](https://google.github.io/osv-scanner/usage/offline-mode/) with approved inputs and an offline advisory database | Verify format and ecosystem coverage. Show data age and omissions. Report missing data as unknown. |
| Optional host evidence | [osqueryi](https://osquery.readthedocs.io/en/stable/introduction/using-osqueryi/) for approved local inventory queries | Prefer existing collection. Require separate host authorization and fixed queries and fields. Exclude arbitrary SQL. |

Both backends now pin [base image digests](https://docs.docker.com/build/building/best-practices/), [hash all Python dependencies](https://pip.pypa.io/en/stable/topics/secure-installs/) and use binary wheels. Cache reviewed artifacts internally. Restrict optional install-time downloads to administrator-selected components. Stage files, verify signatures and versions, then switch atomically. Runtime agents cannot fetch and execute new tools. Retain the last verified version on failure and report any loss of coverage.

## 5. Defensive lessons from ARTEX

[CERT-EU](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) describes scoped work, goal decomposition and cooperating workers. It reports that the original repository was withdrawn in October 2026 and that forks differ. WardFinch imports no ARTEX code. These proposals use authorized inventory, configuration and logs.

| Investigation | Proposed behavior | Acceptance |
|---|---|---|
| Was a sign-in part of maintenance? | Track evidence for and against each explanation. Ask for missing facts within the existing two read-only follow-up rounds. | Stop on no new evidence, insufficient permission or exhausted budget. Report gaps. |
| Are minor changes related? | Relate sign-ins, group changes, file changes and wider listener scope within one authorized time window. Preserve individual findings. | Avoid inferring order from unreliable clocks. Never cross tenants or extend target scope. |
| Which services might a change affect? | Compare authorized software inventories, egress gateway summaries and declared service dependencies. | Cite support for each impact. Listener counts cannot establish outbound traffic. Mark missing sources. |
| Can the incident close? | Connect expected recovery state, the change record, original evidence and fresh observations. | Failed checks keep the case open. Uncertain results require manual reconciliation. |

Compare human review, local rules with one model pass and diagnosis with follow-ups on identical sanitized cases. Measure supported conclusions, false positives, missed incidents, decision time, inference cost and inconclusive outcomes. Include normal maintenance, denied access, clock skew, redelivery and tenant isolation before expanding coverage.
