# WardFinch architecture and performance review

[简体中文](../zh-CN/architecture-review.md) · English · [Implementation plan](implementation-plan.md) · [Quick start](quick-start.md)

December 30, 2026 · `wardfinch` · Second and third reviews. **Keep the Python backend, seven logical agents and one independent approver.** Follow the local 100-host rehearsal with read-only checks in an authorized environment. Section 6 lists remaining pilot evidence.

## 1. Responsibilities and boundaries

Center keeps credentials, original evidence, policy and audit records in the customer environment. Cloud issues licenses, checks entitlements, routes managed models and meters usage. Models receive selected context. Center controls approval and asset actions.

| Current design | Decision and next check |
|---|---|
| [Seven roles](../../center/backend/app/agents/worker.py) share a durable runtime | Keep Observation, Detection, Supervisor, Diagnosis, Approval, Execution Verification and Interaction. Use a deterministic supervisor. Add the nine proposed detection domains as modules with shared evidence and scheduling. |
| `default`, `agent-runtime` and `agent-actions` | Collection and alerts share the default queue. Orchestration and execution have separate queues. The database holds receipts. All five queue handlers propagate failures and preserve retry policies without returning business data to the broker. Read-only jobs can reclaim expired leases. Only unstarted actions may be republished. |
| Incident shortcuts and execution plans | Both use the [decision service](../../center/backend/app/services/approval_decisions.py). Keep transport conversion at the HTTP boundary. Consolidate duplicate authorization and outcome handling with matching denial tests. |
| [Python enforcement](../../center/backend/app/license/guard_client.py) and [Rust Guard](../../guard/src/main.rs) | Guard currently reports startup status. Keep one online authority. Require policy parity, safe failure and rollback tests before relying on any new enforcement service. |
| Activation and review | Public decision links are retired. Center requires an administrator or local installer input for activation. Cloud administrators replace legacy activation codes. Rotation alone does not revoke issued tokens. Reactivation requires fresh approvals. |

### V2.1 host inspections

[Host inspections](host-inspections.md) use the same three queues. The existing collection worker runs four core and three optional Web schedules after authorization. The [inspection engine](../../center/backend/app/inspection/engine.py) stores each batch of normalized check results and local findings in the worker transaction. The agent runtime can track this work through Observation. No model is required. Interrupted batches invalidate prior coverage.

The Center backend and scheduler can import [signed advisory data](security-updates.md). Other workers read the approved snapshot from Center. The publisher receives no host inventory. A finding review grants no execution rights. Disabling a profile withdraws its assignments and leaves the audit trail intact.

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

The table records the first batching change. Later 1,000-host testing showed a plan cached on an empty database scanning earlier rows again for each host. The [writer](../../center/backend/app/services/collection_results.py) works in chunks of 500. PostgreSQL checks primary keys on insert and reads back conflicts only. SQLite and completed replays look up identities first. Both paths preserve the first timestamp and raw location and reject conflicting identities. A fresh PostgreSQL batch of 1,000 rows now needs zero log identity reads. Its replay needs two.

Run `python -m pytest -q -s tests/test_collection_batches.py` for temporary SQLite. Set `SMARTOPS_TEST_POSTGRES_URL` only to a migrated, empty disposable Center database for PostgreSQL.

### Waiting time within one collection job

Run `python tests/verify_collection_capacity.py` to repeat the earlier [serial baseline](../../tests/verify_collection_capacity.py). It includes collection, compression, rules, SQLite writes and commits. Four checks yield 103 events per simulated host. Each check adds a fixed delay of 0 or 20 ms. Times are medians of three runs. The p95 column measures processing time per asset.

| Assets | Batch with no added wait | Batch with 20 ms per check | Delayed p95 per asset |
|---:|---:|---:|---:|
| 10 | 0.198 s | 1.110 s | 114.78 ms |
| 50 | 0.917 s | 5.588 s | 116.90 ms |
| 200 | 4.162 s | 22.703 s | 120.89 ms |

For 200 hosts, process CPU time increased from 4.121 to 4.427 seconds. Fixed waits accumulate in the serial loop. Local fixtures exclude real SSH handshakes, broker traffic, network jitter and tenant contention. These numbers cannot guarantee a production inspection interval.

### Technology choices

| Option | When to use it | Evaluation |
|---|---|---|
| Keep Python | Serial collection has headroom in the 100-host lab workload. Retain the existing services. | Each read-only inspection reuses one SSH connection per asset. Recheck permission and lease for every check. Concurrent readers have separate database sessions. Choose 1, 4, 8 or 16 readers per job. |
| Go collector | Queue delays persist under high connection counts after connection reuse. | Use [goroutines](https://go.dev/doc/effective_go#goroutines) for concurrent I/O. Accept approved check IDs and short-lived references. Test timeouts, cancellation, host identity and lease loss. |
| Rust computation | Profiling identifies sustained CPU load from parsing, normalization or matching. | Try a pure function with [PyO3](https://pyo3.rs/main/). Compare ordering, evidence digests, memory and packaging cost using the same samples. |
| Full rewrite | Technically feasible. Defer investment. | A replacement must preserve migrations, authorization, idempotency, recovery, MFA, bilingual APIs and installed versions. The measurements do not justify that cost. |

The [end-to-end rehearsal](../../tests/verify_pilot_capacity.py) uses PostgreSQL 16, Redis, Dramatiq and an AsyncSSH loopback fixture. Measure each template from scheduler dispatch until the queue drains. Field tests must include network and authentication latency and competing jobs. See the [pilot record](implementation-plan.md).

## 4. Open-source components and delivery

The [release workflow](release.md) now uses Syft, OSV-Scanner and a separate Cosign verifier. TUF and osqueryi remain proposals. Prefer a connected, controlled builder that ships complete verified packages. Plan for any required licensing and managed inference connectivity separately.

[Security integrations](security-integrations.md) use two data paths. An isolated publisher converts frozen distribution records, KEV and support windows into one reviewed, signed snapshot. Customer sites can import CycloneDX, ECS or SARIF summaries within an authorized host schedule. External reports cannot enter model context, automated findings or remediation. Withdrawing the schedule removes its summaries. No extra queue, Agent or scanner service is required.

| Stage | Candidate | Conditions |
|---|---|---|
| Build | [Syft](https://github.com/anchore/syft) creates per-image CycloneDX inventories alongside the package's SPDX image list. | Bind each inventory to an image digest and release. Check licensing, dependencies, provenance and redistribution terms. |
| Publish and update | [Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) for artifacts or images. Consider [TUF](https://theupdateframework.io/docs/security/) for ongoing updates. | Pin signer identity and digest, reject expired metadata, downgrades and wrong platforms, retain a verified previous version. |
| Software review | [OSV-Scanner](https://google.github.io/osv-scanner/usage/offline-mode/) with approved inputs and an offline advisory database | Verify format and ecosystem coverage. Show data age and omissions. Report missing data as unknown. |
| Optional host evidence | [osqueryi](https://osquery.readthedocs.io/en/stable/introduction/using-osqueryi/) for approved local inventory queries | Prefer existing collection. Require separate host authorization and fixed queries and fields. Exclude arbitrary SQL. |

Both backends now pin [base image digests](https://docs.docker.com/build/building/best-practices/), [hash all Python dependencies](https://pip.pypa.io/en/stable/topics/secure-installs/) and use binary wheels. Cache reviewed artifacts internally. Restrict optional install-time downloads to administrator-selected components. Stage files, verify signatures and versions, then switch atomically. Runtime agents cannot fetch and execute new tools. Retain the last verified version on failure and report any loss of coverage.

## 5. Defensive lessons from ARTEX

[CERT-EU](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) describes scoped work, goal decomposition and cooperating workers. It reports that the original repository was withdrawn in October 2026 and that forks differ. WardFinch imports no ARTEX code. These proposals use authorized inventory, configuration and logs.

**Current coverage**　Sign-in investigations can review file and TCP listener observations within 30 minutes on either side of the initial failure. They cover the original host and up to 31 currently authorized peers from the same batch and source. Both checks require separate authorization. Reports cite changes, unchanged observations and gaps. They reuse existing data without triggering collection, model calls or actions. Software impact and egress correlation remain proposals.

| Investigation | Proposed behavior | Acceptance |
|---|---|---|
| Was a sign-in part of maintenance? | Track evidence for and against each explanation. Ask for missing facts within the existing two read-only follow-up rounds. | Stop on no new evidence, insufficient permission or exhausted budget. Report gaps. |
| Are minor changes related? | Relate sign-ins, group changes, file changes and wider listener scope within one authorized time window. Preserve individual findings. | Avoid inferring order from unreliable clocks. Never cross tenants or extend target scope. |
| Which services might a change affect? | Compare authorized software inventories, egress gateway summaries and declared service dependencies. | Cite support for each impact. Listener counts cannot establish outbound traffic. Mark missing sources. |
| Can the incident close? | Connect expected recovery state, the change record, original evidence and fresh observations. | Failed checks keep the case open. Uncertain results require manual reconciliation. |

Compare human review, local rules with one model pass and diagnosis with follow-ups on identical sanitized cases. Measure supported conclusions, false positives, missed incidents, decision time, inference cost and inconclusive outcomes. Include normal maintenance, denied access, clock skew, redelivery and tenant isolation before expanding coverage.

## 6. Third review and pilot decision

**Decision**　Continue preparing an isolated read-only pilot. Hold customer distribution, larger deployments and remote changes. Leave the default at `off` and approve each stage separately.

| Question | Evidence and next step |
|---|---|
| Can a new user finish unaided in 15 minutes? | Still unmeasured. The automated rehearsal took 51.81 s from starting Cloud to seeing evidence from one synthetic Linux host. Customers install only Center. Time both languages with first-time users. |
| Can 100 hosts finish every five minutes? | The final scheduled tests covered 15 elapsed windows per template. Linux peaked at 46.165 s and Nginx at 54.655 s. Testing stopped early. Keep the serial default and verify 24 consecutive windows, host identity and evidence attribution on site. See the [capacity record](implementation-plan.md). |
| Is the investigation more accurate? | Synthetic replay verified scope, references and gaps. Independently adjudicate sanitized cases. Compare human review, one model pass and up to two follow-ups blind. Measure false positives, missed incidents, inconclusive results, time and actual cost. |
| Can the system recover? | Redis restart, stale lease rejection, unknown SSH receipts without replay, PostgreSQL 16 restore and repeated migrations passed in isolation. Restarting both backends preserved licensing, heartbeats and evidence. Rehearse rollback to a compatible version with site keys, backups, evidence files and pending actions. |
| Can customers start? | Review image matches and coverage gaps. Require release signatures and check proxy, licensing, MFA, host identity and dedicated test groups on all four providers. Then follow [Quick start](quick-start.md) for read-only acceptance on an authorized network. |

### First-use timing

Prepare a clean supported machine, trusted release materials, a license and one authorized Linux host. Give a first-time user the guide in their language. Start at package verification. Record elapsed time at preflight, install, activation, sign-in, asset registration and first inspection. Stop when the user can explain the time and coverage of recent authentication evidence or its gaps and identify the next step. Record timeouts, assistance and failed steps for each language. Separate assisted completions. Retain sanitized notes only.

### Limits of the release rehearsal

- Built all five application images from the original Dockerfiles for Linux amd64. When registry pulls stalled, [local OCI contexts in Buildx](https://docs.docker.com/reference/cli/docker/buildx/build/#use-an-oci-layout-directory-as-build-context) supplied verified base images. Checked the official index, selected manifest, configuration and layers against the pinned digests. Repeat in the controlled release environment.
- The [packaged rehearsal](release.md) used two private Compose projects, a shorter health-check interval, no published ports and a temporary 100-host license. Cloud issued the license at 17.67 s. Center was healthy at 48.98 s. Activation, heartbeat, a pinned SSH inspection and dashboard evidence passed by 51.81 s. Both backends restarted and passed rechecks by 67.42 s. These are elapsed times from starting Cloud. They exclude verification, package installation, TLS, MFA setup and human actions.
- Both installers passed internal signature checks and extraction with test keys. The independent Cosign check used a public sample and rejected a substituted file. Verify the issuer's whole-file signature on each production installer separately.

### Image advisory review

The [offline databases](https://google.github.io/osv-scanner/usage/offline-mode/) for Debian, Alpine, PyPI, Go and npm were frozen on December 30, 2026 at 13:44 UTC. Counts are distinct advisory IDs per image. Do not add rows together or count multiple tags for a shared image.

| Image | Matches | Review before release |
|---|---:|---|
| PostgreSQL | 174 | Check applicability of 169 Go standard library, one x/sys and four BusyBox matches. Check [PostgreSQL advisories](https://www.postgresql.org/support/security/) separately for 16.16. |
| Redis | 7 | Review six BusyBox and one zlib match. Check [Redis advisories](https://github.com/redis/redis/security/advisories) separately for 7.4.12. |
| Center and Cloud frontends | 7 each | Review six BusyBox and one zlib match per image. |
| Center and Cloud backends | 0 each | Check [CPython advisories](https://github.com/python/cpython/security/advisories) separately for 3.11.18. Center workers and scheduler share the backend image. |
| Guard | 0 | Retain the scan scope and inventory. |

PostgreSQL, Redis and Python themselves had generic package identifiers with no assigned ecosystem. Their coverage remains unknown. Review each match against the build, actual use and upstream fixes. Refresh the snapshot, record decisions and repeat the [release checks](release.md) before distribution.
