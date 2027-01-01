# WardFinch design review

[简体中文](../zh-CN/design-review.md) · English · [Implementation plan](implementation-plan.md) · [Architecture and performance](architecture-review.md) · [Offline UI tour](../wardfinch-preview.html#en-US/brief) · [Quick start](quick-start.md)

> An AI-powered operations and security assistant for small and medium-sized businesses and systems integrators.

This review covers the `wardfinch` development branch. **Keep seven logical agents on one controlled runtime.** Start with one trustworthy inspection. Help users interpret risk and missing evidence before expanding coverage. Remediation requires separate authorization.

## 0. Architecture

`get_agent_dispatcher` in the [Center worker](../../center/backend/app/agents/worker.py) assembles the following roles. They coordinate through durable tasks and events. The optional Codex runtime is an execution implementation. The nine detection domains describe the roadmap. Current rules use a shared Detection entry point.

| Logical agent | Responsibility | Boundary |
|---|---|---|
| Observation | Schedule registered collection templates and receive results | Authorized assets and bounded reads |
| Detection | Evaluate local rules, consolidate findings and version evidence | Rules can run locally without a model |
| Supervisor | Choose the next task from state and events | Deterministic orchestration, at most two supplementary observation rounds |
| Diagnosis | Explain evidence and uncertainty in a structured result | Read-only, no approval authority |
| Approval | Check risk, policy and human decisions | Only one decision can win a pending request |
| Execution Verification | Validate the grant and snapshot, dispatch and verify | Quarantine uncertain outcomes and block automatic write retries |
| Interaction | Prepare fixed outbound reminders | Review and act in the authenticated console. Old chat jobs finish without dispatch |

```mermaid
flowchart LR
  S[Scheduled or manual inspection] --> O[Observation]
  O --> D[Detection]
  D --> E[(Local evidence and incidents)]
  D --> T[Supervisor]
  T --> G[Diagnosis]
  G -->|Bounded follow-up| T
  T -->|Read only| O
  E --> U[Operations Brief and Security Center]
  G -->|Current final result| U
  U -->|Separate request| A[Approval]
  E -->|Incident reminder| I[Interaction]
  A -->|Optional reminder| I
  I -->|Sign in| U
  A --> H{Human decision}
  H -->|Approved and revalidated| X[Execution Verification]
  H -->|Rejected or expired| L[(Audit)]
  X --> L
```

The [effective stage](../../center/backend/app/agents/modes.py) is the lower of `SMARTOPS_AGENT_RUNTIME_MODE` and `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE`. Both default to `off`. Registration alone grants no permission to execute.

| Stage | Behavior |
|---|---|
| `off` | Keep compatibility paths and their authorization checks |
| `shadow` | Compare in parallel and suppress duplicate shadow actions and notifications |
| `diagnosis` | Hand off observation, detection and read-only investigation. Approval and execution agents stay inactive |
| `active` | Permit handoff to approval and execution agents, subject to policy, human decision and dispatch checks |

Interaction formats reminders without a model. The other base handlers are Observation, Detection, Supervisor, Approval and Execution Verification. Diagnosis requires an effective stage of at least `diagnosis` and a persisted license permitting `ai_analysis`. Managed model calls require a valid installation token. Cloud holds provider credentials. Center controls local evidence, asset permissions and human decisions.

Administrators can open Settings → Configuration → Agent runtime to inspect `GET /api/agent/runtime/status`. Here `active` was requested but only `diagnosis` applies. Check worker health separately from registration eligibility and task counts. Both Compose configurations pass both stage settings to workers. After a downgrade, an old session cannot issue an execution grant. Queued Agent actions recheck the stage. An atomic database claim lets one delivery take a queued action. Redelivery preserves its result.

![Effective stage and role eligibility in the administrator view](../images/wardfinch-runtime-en-US.png)

Redis and Dramatiq route `default` to `center-worker`, `agent-runtime` to `center-agent-runtime` and `agent-actions` to `center-agent-actions`. Queues carry task identifiers. The database links sessions, tasks, steps, evidence revisions, approved snapshots and action results. The scheduler reconciles unconsumed events and expired leases. A stale lease cannot commit. Outbox delivery retries keep the original language.

The [diagnosis service](../../center/backend/app/services/diagnosis_requests.py) reuses progress for console requests about the same incident revision. A session may use 4 model calls. An investigation may request 2 follow-up rounds. Replay checks context and permission. On return, Center checks the lease, stage, incident status and evidence revision again. Local evidence remains visible if the license, budget or model becomes unavailable. Progress never authorizes approval. Manual requests in `off` and `shadow` use [synchronous analysis](../../center/backend/app/services/manual_analysis.py) with a five-minute reservation. Late responses cannot overwrite their successors.

**Validity of tasks and grants.** A scope digest binds new analyses and approvals to the customer, partner, installation and license. Historical requests without a valid action snapshot require a new request. The worker checks authorization again before dispatch. Each delegated call must still match the session, plan, step, grant and asset lease. A consumed grant cannot authorize another action. Unconfirmed results keep the asset isolated with a redacted audit record. A late model reply cannot replace human verification.

**Cloud license changes.** Heartbeats and managed inference check the current customer, partner, validity period and signed entitlements. Manual and scheduled heartbeats share one path. Explicit denial switches Center to read-only mode. Connectivity failures preserve existing offline rules. Center checks the active installation, license record and previous heartbeat before saving a response. It discards stale responses. A narrower entitlement requires a refreshed license. A brand upgrade alone does not.

**Diagnosis language and evidence.** Cloud advertises `diagnosis-locale-v1` in its heartbeat. The only prompts are `diagnosis-v3.zh-CN` and `diagnosis-v3.en-US`. The deployment selects the language, defaulting to Simplified Chinese. The context digest binds the selection. Browser settings, messages and logs cannot override it. Each hypothesis must cite authorized incident evidence and may include counterevidence and an alternative. Any evidence gap or lack of a supported cause blocks remediation recommendations.

### What comes from ARTEX

[CERT-EU describes](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) how ARTEX assigns natural-language objectives to workers and surfaces findings, coverage and approvals. **Repository review found no imported ARTEX source, dependencies or plugins.** WardFinch applies the organizational ideas using existing local components.

| Reference idea | WardFinch implementation | Constraint |
|---|---|---|
| Task decomposition and follow-up | Supervisor schedules observation and diagnosis against versioned evidence | Bound the rounds, assets, templates and budgets. Models cannot expand scope |
| Evidence and coverage views | Local sign-in investigation, timeline, coverage inventory and gaps | Cite authorized evidence and preserve unknowns |
| Human decisions | Approval queue, immutable snapshot and post-action verification | Recheck authority on the server. Model text cannot grant permission |

Security investigations use authorized records and controlled reads. Exclude offensive components, credential attempts and arbitrary plugins. Privileged operations tools must remain separate from read-only investigations. Review their switches, roles and least-privilege constraints before a pilot.

### Current investigation and remaining risks

The [sign-in investigation](../../center/backend/app/services/login_investigation.py) links an SSH password failure, a successful sign-in for the same account and source, and an administrator group change for that account within 30 minutes. Across successful inspections it can reuse at most two cited precursors for the same job, asset and open incident. Cross-host counts include only currently authorized assets in the original failure batch with a matching source. Reports retain evidence references and omit accounts and source addresses. Report missing times, records and permissions. The sequence alone cannot establish compromise.

**Related checks**　Incident details and exports show file and listener observations for authorized hosts in the same batch. Compare file fingerprints with a complete baseline published before the inspection. Listener scope requires consecutive valid observations from the same job within 24 hours. Missing permission or evidence yields an unknown result. See the [pilot review](architecture-review.md).

[File integrity](../../center/backend/app/services/host_baselines.py) requires an explicit `linux_file_integrity` job. Workers check the bound target and collection permission before reading. Diagnostic follow-ups cannot add this template. The collector accepts fingerprints for two registered paths. Failed, incomplete or older-than-24-hour results cannot be published. The service binds each review to its evidence and current version, then rechecks permission. A unique asset and version pair prevents duplicate writes. The audit record commits in the same transaction.

| Priority | Finding and current change | Before release |
|---|---|---|
| P0 | Cached licenses, stale evidence and incomplete snapshots could lead to an incorrect decision. Public decisions are retired. Messages lead to sign-in. The console and worker recheck authorization and action bindings | Exercise revocation, concurrent decisions, lost leases and network outages |
| P0 | Collection success could hide stale evidence. The brief separates inspections and identity visibility | Field-test rotation, truncation, clock skew, read permissions and host-side incremental reads |
| P0 | Installers check prerequisites, writer shutdown and archive readback | Upgrade on real Linux hosts and restore backups with their corresponding keys |
| P1 | Both console languages, notifications and reports use the same facts | Sample real diagnosis language and rehearse mixed-version delivery |

## 1. UI and workflows

Eight primary destinations cover Operations Brief, Assets, Inspections, Security Center, Incidents, Approvals & actions, Reports and Settings. Find credentials under Assets and execution history and activity under Approvals & actions. Administrative controls follow the user's role. Switching languages keeps the current workflow, evidence and approval parameters intact. All screenshots use synthetic data.

**Answer two questions first.** Is the business running normally? Which security risks need attention? Show operations and identity security side by side. Urgent work takes precedence over onboarding. Provide one primary action and expandable evidence.

![Operations Brief showing separate operational and identity status](../images/wardfinch-brief-en-US.png)

**Open work from the brief.** Check uncertain action outcomes first, then high-risk incidents. Separate open incidents, investigations on current evidence and pending approvals. Missing investigation status stays unknown. Count only unexpired requests for current evidence on open incidents. List the earliest expiry first. Operators can follow progress. One administrator other than the requester decides within 30 minutes.

![Review the scope and verification method before deciding](../images/wardfinch-approval-en-US.png)

**Check inspection freshness.** Each scheduled job must finish on time with results for every target. Advancing the next run time cannot hide a missed check. The success rate counts finished runs only and stays unknown until one finishes.

**Explain coverage.** Divide Linux hosts with recent, timestamped authentication evidence by eligible hosts. Count each once, list ineligible assets separately and show no applicable hosts for an empty denominator. Filter by status, name or ID. A failed request offers a retry. Coverage measures visibility and does not guarantee safety.

**Check continuity separately.** Even recent records can have gaps. Select **Check continuity** to find missing anchors, out-of-order timestamps, ambiguous duplicates or interrupted batches. Compare only trustworthy timestamps for the same job and host. Count rows after a unique match for the previous last record. Older installations show freshness when no checkpoint exists.

[Local checkpoints](../../center/backend/app/services/auth_log_windows.py) retain a window digest, last fingerprint, target digest, status and count. The existing template still reads the last 1,000 lines. Detection processes all available evidence. Overlap alone cannot prove completeness. Replacing a host or changing its endpoint leaves history available. New diagnoses, reviews, approvals and reports must verify the source again. Rerun the inspection on the new host.

![Security Center showing evidence states and next steps](../images/wardfinch-coverage-en-US.png)

**Review listener changes.** [Center](../../center/backend/app/services/listener_scope.py) compares adjacent samples from the same host and authorized job within 24 hours. If several jobs apply, it uses the job with the latest completed run. Review service deployments and firewall policy when wildcard listeners increase. Identical totals can still hide port changes. The table distinguishes first, incomplete and stale observations.

The [template](../../center/backend/app/collector/listeners.py) uses Linux [ss](https://man7.org/linux/man-pages/man8/ss.8.html) and awk on the host. It accepts three counters for loopback, specific address and wildcard TCP listeners. Addresses, ports and process details stay on the host. Explicit authorization binds the host and template. Autonomous diagnosis cannot request or discover file or network inspection tools. No external probe is sent. Counts cannot establish public reachability.

![Security Center comparing adjacent TCP listener counts](../images/wardfinch-listeners-en-US.png)

**Review coverage by schedule and template.** [Host inspections](host-inspections.md) groups 43 distinct rules under 17 read-only checks. Select a schedule to see which checks run and how many Linux hosts are enrolled. Open the host to verify the evidence and its age.

**Collection templates.** The read-only `GET /api/security/rules` lists 11 rule versions with default severity, evidence sources and open incident counts. Count each applicable asset once per template across enabled schedules. Exclude manual jobs and removed assets. Check execution results and evidence freshness separately. Start an inspection from the selected template.

![Host inspection rules by schedule and collection rules by template](../images/wardfinch-rules-en-US.png)

**An administrator confirms host baselines.** The brief links file changes, first observations and gaps directly to **Host baselines**. Choose an unassigned host to prefill an inspection. The review dialog lists the host, run, time, versions and file paths. Check the source before confirming. Conflicting reviews require fresh evidence on screen. Restoring a reference appends a version and leaves the host untouched.

![Host baseline changes and review options](../images/wardfinch-baseline-en-US.png)

**Keep the investigation in context.** Security Center and Incidents open the same detail drawer. Show the assessment, evidence and gaps before recommendations and verification. Approval targets must still exist and belong to the incident. Only administrators can decide requests in the console.

![Sign-in investigation timeline with evidence references](../images/wardfinch-review-en-US.png)

In approved diagnosis or active mode, expand the independent checks to review file baselines and TCP listener counts within 30 minutes of the sign-in event. Compare changes, unchanged observations and inconclusive checks against their sources. Missing permission, timestamps or reference data leave a gap. Equal listener counts can hide different ports.

**From the brief to a customer report.** Open investigation matches the incident ID and evidence revision. If the incident closed or changed, check the current list. Older responses retain list navigation. Download bilingual report checks the revision, citations, asset, fingerprints and timeline. Only authorized comparisons include a host count. Each export is audited. Standalone HTML uses UTC and omits usernames, addresses, raw logs and free text. Each language prints on a separate page.

[Preview the bilingual sign-in report](../images/wardfinch-sign-in-report.png)

**Track risk until recovery is verified.** Filter by review state in Incidents and expand the review in the shared drawer. Administrators confirm a structured reason. Operators have read access. Accepted risks, false positives and exceptions require an expiry of 1–30 days. The console offers 1, 7 and 30 days. Alerts stay open. Expiry or new evidence returns them for investigation. The server validates the version, asset, rule and license. A conflicting review requires a refresh. Reviews grant no execution authority.

![Risk tracking and time-limited review](../images/wardfinch-risk-en-US.png)

![Local evidence stays available when the model call limit is reached](../images/wardfinch-analysis-en-US.png)

Nginx and Caddy service and configuration checks support verified closure. After requesting verification, rerun the original inspection. Its latest run must succeed within 24 hours and contain a positive result and zero exit code for that asset. An unresolved action blocks closure. An administrator confirms recovery, invalidating old approvals. A later service failure reopens the incident. Missing authentication or error logs cannot establish recovery.

Use light text on a dark background and mint for the primary action. Pair warnings with icons or text. Stack summaries on small screens and keep horizontal scrolling inside tables. Check keyboard focus, long English text, language changes, empty results, errors, read-only and expired states at widths of 390, 768, 1080 and 1440 pixels.

## 2. Installation and first use

**Prepare the installation in Cloud.** Under **Releases**, confirm the Cloud API and optional public origin, then copy the commands in the selected language. The script expects one Center package in the current directory, runs `verify --require-signed` and checks prerequisites. Signature status comes from the package. The commands contain no passwords or license keys. Activate locally after sign-in. Custom configurations and upgrades use separate paths.

Enter the publisher’s independently supplied SHA-256 to check the entire file before execution. Invalid input disables copying. A mismatch stops before changing permissions. Leaving the field empty requires a manual comparison.

![Generating a Center installation command in Cloud](../images/wardfinch-install-en-US.png)

**Identify the sign-in destination.** Center and Cloud share the WardFinch mark and mint action buttons. Each names the service and account type. Switch language before signing in. Expand the help text for initial account or reset instructions. A single column fits small screens. Both the form and help support keyboard navigation.

![Local Center sign-in](../images/wardfinch-login-en-US.png)

**Authenticator sign-in.** Enrolled accounts see a code field after password verification. The interactive deployment terminal shows the setup key. A service-specific key protects it at rest and binds it to the account and service. [RFC 6238 TOTP](https://www.rfc-editor.org/rfc/rfc6238.html) accepts one adjacent 30-second step on either side of the current time. Following [NIST guidance on one-time codes](https://pages.nist.gov/800-63-4/sp800-63b.html), accepted steps cannot be reused and five failures trigger a five-minute wait. Rotation and removal require the current code. Changes revoke existing sessions. Recovery tests exercise concurrent sign-ins as well as schema and key matching. Keep codes out of support requests and AI input.

![Code field for an enrolled test account](../images/wardfinch-mfa-en-US.png)

Distribute separate Center and Cloud executables. Customers need Center only. Keep `smartops-*` filenames, `SMARTOPS_*` settings, `/etc/smartops` and existing license entitlements. Legacy activation requires a new code and a signed installation token. Review pending changes again after reactivation. Include both languages of the [quick start](quick-start.md) in each package. Run `check` before installation and `health` afterwards. Completion messages identify the URL, configuration file and administrator field names without disclosing values.

Show one actionable step at a time in the brief. Confirm licensing, connect a read-only host, then set up and run an inspection. Prioritize existing risks, pending decisions and uncertain actions. Administrators activate licenses and operators can inspect their status. A first understandable result within 15 minutes is a target for a timed pilot with new users.

**First visit over a remote link.** Both consoles compress scripts and styles under `/assets/` and cache their versioned URLs for a year. The HTML entry point revalidates on each visit. With gzip enabled, Cloud’s initial JavaScript transfer fell from 1,214,754 to 381,941 bytes. Center stayed at 509,013 bytes. These measurements cover script bodies in the test images, excluding artwork, HTML and API traffic.

![First inspection guide with a single next step](../images/wardfinch-setup-en-US.png)

**Upgrade and recovery.** Stop writers before migration. The database container writes a private archive and reads the data blocks with `pg_restore --exit-on-error --file=/dev/null` before publishing a unique filename. Errors halt the migration. Keep keys separate from backups. Run `python tests/verify_postgres_restore.py` as a non-root user with PostgreSQL 16 tools on PATH to restore both services into fresh databases. This drill uses a private Unix socket in place of Compose transport, synthetic data and temporary keys. Rehearse full recovery of configuration, dependencies, evidence files and encrypted data in a pilot environment.

## 3. Logo and brand

The finch looks down to the left. Its crest rises above the head, with gold feathers along the throat and a long curved tail. Set 玄雀 WardFinch in Chinese and WardFinch in English as live text. Use ink `#101B32`, blue `#2A6E8D` and gold `#E1B66A` for the marks. Reserve mint `#70E1C1` for primary actions.

- Use the [raised crest artwork](../../frontend_shared/wardfinch-art.png) for desktop sign-in and brand presentations. The moon belongs to the sign-in background. Use the [vector mark](../../frontend_shared/wardfinch.svg) or [transparent PNG](../brand/wardfinch.png) for print and scaling.
- Use the [gold profile](../../frontend_shared/wardfinch-reverse.svg) in dark navigation and mobile sign-in. Use the [ink profile](../../frontend_shared/wardfinch-head.svg) on light surfaces.
- At 16–24 pixels use the [adaptive favicon](../../frontend_shared/wardfinch-icon.svg). Preserve the eye and forehead marking. Keep alert badges separate.

Check the [brand preview](../brand/preview.html) at 16, 24, 32, 64 and 128 pixels. Keep the canvas square. Allow a quarter of the mark’s width as clear space on each side when used alone. Review trademarks, domains and similar artwork separately before launch.
