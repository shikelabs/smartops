# WardFinch Product Strategy and Implementation Plan V2.0

[简体中文](../zh-CN/implementation-plan.md) · English · Development branch `wardfinch` · 2026-12-30

[Architecture, UI, installation and logo review](design-review.md) · [Architecture and performance review](architecture-review.md) · [Offline UI tour](../wardfinch-preview.html#en-US/brief) · [Quick start](quick-start.md) · [Brand preview](../brand/preview.html)

> An AI-powered operations and security assistant for small and medium-sized businesses and systems integrators.

**See Beyond. Stay Ahead.** Monitor proactively. Detect issues early. Stay vigilant. Identify security risks. Investigate incidents. Explain their causes. Remediate with approval. Verify recovery.

## 1. Brand, customers and delivery boundaries

The brand is **玄雀 WardFinch** in Chinese and **WardFinch** in English. Suggested assistant names are 小玄 and Finch. The product category is AI Operations & Security Assistant. Give operations and security equal weight for small teams without dedicated security staff and integrators who need to demonstrate service outcomes.

We considered a pre-launch rename, a gradual change for installed customers and separate commercial and internal names. Use the third approach and test upgrades from existing installations. SmartOps overlaps with [UST SmartOps](https://www.ust.com/en/smartops), emphasizes operations over security and would cost more to replace later. Sentriq and OpsWarden overlap with related projects. 云雀 and 灵雀 resemble established technology names. 玄雀 evokes insight and WardFinch conveys protection. Verify trademarks, domains and organization handles in target markets before launch. Ownership of the preferred domain `wardfinch.com` is unconfirmed.

Use the left-facing dark finch with a raised crest, amber eye, gold throat feathers and curved tail. Check 16px icons, contrast, both themes and long English labels. Roll out the brand to the website, README, consoles, notifications, reports, installer and channel materials. Retain the responsibilities of Center, Cloud and Guard. Preserve repository identifiers, `SMARTOPS_*`, databases, services and `/etc/smartops`. Keep customers and existing entitlements. Cloud replaces legacy activation codes and reissues signed tokens. A new installation ID requires fresh approvals. See [Quick start](quick-start.md) for migration.

## 2. Product experience and detection scope

Operations covers inspections, availability, performance, capacity and diagnosis. Security covers baselines, identity, unusual behavior and investigations. Governance covers severity, approvals, execution, verification and service reports. All three share assets, evidence, rules, baselines, authorization and audit.

The brief answers four questions. Is the business running normally? Are there security risks? What needs my attention? What has WardFinch done? Show effective coverage, stale or missing data, risk trends, investigations, pending decisions and verified outcomes. For example, 116 complete, 8 incomplete and 4 uncovered assets out of 128 yield 90.6% effective coverage. Report assets, domains and checks separately, excluding and listing inapplicable items. Successful collection alone cannot establish safety.

Use Operations Brief, Assets, Scheduled Inspections, Security Center, Incidents & Investigations, Approvals & Execution, Reports and Settings as navigation. Show only delivered features. Notify material changes promptly, then summarize others in daily briefs and weekly operations and security reports. Add Customers for service providers.

The V2.0 starting point is 11 rules. Linux has two (authentication failure and disk usage), Nginx four (5xx, upstream timeouts, service status and configuration), and Caddy five (including TLS). The [architecture](agent-architecture.md) describes proposed domains. Map software to patch management and log security to log analysis. Governance spans domains and performance analysis remains in scope. Move containers behind the first login investigation.

| Domain | Checks and verification | Priority |
|---|---|---|
| Host | Baselines, critical file changes, unusual processes and services | P0 |
| Identity | Unusual logins, account ownership and privilege changes | P0 |
| Network | Listening scope, firewall drift, unusual connections and expected business paths | P0 |
| Logs | Suspicious activity, cross-host correlation, timeline and continuity | P0 |
| Software | Inventory, trusted advisories and effective updates | P1 |
| Web | TLS, access controls, unusual requests and service health | P1 |
| Containers | Privileges, mounts, isolation and existing image risk reports | P1 |
| Database | Access policy, permissions, backups and recovery exercises | P1 |
| Governance | Risk trends, remediation tracking and security reporting | P1 |

## 3. First end-to-end scenario and architecture

Following the [CERT-EU analysis of ARTEX](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex), borrow only defensive task coordination, evidence collection, continuous analysis and reporting. Restrict domains to authorized assets and registered read-only tools. No general commands, credential attempts, exploitation or arbitrary plugins.

Onboard Linux → parse and deduplicate authentication logs → correlate failures and successes → check account ownership, privileges and configuration changes → correlate processes, services and connections → check other assets in the same authorized scope → summarize the timeline, impact and advice → obtain separate human approval → perform a limited action → verify security and service health.

**Acceptance example (synthetic data)**

> Suspicious Login Activity Detected · High Risk
>
> Over the past 30 minutes, three servers recorded unusual authentication activity from the same unfamiliar source. One recorded a successful login followed by a change in administrator privileges.
>
> Evidence is insufficient to confirm an intrusion. Verify account ownership and review recent changes.
>
> Six checks completed. Two could not be verified due to insufficient permissions.

Omit unsupported claims about source familiarity, order or privilege changes and identify gaps. A shared source does not establish identity. Separate facts, hypotheses, evidence references, confidence, impact, next actions, approvals and verification. Recheck authorization after revocation. Never infer ordering from missing timestamps or close a risk because evidence is missing.

Observation collects, Detection applies versioned rules, Supervisor coordinates durable tasks, Diagnosis interprets with at most two supplementary rounds, Approval waits for a human, Execution Verification rechecks and verifies actions, and Interaction formats one-way group reminders. Reuse the registry and dispatcher. Declare versions, applicable assets, checks, evidence lifetime, frequency, timeout and concurrency limits. Isolate individual failures.

Cap requested mode at the accepted stage. Preserve existing behavior in `off`. Compare existing redacted evidence without duplicate notifications in `shadow`. Keep `diagnosis` read-only with no approval or execution creation. Only `active` permits approval and execution Agent takeover. Domains remain R0. Reuse default / center-worker, agent-runtime / center-agent-runtime and agent-actions / center-agent-actions. Preserve session, task, step, event, approval, action, lease and idempotency links. Reject commits after lease loss and isolate uncertain remote results without automatic write retries.

## 4. Engineering backlog and dependencies

Use planned, partial and verified for pending work, partial delivery and accepted work. Update both languages together. Phases indicate earliest delivery. P0 gates the pilot and P1 extends it. Do not advertise unverified capabilities.

| ID | Priority | Status | Phase and dependencies | Delivery and acceptance |
|---|---|---|---|---|
| WF-01 | P0 | partial | 1 | Separate occurrence, collection, source zone, confidence and expiry. Per-line fingerprints and cursors must handle rotation, out-of-order input, truncation and duplicates. Do not invent times. |
| WF-02 | P0 | partial | 2, 01 | Evidence → Finding → Incident → Investigation. Group by authorization scope, asset, object, rule and deviation. Preserve findings across hosts. Advance evidence versions only for material changes on both paths. Stale analyses cannot authorize action. |
| WF-03 | P0 | partial | 1 | Reject missing, stale or inconsistent write approvals at every entry point. Keep history readable and require reapproval. Recheck license, identity, rule version, parameters, signature, targets, lease, timeout and evidence. Apply R1/R2 approvals, deny R3 and handle R4 offline. |
| WF-04 | P0 | partial | 1 | Default new deployments to strict summaries. Preserve explicit existing settings. Require authorization and redaction for excerpts and extended evidence. Audit scope, counts and retention. Keep raw files local, secrets out of state, logs, models and responses, and provider keys only in Cloud. Local models require later validation. |
| WF-05 | P0 | partial | 1–4 | Render one authoritative set of facts in both languages. Test mixed versions, switching, exports and delivery retries. |
| WF-06 | P0 | partial | 2, 01 | Vendor, organization, asset and historical baselines. Treat first observations as candidates. Require human publication, versioned comparison, approved updates and rollback. |
| WF-07 | P0 | partial | 2, 01/02 | Distinguish compliance, drift, suspicion, confirmed risk, incomplete and inapplicable checks. Compute coverage from freshness, permission and completion. Stale evidence cannot pass. |
| WF-08 | P0 | partial | 3, 02 | Investigate → confirm → schedule remediation → remediate → verify → resolve. Record actor, reason, rule, assets and expiry for accepted risk, false positives and exceptions. Reassess on expiry. |
| WF-09 | P1 | partial | 4–5, 06 | Ship a built-in rule inventory for the pilot. Later support declarative rules, provenance, versions, permissions, remediation, verification, replay, signed offline/online updates and rollback. |
| WF-10 | P1 | planned | 6, 04 | One Center per customer initially. MSPs receive only authorized summaries for profiles, health, risks, renewals and independent reports. Isolate credentials, logs and execution rights. Later add branding, assignments, tickets and SLAs. |
| WF-11 | P0 | partial | 2, 02/04 | Evaluate ordinary rules locally. Reuse analyses for unchanged evidence and policy. Limit concurrency, calls and cost per customer, asset and investigation. Reserve budget atomically. Preserve findings and reports without AI when unlicensed, over budget, offline or invalid. |
| WF-12 | P0 | partial | 4, 03/04 | Administrator MFA, least privilege, logout, key rotation, signed upgrades, audit, disk and queue monitoring. Back up databases and encryption keys separately and rehearse restore, reconnection and rollback. |

### Branch delivery notes · 2026-12-29

These changes are under validation on `wardfinch` and have not been released. Existing SmartOps deployment identifiers and data remain intact. Collection and Detection share one incident projection. Workers and approval entry points use the same snapshot validation. The legacy unconditional status update was removed.

- **WF-01 / 02**　Center migration `c14e5f9a827d` separates occurrence, source offset and collection time. Per-line fingerprints deduplicate records and preserve immutable references. The SSH failure, success and administrator group change sequence can continue across successful runs of the same job, using at most two cited precursors from the same asset and open incident. Cross-host counts include only authorized assets from the initial batch. Migration `d31b60a574ef` adds local authentication log checkpoints. The brief and Security Center distinguish freshness from continuity, surfacing missing anchors, duplicates, ordering problems and interrupted batches. Checks bind the host generation, address, port and job assignment. The host read scope stays fixed. Rotation, truncation, high volume and host-side incremental reads still need field validation.
- **WF-03 / 04**　Public decision links are retired. The console, messaging, execution and managed models check the current installation record. Workers honor the deployment ceiling. Old sessions lose execution rights after a downgrade. Only queued actions can be claimed, and redelivery preserves the original result. Administrators can inspect stages, roles and task counts. Cloud checks entitlements and ownership at heartbeat time. Center becomes read-only on explicit denial and discards stale responses. New analyses and approvals bind the customer and installation. Delegated calls recheck the plan, license and task lease. Consumed grants allow only result checks. Unconfirmed remote outcomes keep the asset isolated. Server-side approval snapshots bind the evidence revision, risk, capability, target and parameters. Historical requests without valid snapshots require a new request. AI defaults to strict summaries. Production concurrency, historical policies and retention need validation.
- **WF-05 / 07**　Both consoles offer account-specific Chinese and English preferences and a shared SVG. Center has eight destinations and guided onboarding. The brief separates operations and identity risks. Security Center shows per-host evidence freshness, gaps, next steps and investigations. Weekly reports reuse one set of facts. The brief opens the matching incident revision. Sign-in investigations can export a bilingual report after checking its citations again. Migration `a4c9f71d258b` preserves language for IM channels, deliveries and email events. Old records default to Chinese. Migration `a15d79ef238c` records Cloud support for localized diagnoses. New diagnoses use `SMARTOPS_DIAGNOSIS_LOCALE` only after heartbeat negotiation. Older installations retain their original protocol. Wider coverage, real model language quality and mixed-version drills remain open.
- **WF-06**　Center migration `e3d8c51b9f62` adds opt-in Linux file checks and versioned per-asset baselines. Existing jobs keep their scope. An administrator reviews the initial observation. The brief flags changes, pending decisions and evidence gaps. Restoring the previous reference appends a version. Vendor and organization baselines and bulk review remain open.
- **WF-07**　The opt-in `linux_tcp_listeners` template returns three TCP listener counts. Security Center compares adjacent runs of one job within 24 hours. The brief flags changes and evidence gaps. Autonomous follow-ups cannot select it. Validate Linux distribution compatibility, firewall drift and unusual connections in later work.
- **WF-08**　Center migration `f56a12c4d379` adds append-only risk reviews. Capture reviewer, rule version, asset, reason, expiry and verification run. One concurrent reviewer wins per version. Accepted risks, false positives and temporary exceptions stay visible and return for investigation on expiry or changed evidence. Only Nginx and Caddy service and configuration checks permit manual closure with fresh positive evidence. Independent evidence for log findings and expiry notifications remain planned.
- **WF-09**　Security Center groups 11 built-in rules by template with versions, default severity, data sources, distinct scheduled assets and open incidents. An older worker cannot overwrite evidence from a newer rule. Custom rules, signed distribution and rollback remain planned.
- **WF-11**　Console and messaging requests share a diagnosis task per evidence revision. Replays validate the data policy, prompt version and safe context before returning a stored result. The compatibility path uses a non-final reservation to prevent concurrent duplicate calls. The UI distinguishes waiting, follow-up, failure, lost entitlement and exhausted budgets. Sessions atomically reserve up to 4 calls and investigations permit up to 2 follow-up rounds. Customer and asset cost and concurrency limits and reconnection tests remain open.
- **WF-12**　Cloud generates the Center install command and can check an independently supplied whole-file SHA-256 before execution. Fresh installs accept `--cloud-url` and `verify --require-signed` rejects unsigned packages. Manual results appear separately in the brief. Checkout and standalone installers provide read-only preflight, bilingual sign-in guidance, writer shutdown and archive readback. Both executables include both guides. Restored synthetic Center and Cloud records on disposable PostgreSQL 16 and verified schema versions and matching keys. Linux upgrades, customer backup and key custody drills and rollback remain outstanding.
- **WF-12 · Sign-in**　Center `f30ec254d80a` and Cloud `6cb08a2b417e` support optional per-account authenticator codes. Enrollment, rotation and removal require the deployment terminal. A change invalidates sessions by revision. Only one of two concurrent submissions of the same code succeeded on each restored PostgreSQL database. Migrations refuse to remove live bindings. Rollback blocks releases without the authorization compatibility marker. Lost-device recovery, key rotation and field terminal tests remain open.

### Release review and remediation order · baseline `c04b002`

Continue on `wardfinch`. Four failures were reproduced during review. Human approval raised an exception, the approved business task never entered the queue state, lost SSH replies released isolation, and Linux rejected a one-time follow-up. All items remain `partial` pending deployment acceptance. Remote changes default to disabled.

| Review | Tasks | Delivery and acceptance |
|---|---|---|
| P0-5 | WF-03 / 12 | Enforce one write policy across Center, Agents and pending work. Group alerts are outbound only. Require effective `active` mode and a separate server switch. Recheck authority and leases before each dispatch. Distinguish confirmed failure, unknown outcome and interrupted verification. Quarantine both uncertain cases until audited manual review. Never retry a write. |
| P0-1 | WF-03 / 04 | Retire public decisions. Direct recipients to sign in. Require separate active requester and administrator accounts. Review the operation, target, parameters, policy and evidence revision. Only one competing decision may commit. |
| P0-2 | WF-04 / 12 | Only Cloud signs production licenses. Center holds verification material. Rehearse issuance, rotation, mismatch rejection, revocation, offline expiry and migration. |
| P0-4 | WF-03 | Allow only registered mutations. Bind asset, credential reference, parameters, commands, privilege, count, expiry and verification rules. Keep generic tools read-only. Scope changes require new approval. |
| P0-3 | WF-03 / 11 | Share the queue transition for manual and policy grants. Commit the decision, grant, task state and pending delivery together. Recover publication failures. Test the actual entry point through MCP and action processing, including rollback, replay and stage downgrade. |
| P0-6 | WF-12 | Pre-register SSH host identities. Verify publisher signatures, administrator MFA, HTTPS and secure cookies. Online authorization runs in Python. A running Rust Guard process alone provides no evidence of enforcement. |
| P1-1 | WF-01 / 02 / 07 / 11 | Bind one-time collection to its session, task, run, assets, checks and time window. Leave scheduling disabled. Carry results and gaps into the next round within that investigation. |
| P1-2 | WF-03 / 12 | Test competing decisions, duplicate delivery, restart recovery, lease ownership and restore on SQLite and PostgreSQL. Republish only work that has never run. |
| P1-3 | WF-01 / 02 / 07 / 11 | Compare manual review, rules plus one AI pass and multi-round investigation on identical samples. Measure citation support, elapsed time, false positives, misses and cost. Verify Linux identity, file and listener evidence before evaluating ARTEX-inspired defensive supply-chain checks, outbound changes and impact tracing. |

**Pilot sequence**　Verify read-only operation with independent network and asset restrictions. Then rehearse one registered change in isolation, tracing incident, evidence, both identities, grant, execution, verification and manual review. Evaluate a wider rollout only after every P0 condition passes.

### First remediation and verification pass

- **P0-1, P0-3, P0-4 and P0-5**　An operator requests a change. A different active administrator reviews the original target, parameters, risk, policy and evidence revision. The 30-minute review uses `If-Match`. Reject replays, expired decisions, changed credential bindings, policy changes, excess budgets and stage downgrades. The `off` planner only previews tasks. Plans prefer registered operations. The generic channel accepts restricted reads only.
- **P0-2 and P0-6**　Cloud holds the Ed25519 issuer key. Center verifies the signature and recorded claims before using a license or sending a heartbeat. Both services check administrator MFA. Six playbooks and three rule files are signed. The repository contains only public keys. This development baseline used a disposable signer. The publisher must replace the pin and sign again with a managed key before release.
- **P1-1**　Linux follow-ups bind the incident, evidence revision, run, session, asset and checks for up to 15 minutes. Temporary jobs stay unscheduled. The next round receives summaries and gaps. Integrity and listener checks still require explicit assignments.
- **P1-2**　SQLite and restored PostgreSQL exercises cover concurrent decisions, duplicate delivery and lease release. The decision, grant, business state and pending delivery commit together. Republish only actions that never started. A missing SSH receipt or interrupted postcheck leaves the asset isolated. An administrator must record field evidence to reconcile it. Never retry automatically.
- **Limits**　The isolated `nginx.reload.v1` workflow used a substitute command receiver. An AsyncSSH loopback test exercised host keys, explicit exit codes, timeouts and disconnects. Verify the proxy, real host enrollment, key custody, upgrade and rollback, broker restart and the P1-3 comparison in the field.

From the checkout, run `python -m scripts.sign_catalog`, `python tests/verify_ssh_receipts.py` and `python tests/verify_postgres_restore.py`. The last two require Center dependencies and local PostgreSQL tools respectively. Follow [Quick start](quick-start.md) to configure trust and complete field checks.

### December 30 architecture review and next steps

The [second review](architecture-review.md) retains one independent reviewer, seven logical agents and three queues. Evidence checks now run in batches with duplicate and conflicting identity tests. Cloud uses independently generated activation codes and requires administrator authentication for local replacement. Center activation requires an administrator or the installer's local container input.

| Order | Task | Acceptance |
|---|---|---|
| 1 | Approval and read-only pilot | R0 has no approval prompt. R1 shows the information needed for one decision. Test expiry, changes, duplicate decisions and unknown receipts. Assess a solo exception separately and leave it disabled. |
| 2 | Collection capacity | The serial baseline covers 10, 50 and 200 simulated hosts. Measure end-to-end p95, queue time, connection count, memory and backlog. Test bounded read-only connection reuse before considering a Go or Rust prototype. |
| 3 | Component inventory and detection | Generate an image SBOM at build time. Match it to a versioned local advisory database. Test expiry, invalid signatures, withdrawal and offline installation. Add related low-risk observations to the P1-3 comparison. |

### Read-only pilot for 100 hosts · second review delivery

The [third review](architecture-review.md) records first-use timing, isolated startup, advisory results and field acceptance criteria. Continue read-only pilot preparation. Hold distribution and remote changes until verified.

Deliver collection, packaging, investigation and notifications in order. Require 24 consecutive cycles on 100 authorized hosts, each under five minutes. Reserve 500 and 1,000 hosts for stress tests. Review installation, capacity, diagnosis quality, recovery and pilot readiness after delivery. Keep Python, seven roles and three queues. Remote writes stay off by default.

- **Collection**　Reuse one SSH connection per asset per read-only inspection. Recheck target, credential, license and lease for every check. Each concurrent reader has its own database session. Commit results in assignment order as one unit. Each worker process allows up to eight concurrent handshakes. Set `SMARTOPS_COLLECTION_CONCURRENCY=1` for serial operation, or measure 4, 8 and 16. The limit applies per run. Account for worker processes and overlapping jobs. Schedules are unchanged.
- **Rehearsal**　With PostgreSQL 16 tools, Redis, AsyncSSH and Center dependencies installed, run `python tests/verify_pilot_capacity.py --hosts 100 --width 1 --rounds 24 --restart` as a non-root user. Cycles are accelerated by default. Add `--period 300` for five-minute intervals. Disposable stores and a loopback SSH fixture exercise Linux and Nginx separately, duplicate messages, a Redis restart and a stale claim. Measure full-cycle p95, queue wait, SQL statements, connection attempts, CPU and peak process memory. Customer hardware and networks need separate acceptance.
- **Scheduled rehearsal**　Run `python tests/verify_pilot_capacity.py --scheduled linux` and `python tests/verify_pilot_capacity.py --scheduled nginx` separately. Each run enables one 100-host job in an isolated database. The production scheduler runs every 30 seconds and computes each next due time. Wait for the next UTC five-minute boundary and 24 full windows. The same `pilot_report` used on site evaluates the receipts. Allow about two hours per template.
- **Rollout**　Require no growing backlog, misattributed evidence, duplicate ingestion or unauthorized writes. Choose the lowest measured concurrency that meets the window. The `collection_capacity` audit event records queue wait, processing time, connection attempts and pending count.
- **Field acceptance**　Follow [Quick start](quick-start.md) with `--capacity-job JOB_ID`. Check 100 targets, worker receipts and per-host check counts, stored event totals and sources for 24 complete five-minute UTC windows. Manual reruns cannot fill a gap. Investigate missing metrics, outstanding work at the last sample or actions during the trial. Retain aggregates and separately check host identity, timestamps, permissions and evidence quality.

### Local results · collection and delivery

| Size | Linux | Nginx | Measurement |
|---|---:|---:|---|
| 100 hosts | 21.207 → 19.488 s | 23.098 → 22.726 s | Serial default, p95 across 24 accelerated cycles before and after the ingestion change |
| 100 hosts | 22.363 s | 24.828 s | Earlier serial baseline, p95 across 24 cycles dispatched every 300 seconds |
| 100 hosts | 46.165 s | 54.655 s | Final serial scheduled run, 15 complete windows. Nearest-rank p95 equals the maximum |
| 500 hosts | 131.366 → 50.475 → 44.187 s | 62.850 → 60.884 → 51.890 s | 16 readers, initial run and two runs after ingestion changes |
| 1,000 hosts | 424.269 → 100.895 → 126.978 s | 128.391 → 120.877 → 122.840 s | 16 readers, initial run and two runs after ingestion changes |

We used PostgreSQL 16, Redis and one loopback SSH fixture. Each host generated 100 sample log lines with 20–24 ms added per check. Each explicitly dispatched cycle included duplicate delivery. The shared test machine cannot establish customer capacity.

The accelerated test covered Redis restart and stale lease rejection. After the ingestion change each template completed 24 cycles, with 4,800 SSH connections in total. Queue wait p95 was 80 ms for Linux and 99 ms for Nginx. The slowest cycle took 23.411 s and process memory peaked at 108.8 MiB. Every cycle ended with an empty queue and no action records.

In the interval test, Linux and Nginx ran sequentially with 100 separate asset records per template. Each made 100 connections per cycle. Queue wait p95 was 105 and 81 ms respectively. The sum of both times had a p95 of 44.615 seconds and a maximum of 47.050 seconds. Process memory peaked at 105.6 MiB. Each cycle drained the queue and no actions were created. These timings start at dispatch. The scheduled rehearsal also includes time from the due boundary to dispatch.

**Early stop**　At the cutoff on December 30, 2026 at 15:13:30 UTC, each template had 15 complete windows from 13:55 through 15:10 UTC in its own environment. Timing began at each due boundary. Queue wait p95 was 708 ms for Linux and 704 ms for Nginx. The two jobs stored 153,000 and 154,500 events. Across 3,000 host inspections there were no gaps, duplicates, late or incomplete runs, queued work at sampling or actions. Each job finished another 100 hosts in the still-open window, excluded here. Baseline runs before the queue warning fix covered 18 overlapping windows each. The scheduled 24-window requirement remains open.

**Missed deadline**　A repeat of the first 1,000-host Linux test still took 398.157 seconds. On a fresh database, duplicate checks read 50,949,000 rows via sequential scans during ingestion of 102,000 log events. Using PostgreSQL primary keys and looking up conflicts only reduced that count to zero. A conflicting identity rolls back all chunks of that result. Completed replays preserve the original citations. Use `--hosts 1000 --width 16 --timeout 900` to reproduce. The target remains five minutes.

Three further cycles on 100 hosts at each of 4, 8 and 16 readers had median Linux times of 10.380, 9.767 and 10.446 seconds. Nginx medians were 11.825, 11.340 and 12.563 seconds. This small sample showed no consistent benefit at 16 readers. Keep serial collection by default and increase one step at a time if field queueing or deadlines warrant it.

On a ten-CPU Docker host, we sampled each idle worker separately with a two-CPU quota and a 1,800 MiB limit. Collection, runtime and action workers used 713, 653.2 and 703.3 MiB under the old defaults. With one worker process and two task threads per container they used 88.69, 81.21 and 86.54 MiB. Both Center deployments use the latter settings. A single idle sample cannot predict peak usage or total deployment memory.

- **Delivery**　Install hash-locked backend dependencies. Check image identities and per-image SBOMs against a frozen local advisory database at build time. Verify the whole installer independently. Check previous release integrity, platform and authorization compatibility before rollback. See [release verification](release.md). Customer installation timing, production keys and field rollback remain pending.
- **Packaged rehearsal**　Run `python tests/verify_first_inspection.py --help` for the isolated test setup. The first inspection reached the dashboard in 51.81 s. The [third review](architecture-review.md) lists timing boundaries and advisory findings. With compression enabled, Cloud sent 381,941 bytes of scripts instead of 1,214,754. Center continued to send 509,013 bytes. Both builds still warn about large JavaScript chunks.

### Sign-in investigation and paired evaluation

- **Independent checks**　In effective `diagnosis` or `active` mode, verify the current license, Linux assignment, asset generation and endpoint for failures from the same source. Details and exports review the original host and up to 31 other hosts from that batch locally. File and TCP listener jobs require separate assignments. Preserve each finding and action scope. No extra reads from hosts or model calls are initiated.
- **Evidence**　Compare the latest samples within 30 minutes of the first cited failure. Require a previously approved file baseline or two consecutive valid TCP samples from the same job within 24 hours. Separate observed changes, unchanged samples and unknowns. Show up to two examples per outcome and explain missing authorization, absent references, interruptions and timing gaps. Samples cannot establish compromise, causation or reachability.
- **Comparison**　Use the same redacted cases for blinded manual review, rules plus one model call and diagnosis with up to two follow-ups. Include maintenance, denied access, out-of-order records, replays and customer isolation. Run `python -m scripts.compare_investigations paired.json` with a JSON array following the [synthetic examples](../../tests/test_investigation_comparison.py). Pair independent `truth` labels with `manual`, `single` and `bounded` measurements. Exclude logs and customer identifiers.
- **Metrics**　Use actual benign and risk totals for false positive and false negative rates respectively. Count unknowns separately. An empty denominator returns null. Compare supported claims, median and p95 duration, calls and model fees in millionths of a US dollar. Local results cover synthetic replay and scoring only. Field cases, measured fees and blinded evaluation remain open.

### Group alert scope and acceptance

- **Implemented.** Support DingTalk, WeCom, Lark / Feishu and Telegram. Configure email separately. Groups receive new incidents, severity increases, pending approvals and verified recoveries. Sign in to review evidence, request changes, decide or execute. QQ and personal WeChat, chat commands and the gateway are retired. Retain historical tables and encrypted settings. Check for legacy containers on upgrade.
- **Delivery.** Persist each reminder with its source record and publish to the existing `default` queue after commit. Deduplicate by incident, evidence revision, reason and destination, keeping separate approval requests distinct. Check approval expiry and authority before sending. Require administrator confirmation and current positive evidence for recovery. Keep the destination and language across up to four attempts. Receipts apply only to the claimed attempt. Providers may receive duplicates. Check the console for current status.
- **Upgrade.** Migration `b219ac673f40` preserves existing deliveries with unknown revisions left empty. Administrators can check the last 30 sanitized results per channel under **Delivery history**. Downgrading the database is blocked once new records exist. Stop older workers before switching versions and retain a pre-migration backup.
- **Acceptance.** Use separate test groups to verify delivery, pausing, retries and both languages. Check denied access, rejected signatures, rate limits, invalid addresses, expired tokens and duplicate delivery. Exclude raw evidence, hostnames, commands and credentials. Live provider acceptance remains pending.
- **Future evaluation.** Consider signed outbound webhooks for ticketing, then Slack, Teams or on-call escalation when customers need them. Keep approvals in the console.

### Design acceptance

1. **Architecture** — Verify seven logical roles, four stages and three consumer queues against the runtime registry. ARTEX informs workflow and coverage design only. There is no direct component dependency. Extend Detection without allocating a model to each rule.
2. **Interface** — [Operations Brief](../wardfinch-preview.html#en-US/brief) separates open incidents, current investigations, valid approvals and uncertain outcomes. Inspection status requires timely completion and per-host results. Empty states offer a next step. Missing or stale evidence stays unknown. Run `node tests/ui/wardfinch.cjs` with synthetic data for administrators and operators in both languages at 390, 768, 1080 and 1440 pixels. Observe whether first-time users can identify a risk and find the next action during the pilot.
3. **Installation** — Customers install Center only. The provider operates Cloud separately. Run preflight, install and health checks. Time a new user's first interpretable inspection of an authorized host against a 15-minute pilot target. Preserve accounts, keys and history during upgrades.
4. **Logo** — Use the full mark at desktop sign-in, the gold profile on small screens and dark navigation, and the adaptive favicon in browser tabs. Check the [brand preview](../brand/preview.html) at 16–128 pixels on both backgrounds and verify both wordmarks. Review trademarks and domains separately.

Run `python -m pytest tests/test_wardfinch_investigation.py tests/test_wardfinch_coverage.py tests/test_wardfinch_baselines.py tests/test_wardfinch_reviews.py tests/test_wardfinch_analysis.py tests/test_wardfinch_notifications.py tests/test_center_operations_reports.py` to replay synthetic scenarios. Keep `off` by default. Upgrade the database, compare shadow results and verify `SMARTOPS_AGENT_RUNTIME_MODE` and `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE` before a `diagnosis` pilot. Confirm safe behavior after scope revocation, duplicate delivery and missing timestamps.

## 5. Bilingual delivery contract

Ship one codebase and version per service. Use i18next, react-i18next and Ant Design locales. Allow 简体中文 (zh-CN) and English (en-US) at login and in the user menu. Prefer the current selection, saved preference, administrator setting, then browser language. Chinese browsers use Chinese, others fall back to English. Existing users and legacy requests default to Chinese. Switching must preserve sessions, time zones, tasks and approvals.

Use consistent terms including Operations Brief, Scheduled Inspections, Security Center, Autonomous Investigation, Evidence Timeline, Remediation Verification and Risk Management. Group resources by module and use stable error codes with parameters. Cover pages, setup, components, validation, AI, approvals, reports, IM, email, installation, upgrades, help, API docs and sales materials. Use individual, channel and schedule preferences as appropriate. Support bilingual exports.

Preserve API fields, enums, original logs, commands, addresses, technical identifiers and evidence IDs. Accept optional model locale only from trusted configuration and include it in prompt versioning and safe context hashing. Upgrade Cloud first. Keep the old protocol and local rendering until Cloud declares support. Each investigation has one authoritative result. Rendering cannot change severity, evidence, original audit or approved actions. Deduplicate by event, evidence version, reason and destination. Retain language on retries.

## 6. Release, acceptance and rollback

0. Establish this plan, the brand and bilingual index. Preserve `aiops_execution_plan_v1.0.md` as a historical record.
1. Verify approval refusal, timing, deduplication, data boundaries and localization infrastructure.
2. Deliver Linux identity, host baselines and login investigations. Replay in shadow before read-only trials.
3. Add network, logs, correlation, risk register and bilingual consoles. Cover existing Linux, Nginx, Caddy, inspections, messaging and local rules.
4. Deliver visuals, built-in rules, reports, restore drills and both languages. Gate the pilot on all P0 tasks. Limit writes to existing authorized, verifiable actions.
5. Verify software, web, container and database domains and rule updates. Defer Kubernetes.
6. Verify MSP isolation, commercial licensing, packages and service reporting. Defer full ticketing.
7. Validate scale, international distribution, standard delivery and ongoing operations. Establish false-positive, investigation time, remediation and capacity metrics from pilots. Do not promise unmeasured accuracy.

Start each phase with failing tests. Run focused tests, invariants, full pytest, Python compilation, Guard tests, both frontend builds, Compose and artifact checks. Keep one Alembic head per service for production PostgreSQL and test SQLite. Exercise upgrades, disconnection, old licenses, queue replay and downgrade across mixed versions.

Require 100% translation key parity, deterministic fixture replay and traceable risk evidence. Require zero unauthorized executions, credential leaks, duplicate writes per key, unsupported closures, permission failures reported as passes and duplicate investigations at the same revision. Exercise long text, empty states, report escaping, unavailable models, stale evidence, concurrency, lease loss, redelivery, failed verification and recovery.

Monitor backlog, duplicate alerts, coverage gaps, model spend and uncertain outcomes. Pause new domains on regressions, revert to shadow or off and retain audit and isolated leases. Never restore a version that permits legacy writes without snapshots. Prefer additive compatible migrations. If necessary, stop writes and restore a verified backup with matching keys. Check login, licenses, history, approvals and service health before resuming scheduling.

## 7. V2.1 host inspection backlog

On `wardfinch`, deliver DET-01 through DET-17 first. Reuse WF-01 through WF-09 and WF-11/12 for evidence, authorization, baseline, review, budget and release controls. Keep earlier pilot records separate. Check support on Debian, Ubuntu and RHEL installations using read-only SSH without installing software. Validate each distribution's advisory coverage independently.

| ID | Priority | Status | Check and acceptance target |
|---|---|---|---|
| DET-01 | P0 | verified | Platform. Distinguish distribution, running kernel, boot time, support dates and asset generation. |
| DET-02 | P0 | verified | Packages. Reconcile dpkg and RPM versions, architecture, origin and changes. |
| DET-03 | P0 | verified | Key services. Separate installed, running and unverified versions. |
| DET-04 | P0 | partial | Patches. Check distribution advisories, CVEs, fixes and pending restarts. |
| DET-05 | P0 | verified | System logs. Identify OOM, I/O, kernel, crash, reboot and service events. |
| DET-06 | P0 | verified | Performance. Check sustained CPU, memory, swap, disk, inode and I/O wait. |
| DET-07 | P0 | verified | Services. Review stops, restarts, process load and changes. |
| DET-08 | P0 | partial | Identity. Check accounts, privilege, SSH authorization and sign-ins. |
| DET-09 | P0 | partial | Baselines. Check file digests, permissions and SSH policy. |
| DET-10 | P0 | verified | Network. Compare bind scope, policy summaries and connection counts. |
| DET-11 | P0 | verified | Continuity. Exercise rotation, skew, truncation, replay and gaps. |
| DET-12 | P0 | verified | Coverage. Separate unassigned, inapplicable, partial, denied and stale checks. |
| DET-13 | P0 | partial | Investigation. Relate authorized login, change, service and resource evidence. |
| DET-14 | P0 | verified | Governance. Verify grouping, maintenance, expiring exceptions, trends and recovery. |
| DET-15 | P0 | verified | Reports. Batch high-risk reminders and retain individual details, daily and weekly views. |
| DET-16 | P0 | verified | Updates. Test signed online and offline bundles, fallback and controlled rollback. |
| DET-17 | P0 | verified | Capacity. Verify 24 consecutive five-minute windows of mixed checks on 100 hosts without gaps, duplication or backlog. |
| DET-18 | P1 | partial | Web. Three servers have request summaries and recovery evidence. Settings and upstream state remain open. |
| DET-19 | P1 | planned | Certificates. Check expiry, trust chain, host names and renewal. |
| DET-20 | P1 | planned | MySQL and MariaDB. Check connections, replication, slow query summaries, access and backups. |
| DET-21 | P1 | planned | PostgreSQL. Measure connections, long transactions, lock waits, replication and backups. |
| DET-22 | P1 | planned | Redis. Review memory, persistence, replication, connections, settings and logs. |
| DET-23 | P1 | planned | Docker. Review health, exits, privileges, mounts and existing image reports. |
| DET-24 | P1 | partial | Dependencies. CycloneDX summaries are available. Per-dependency provenance and version decisions remain open. |
| DET-25 | P1 | planned | Backup. Verify age, errors, capacity, retention and restore rehearsals. |
| DET-26 | P1 | planned | Storage. Review drive health, RAID, mounts and hardware alerts. |
| DET-27 | P1 | planned | Infrastructure. Verify registered DNS, time, gateway and business services. |
| DET-28 | P1 | planned | Continuity. Verify declared dependencies and change impact. |
| DET-29 | P2 | partial | Windows Server. Check events, services, packages, updates, access and baselines. |
| DET-30 | P2 | planned | Additional Linux distributions. Qualify openEuler, Kylin and UOS with their own advisories. |
| DET-31 | P2 | planned | Kubernetes. Review workloads, resources, permissions and existing reports. |
| DET-32 | P2 | partial | Network devices. Check authorized RouterOS settings, versions and state. |
| DET-33 | P2 | planned | Middleware. Check Tomcat, Kafka, RabbitMQ and Elasticsearch health. |
| DET-34 | P2 | planned | Trends. Compare historical patterns, seasonal anomalies and capacity forecasts. |
| DET-35 | P2 | partial | Investigation quality. Test alternative explanations, counterevidence and blind comparisons. |
| DET-36 | P2 | partial | Governance. Per-rule reporting and CSV are available. Compliance, custom rules and provider rollups remain open. |

### Design and delivery order

1. Preview the exact Linux targets, required access, cost and schedule before administrator activation. Pin each new assignment to the asset generation and endpoint. Never extend an older assignment.
2. Check health and log continuity every five minutes, access and policy every 30 minutes, software every six hours and reconciliation daily. Stagger heavier work. Compare versioned evidence on Center. No model or outbound upload is required for local rules.
3. Use signed, dated vendor data. Keep distributions separate, including backports. A stale snapshot, absent source or unverified version leaves coverage incomplete. Investigate unsupported entries locally.
4. Group high-risk findings by run, destination and language. Keep decisions in the console. Require fresh positive evidence before reporting recovery. Verify both languages, restored PostgreSQL, offline deployment and mixed capacity before release.

### V2.1 implementation and remaining checks

For this backlog, `verified` means the documented scope passed local regression tests. Field acceptance still requires an authorized pilot for each distribution. DET-18 through DET-36 remain in the backlog.

- [Host inspections](host-inspections.md) cover 17 checks and 43 distinct rules across four core and three optional Web schedules. The 11 template rules are separate. Center revision `5d7a9b20ef64` binds external summaries to inspection assignments.
- Budget 1,456 receipts per host per day for four core schedules and another 288 per Web schedule. All seven on 100 hosts produce 232,000 receipts per day plus metrics and inventory changes. Measure growth, backup and restore times before expansion.
- **DET-04** requires a trusted publisher, verified public key and current [distribution catalogs](security-updates.md). Test fixtures use invented notices. Verify release, source package, architecture, backports, co-installed versions and support dates against approved real data before reporting field coverage.
- **DET-08/09** cover local account and privilege summaries, the collector’s authorized keys, selected files and static SSH settings. Verify other accounts, includes and conditional settings separately.
- **DET-13** shows related findings within 30 minutes in the same authorized profile. Validate timing and counterevidence with operators before inferring a shared cause.

### DET-17 capacity results

The table shows the three passing two-hour tests on 30 December 2026. The first two overlapped. Load varied between tests, so use the timings to assess each run against its schedule. Each used one collection worker, four concurrent readers and 100 synthetic Linux hosts with 1,200 packages each. The fixture added 0 to 4 ms to the base delay per read. P95 measures a full health and log run across all 100 hosts.

| Window (UTC) | Advisory input | Base delay | P95 duration | Longest queue wait |
| --- | --- | ---: | ---: | ---: |
| 16:45–18:45 | No catalog | 20 ms | 21.296 s | 106 ms |
| 17:40–19:40 | Signed fixture | 20 ms | 21.710 s | 113 ms |
| 20:25–22:25 | Signed fixture | 40 ms | 18.941 s | 101 ms |

Each test completed 24 scheduled health and log runs and four scheduled identity and configuration runs. Software inventory ran once on schedule in the first two tests and once manually in the last test. Daily reconciliation ran once manually in each test. Manual runs covered tiers due outside the window. Per-host checks verified 3,000 SSH connections and 12,700 receipts per test, with no missing or duplicate five-minute windows, no remaining backlog and no remediation actions.

The first 40 ms test (18:20–20:20 UTC) failed when one audit duration exceeded the interval allowed by its UTC timestamps. The worker now uses the same UTC bounds for the audit and run records. The two-hour rerun used the original acceptance criteria.

Each passing signed test produced 12,000 matches and grouped 100 synthetic high-risk findings into one local reminder with no external delivery. The final test also confirmed complete evidence for all 100 hosts across the four schedules. PostgreSQL grew by about 14.7 MiB after enrollment, including the first package inventory. This excludes WAL and backups. Measure sustained growth separately.

Version ordering passed 784 pairwise comparisons against dpkg and 91 active [upstream RPM cases](https://github.com/rpm-software-management/rpm/blob/master/tests/rpmvercmp.at). Field validation of real distributions and advisories remains open. Docker Hub authentication timed out during the pinned Center backend image build. Offline Linux inspection tests used the hash-verified Python lockfile.

### Reproduce locally

Build Center and install the browser test dependencies. Use Chrome, a non-root account, PostgreSQL 16 tools, Redis and Center dependencies. The HTTPS and console tests use loopback. The Linux test needs a cached Docker image. No customer endpoint or production key is required.

```sh
python -m pytest tests/test_inspection_*.py tests/test_security_intelligence.py tests/test_web_inspection.py tests/verify_inspection_https.py
python -m tests.verify_web_detection
python -m tests.verify_inspection_linux
python -m tests.verify_inspection_linux --with-web
python tests/verify_inspection_console.py
python tests/verify_inspection_capacity.py --scheduled --hosts 100 --width 4 --with-advisories --web nginx caddy apache --delay-ms 40
python tests/verify_postgres_restore.py
```

The console test signs in, imports signed data, enrolls two synthetic hosts, verifies 56 receipts across seven runs of five schedules, imports external evidence, reviews a finding, checks the weekly CSV and withdraws access. The two-hour test checks each host and check ID. Manual runs cover slower tiers due outside the window. Short bursts do not satisfy DET-17. The Linux test first verifies missing-tool handling, then uses private tmpfs mounts for an interpreter link and synthetic logs to confirm 5xx detection for all three servers.

## 8. Open-source security integrations and investigation quality

Prefer [offline data and report formats](security-integrations.md). The publisher handles refresh, review and signing. Customer sites reuse authorized schedules and local summaries. No additional daemon, inbound notification endpoint or background Agent is required. The only manifest and diagnosis contracts are `wardfinch-security-v2` and `diagnosis-v3` respectively. A single authorized reviewer decides in the console.

| ID | Priority | Status | Scope and acceptance |
| --- | --- | --- | --- |
| SEC-01 | P0 | verified | Offline publishing. Pin Vunnel input formats, bind exact releases, hash sources and flag ambiguities for review. |
| SEC-02 | P0 | verified | KEV. Elevate confirmed open exposures, preserve vendor severity and distinguish a missing feed. |
| SEC-03 | P0 | verified | Lifecycle. Check vendor package windows independently of vulnerability status. |
| SEC-04 | P0 | verified | Web. Authorize Nginx, Caddy and Apache separately. Return window counters and gap signals only. |
| SEC-05 | P0 | verified | Detection evaluation. Label positive, negative and incomplete windows independently and exercise a disabled detector. |
| SEC-06 | P0 | verified | Investigation evidence. Bind receipts, asset scope and revisions. Display counterevidence, alternatives and gaps. |
| SEC-07 | P0 | partial | Blinded evaluation. Paired manual, single-call and bounded scoring works. Independent cases and measured costs remain open. |
| SEC-08 | P1 | verified | Software inventory. Import CycloneDX summaries by host and distinguish linked, excluded and unlinked entries. |
| SEC-09 | P1 | verified | Events. Summarize bounded ECS JSONL by time, category, alert count and normalized risk without storing raw events. |
| SEC-10 | P1 | verified | Agent and MCP. Audit settings offline and import SARIF without executing settings or making network requests. |
| SEC-11 | P2 | verified | Rule review. Count decisions, escalations, false-positive labels and verification failures in bilingual CSV. |
| SEC-12 | P2 | partial | Log grouping. Keep deterministic rules and gap signals. Measure additional clustering value and memory bounds on approved samples first. |
| SEC-13 | P2 | verified | Runtime decision. Keep Python and Rust Guard. Require a measured bottleneck and compare latency, memory and packaging costs before adding native code. |

### Validation and rollout

- `verified` covers only the stated local tests or a completed design decision. Before field use, check source permissions, vendor coverage, actual log formats, access, clocks and retention costs. Start with a small authorized pilot.
- A publication rehearsal used 1,883 entries from [CISA KEV](https://github.com/cisagov/kev-data) version 2026.12.31, one synthetic Debian advisory and ephemeral keys for preparation, signing and verification. Real distribution completeness is unverified.
- Across 39 synthetic Web windows in three formats, the detector matched all 24 expected signals and identified all 12 evidence gaps with no extra signals. Disabling detection exposed all 24 misses. Field false-positive rates still need independent measurement.
- On gaps, pause enrollment, disable affected schedules and verify access and sources. For publication errors follow [advisory updates](security-updates.md) and issue a corrected higher revision. Preserve the audit trail.
