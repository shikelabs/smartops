# WardFinch agent architecture

[Home](../../README.md) · [Design review](design-review.md) · [Architecture review](architecture-review.md)

## Runtime today

The [Center dispatcher](../../center/backend/app/agents/worker.py) registers seven logical roles according to the effective stage and license. PostgreSQL persists sessions, tasks, steps, events, approvals and action leases. A deterministic supervisor controls the investigation. A role can run without its own model or container.

| Role | Responsibility |
|---|---|
| Observation | Run approved, read-only collection templates on enrolled assets. |
| Detection | Apply shared rules, record evidence and update findings. |
| Supervisor | Decide whether to continue, request a bounded follow-up or finish. |
| Diagnosis | Explain evidence and uncertainty under the current license and data policy. |
| Approval | Check risk and policy and record a single valid decision. |
| Execution Verification | Revalidate scope, dispatch the action and test the expected outcome. |
| Interaction | Format one-way reminders. Users sign in to Center to review incidents or approvals. |

The `default` queue feeds the collection worker, `agent-runtime` feeds agent orchestration and `agent-actions` isolates execution. Use `GET /api/agent/runtime/status` as an administrator to inspect the effective stage. New installations start at `off`. Validate `shadow` without duplicate actions, then `diagnosis` for read-only investigation. Approval and execution takeover requires `active`. Remote writes also require explicit enablement.

## Follow an incident

A scheduled collection produces evidence with an asset, run, source, timestamp and stable identity. Detection projects findings per asset. Diagnosis receives permitted evidence for one revision. The supervisor can request up to two supplementary observations within budget. A temporary Linux follow-up stays unscheduled and expires after 15 minutes. Separate assignments control file and listener checks.

A finding can lead to a registered change request. One administrator other than the requester reviews the snapshot. The decision, grant, state transition and work item commit together. The worker checks authority and lease ownership before dispatch. Uncertain writes require field evidence and reconciliation.

## Specialist detection

The [11 current rules](../../aiops_common/rules.py) and supplemental checks share a detection path. Nine proposed domains extend that path.

| Domain | Proposed read-only evidence | Verification goal |
|---|---|---|
| Identity | Authentication records, group changes and ownership | Explain the sequence and identify gaps. |
| Host | Critical files and service status | Compare with a confirmed baseline. |
| Network | Listener scope and approved firewall summaries | Confirm expected access boundaries. |
| Logs | Timestamps, source health and event references | Confirm ordering and continued visibility. |
| Patch management | Package inventory and running versions | Verify the active version after maintenance. |
| Web services | Configuration, certificate and upstream health | Confirm service recovery. |
| Containers | Workload privileges and mounts | Verify expected isolation. |
| Databases | Account policy and restore evidence | Confirm access and recoverability. |
| Performance | CPU, memory, storage and load series | Confirm recovery over an agreed window. |

Register each detector with its version, supported assets, evidence requirements, read-only tools and resource limits. Return evidence references, observations, severity and missing information. Preserve independent findings during correlation. Start with identity and host checks, then compare network and log evidence against the same sanitized samples. See the [implementation plan](implementation-plan.md).
