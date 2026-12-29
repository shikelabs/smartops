# Managed AI and credential handling

[Home](../../README.md) · [Split deployment](split-deployment.md) · [Upgrade](upgrade.md)

## What crosses the boundary

Center keeps SSH credentials, original evidence and the encrypted installation token locally. The customer controls which diagnostic context may leave Center. Review the selected data policy and sample the redacted context before enabling managed inference. If no incident context may leave the site, keep managed analysis disabled and use local inspections and rules.

1. An administrator requests diagnosis through `POST /api/incidents/{incident_id}/analyze`. Center checks the installation, feature entitlement and permitted evidence revision.
2. Center contacts the Cloud gateway using installation-level authorization. The managed analysis endpoint is `/api/cloud/ai/analyze`. The Responses relay uses `/v1/responses` when configured.
3. Cloud checks the installation and current license and resolves the configured workload and model route. Upstream provider credentials remain on the provider side. A model response cannot authorize a change.
4. Center rechecks current scope and evidence before presenting a final result. When evidence is incomplete or inference is unavailable, review the local findings and missing checks.

## Operate the keys

| Material | Owner | Handling |
|---|---|---|
| Upstream API credentials | Cloud operator | Use protected Cloud configuration or the encrypted model catalog. Exclude them from Center, browser configuration and installation commands. |
| License signing key | Cloud operator | Keep the private key in the issuer directory. Distribute only independently verified public keys. |
| Service encryption keys | Respective service administrators | Preserve separate Center and Cloud values across upgrades. Store them separately from backup archives. |
| Catalog and installer signing keys | Release publisher | Use separate offline keys. See [release instructions](release.md). |

## Verify failure behavior

Test expired authorization, a missing model route and a provider failure using synthetic data. Check that the customer receives a safe status and available evidence. Keep raw request bodies, bearer tokens, provider keys, secrets and private prompts out of traces, audit payloads, model context and support exports.

When an activation code is exposed, replace it and review existing installations. Rotation controls future activations. Use the license and issuer controls for existing authority. After a key change, rerun the [readiness checklist](quick-start.md).
