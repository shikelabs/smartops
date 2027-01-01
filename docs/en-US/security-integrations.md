# WardFinch security integrations

Use [host inspections](host-inspections.md) for local detection and [signed updates](security-updates.md) for vendor decisions. Use an external report when an operator already has additional evidence for one authorized host. None of these options requires a new Center daemon, a Cloud model or an inbound webhook.

## Choose what to operate

| Input | Upstream license | Deployment and maintenance |
| --- | --- | --- |
| [Vunnel](https://github.com/anchore/vunnel) OS data | Apache-2.0 | Publisher only. Freeze vendor inputs, review notices, keep disk space for databases and recheck the converter on each upstream change. |
| [CISA KEV](https://github.com/cisagov/kev-data) | CC0-1.0 | One JSON snapshot per publication. Check the source, date, count and digest before signing. |
| [Syft](https://github.com/anchore/syft) or another CycloneDX producer | Syft is Apache-2.0 | Generate a bill of materials on a trusted build machine. Refresh it on each release and verify the deployed image or artifact. |
| ECS event summaries, with [SableWarden](https://github.com/SableWarden/sablewarden) as a design reference | SableWarden is Apache-2.0 | Reuse sanitized exports from existing event systems. Map and verify the fields below. A separate reverse proxy adds traffic handling, storage and patching costs. |
| [Tricut](https://github.com/S3096/tricut) or another SARIF producer | Tricut is Apache-2.0 | Review static results offline. The built-in configuration check needs only repository Python dependencies. |

These are interchange formats. WardFinch does not install or run the upstream tools on customer hosts. Check licenses for the selected release, each feed, ruleset and redistribution separately. Pin and verify external binaries on the producing machine. Match a sanitized sample to the supported fields before changing producers. Upstream AI and optional network features are outside this integration.

## Import evidence for one host

1. In **Security Center → Host inspections**, preview and enable **Software inventory** for CycloneDX or **Identity and configuration** for ECS and SARIF. Confirm the actual endpoint and file origin independently. A report cannot prove its host identity.
2. Remove credentials, personal data, raw requests and private paths before transfer. Open **Hosts → External reports** on that host, select the format and confirm the import. Never upload Agent settings.
3. Check the observation time separately from import time. A date over seven days old is stale. An unavailable or future observation time is unknown. Verify a reported CVE with vendor notices before taking action.

![Reviewing local summaries for a sample host](../images/wardfinch-external-en-US.png)

Center accepts UTF-8, uncompressed files up to 4 MiB. It keeps the latest summary per host and format, an input digest, timestamps and audit metadata. Disabling the schedule removes its summaries. Importing twice with the same bytes and current revision leaves the timestamp unchanged. Reports cannot complete a missing check, create findings, trigger notifications or enter a model prompt, approval or execution.

| Format | Supported subset and interpretation |
| --- | --- |
| `cyclonedx` | [CycloneDX JSON](https://cyclonedx.org/specification/overview/) 1.4–1.7. Up to 5,000 components including children, plus 5,000 vulnerability entries. Counts declared versions, known package URL types and CVEs linked by component references. Shows up to 50 distinct IDs. Excluded and unlinked entries are counted separately. Only exact declared versions are evaluated. Version ranges and conflicting states count as unlinked. |
| `ecs` | [ECS](https://www.elastic.co/docs/reference/ecs/ecs-event) JSONL. Up to 5,000 lines of 64 KiB each spanning up to seven days. Use `@timestamp`, `event.kind` (`alert` or `event`), optional category arrays and `event.risk_score_norm` from 0 to 100. Use either nested or dotted fields. Vendor severity scales remain separate. |
| `sarif` | [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) 2.1.0 JSON. Up to 100 runs and 5,000 results. Review counts by level, suppressions and recognized WardFinch checks. Failed invocations invalidate the report. Pending or rejected suppression requests remain in the level counts. |

For a licensed administrator, `GET /api/assets/{asset_id}/inspection/reports` returns an item per format. A null `revision` means the schedule is unavailable. POST the raw body to the same path plus `/{kind}` with `Content-Type: application/json` and `If-Match: "<revision>"`. On HTTP 409, reopen the host and check its assignment, revision and observation time. Do not retry blindly.

## Check Agent or MCP settings locally

Run from the repository root on the machine that owns the settings. Restrict access to the output directory.

```sh
python -m scripts.audit_agent_config ./settings.json > ./review.sarif
```

Supply one JSON object with `mcpServers` or `servers`, up to 500 entries and 1 MiB. The check flags cleartext transport, likely literal credentials, local commands, unrestricted tools and unrecognized connection settings. It starts no server, resolves no variables and contacts no endpoint. Review the original file locally. A zero count cannot establish safety.

## Check detection and investigation quality

Run `python -m tests.verify_web_detection` against synthetic log windows. Review missing windows separately from false negatives. Compare investigator decisions with `python -m scripts.compare_investigations paired.json`. Use one anonymized case per row with a shared reference decision and separate manual, single-call and bounded reviews. Record measured time and model cost in micro-USD. Never include evidence text or infer cost from a model name. The console reports actual token usage only when available.
