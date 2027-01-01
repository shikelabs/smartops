# WardFinch host advisory updates

## Center administrator

Install the publisher's trusted Ed25519 public key at `trust/security-updates.pem` under the Center configuration directory. Verify it through a separate channel. The installer, license issuer and security data publisher serve distinct purposes. Store the signing key only on the publisher machine.

Import a signed JSON file in Security Center or POST its bytes to `/api/security/updates/import` as an administrator. For automatic updates set `SMARTOPS_SECURITY_UPDATE_URL` to the approved HTTPS file address in the administrator-managed environment and restart the Center backend and scheduler. Omit credentials, parameters and fragments. No address is configured by default. The scheduler checks at startup and every 24 hours. The manual sync endpoint accepts an empty POST. No host inventory accompanies the request.

A successful update takes effect in the advisory view immediately. Scheduled software inspections refresh matches and risk findings. Rejected updates leave the current snapshot intact. Expired data and missing catalog coverage stay visible. To recover from a data error, republish previously reviewed content with a higher version, fresh dates and `rollback_of` set to the current version.

The [host inspection guide](host-inspections.md) explains the evidence behind each package result.

## Publisher workflow

Use calendar dates in `YYYY-MM-DD` for `support_end`. List each CVE once per notice. For the same package and advisory, provide either one `all` record or separate architecture records without overlap.

Review distribution notices on an isolated release machine. Map [Ubuntu USNs](https://documentation.ubuntu.com/security/security-updates/oval/), the [Debian tracker](https://security-team.debian.org/security_tracker.html), [Red Hat CSAF/VEX](https://access.redhat.com/security/data) or each derivative's own errata to the format below. Preserve issuer attribution, redistribution terms, architecture and maintenance branch. Do not reuse RHEL assessments on derivatives. No production feed or signing key ships in this checkout.

```json
{
  "schema": "wardfinch-security-v2",
  "version": 42,
  "issued_at": 1798675200,
  "expires_at": 1799280000,
  "rules": [{"rule_id": "log_oom", "severity": "high"}],
  "catalogs": [{
    "distro": "ubuntu", "release": "22.04",
    "lifecycle": [{
      "package": "example-library", "start": "1.0", "before": "2.0",
      "support_end": "2026-11-30"
    }],
    "notices": [{
      "advisory_id": "DEMO-001", "cves": [], "severity": "medium",
      "package": "example-library", "status": "affected", "fix": "2.0-2"
    }]
  }]
}
```

The example is fictional. Supply real review dates as UTC epoch seconds, a strictly increasing version and up to 90 days of validity. Each snapshot replaces the entire catalog. Publish all supported releases together. An optional `support_end` is an ISO date. A catalog names an exact distribution and release, for example `debian` / `12`, `ubuntu` / `22.04`, `rhel` / `9.4`, `rocky` or `almalinux`. Do not infer lifecycle from missing data.

Compare Debian and Ubuntu source packages using [Debian version ordering](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version). Use binary names and [RPM EVR ordering](https://rpm.org/docs/6.0.x/man/rpm-version.7) on RPM systems. Use `arch` for architecture-specific notices. Include vendor patch revisions and epochs. Use `review` where vendor origin or applicability cannot be established. Use `not_affected` for an explicit vendor decision and `affected` with an optional vendor fix otherwise. Unmatched packages and manually installed components have no implied safety verdict. A fixed package still needs runtime verification.

## Prepare notices and support windows

Only `wardfinch-security-v2` is accepted. Each `lifecycle` window includes `start` and excludes `before`. Windows for the same package cannot overlap. The last supported day is `support_end`. An end-of-support finding is independent of vulnerability status. Leave missing windows and vendor decisions unknown.

On an isolated publisher, optionally use frozen OS records from [Vunnel 0.69.0](https://pypi.org/project/vunnel/0.69.0/) and the public [CISA KEV](https://github.com/cisagov/kev-data) JSON. Vunnel requires Python 3.13 through 3.15. The preparation script reads files directly without installing Vunnel. Start with the example as `base.json`, set `notices` to `[]` where Vunnel supplies them, and omit `kev` and `vendor_sha256`. Issue the snapshot at or after the KEV `dateReleased`.

```sh
python -m scripts.prepare_security_updates --manifest base.json \
  --kev known_exploited_vulnerabilities.json \
  --vunnel ubuntu:22.04=/frozen/ubuntu/results.db --output for-review.json
```

Repeat `--vunnel` once per exact namespace. Use Debian or Ubuntu OS 1.1.0 envelopes or RHEL OS 1.1.2 envelopes. Supply a closed `results.db` without a WAL or journal, one JSON file or a directory containing only exported records. The vendor SHA-256 covers each ordered raw record prefixed by its eight-byte big-endian length. The KEV digest covers the original file. Each catalog accepts up to 140,000 notices. Review the release scope if it exceeds a limit. Never silently truncate.

Check sources, vendor exceptions, architectures and maintenance streams. Modules, ranges and conflicting fixes require review. KEV raises priority only for confirmed open exposures. Missing KEV remains unknown. Review `for-review.json` and save the approved full manifest as `reviewed.json`. See [security integrations](security-integrations.md) for maintenance costs.

## Sign the release

```sh
python -m scripts.build_security_updates --manifest reviewed.json \
  --private-key "$PUBLISHER_KEY_FILE" --output wardfinch-security.json
```

Use a mode-0600 Ed25519 private key. Output is created exclusively. The 32 MiB bundle limit applies to both delivery paths. Severity overrides are limited to registered checks. Omit any unsupported executable rules. Test on a staging Center before replacing the published file.
