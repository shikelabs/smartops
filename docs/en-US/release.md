# Build and verify WardFinch releases

[Home](../../README.md) · [简体中文](../../deploy/release/README.md) · [Installers](installation.md) · [Upgrade](upgrade.md)

Use a controlled Linux amd64 builder with Docker, OpenSSL, Git, Python 3.11+, PyYAML and cryptography. The build can contact registries for base images and packages. Review dependency provenance, digests, notices and redistribution terms before release. The [architecture review](architecture-review.md) describes additional proposed checks.

## Verify the catalog

From the repository root run `python3 -m scripts.sign_catalog`. Verification covers the six shipped playbooks and three static rule files. Center implements the 11 template rules and 38 host inspection rules in Python.

Keep [host advisory updates](security-updates.md) separate. The OSV snapshot below checks the release itself. To evaluate packages on enrolled hosts, provision a separate trusted publisher key and signed distribution catalog on Center. Never ship the local test catalog to customers.

The branch contains a development publisher pin. Before production, provision an independent offline Ed25519 PKCS8 key outside the checkout with owner-only access. For initial production enrollment or an approved publisher change, run the following in a reviewed release checkout.

```sh
python3 -m scripts.sign_catalog --sign-with /secure/catalog.pem --replace-publisher
python3 -m scripts.sign_catalog
```

Review the new public pin and signatures and record the released revision. For subsequent content changes use `--sign-with` without replacing the pin. Verification alone cannot distinguish an approved production signer from a development pin. Keep this key separate from Cloud licensing and installer signing.

## Freeze the build inputs

Use `sh deploy/release/lock_backends.sh` with uv on the controlled builder only when updating dependencies. Review both lockfiles and base image digests. The Python 3.11 Linux amd64 images require hashes and binary wheels. Use Syft 1.58, OSV-Scanner 2.8 and Cosign 3.1 or a separately verified compatible release. Keep these tools on the builder.

Stage the [OSV offline databases](https://google.github.io/osv-scanner/usage/offline-mode/) in a new cache. Current images include Debian, Alpine, PyPI, Go and npm packages. Use the exact ecosystem name in `osv-scalibr/<ecosystem>/all.zip`. The builder stops on a database load error, including when another ecosystem has matches. Supply a version, observation time and expiry as Unix seconds. Run the following once.

```sh
export SMARTOPS_ADVISORY_CACHE=/secure/approved-osv
python -m scripts.release_inventory freeze "$SMARTOPS_ADVISORY_CACHE" "$SNAPSHOT_VERSION" "$AS_OF_EPOCH" "$EXPIRES_EPOCH"
```

Record the printed digest independently. Set `SMARTOPS_ADVISORY_SHA256` on the builder to the approved digest. Do not derive it again during the build. Missing, expired, withdrawn, extra or altered data stops packaging. Withdraw an approved digest in the release configuration before publishing a replacement.

## Build both bundles

Use a separate protected OpenSSL signing key compatible with SHA-256 signing. Set the release version to your approved value.

```sh
export SMARTOPS_BUNDLE_VERSION=1.2.3
export SMARTOPS_BUNDLE_GIT_COMMIT="$(git rev-parse HEAD)"
export SMARTOPS_RELEASE_SIGNING_KEY=/secure/release.pem
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

The builder checks image architecture and packages images, Compose, configuration, the management script, bilingual quick starts, a manifest, hashes, an SPDX image list, per-image CycloneDX inventories and offline advisory reports under `inventory/`. Review matches and uncovered components, including packages without a PURL. A missing match does not imply complete coverage. It signs the checksums and self-verifies each installer. Reserve unsigned bundles, fake archives and architecture-check bypasses for isolated tests.

## Release gate

Review `inventory/index.json` before signing the complete file. Compare `packages_reported` with `packages_checked`. Missing names, versions or ecosystem databases appear under `uncovered`. A `review` result indicates advisory matches. A `partial` result indicates gaps without a match. Review both counts on each image, record decisions and rerun after changes. Shared images can repeat the same advisory. File components without package identifiers require separate review. Package integrity checks alone cannot establish release readiness.

Have the release issuer sign the entire final installer with its separate Cosign key and supply the corresponding Sigstore bundle. Keep the [verifier and issuer key](https://docs.sigstore.dev/cosign/verifying/verify/) in an independently trusted location. Distribute the approved Sigstore trusted root separately for offline verification. Verify before executing any part of the download. The packaged public key alone cannot establish issuer identity. Signed installations require the same publisher for upgrades and rollback. Plan a separate trust migration before changing keys.

```sh
for platform in cloud center; do
  installer="./dist/smartops-$platform-linux-amd64-$SMARTOPS_BUNDLE_VERSION.run"
  sh deploy/release/verify_release.sh "$installer" /secure/cosign.pub "$installer.sigstore.json" /secure/trusted-root.json || exit 1
  sha256sum "$installer"
done
python -m pytest -q tests/test_release_bundles.py tests/test_release_supply_chain.py tests/test_repository_artifacts.py
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
```

Publish the complete installer digests through an independent trusted channel. Verify fresh installation, license migration, offline package availability, backup restoration and rollback in isolation. Keep production signing material and customer data outside build contexts.

## Rehearse the first inspection

Use the same checkout, Python dependencies including AsyncSSH, and a dedicated local Docker engine with the built images loaded. First verify both whole files as above. The rehearsal compares package templates with this checkout and checks local image IDs against each package. It cannot verify publisher identity.

```sh
lab="$(mktemp -d)" || exit 1
for service in cloud center; do
  "./dist/smartops-$service-linux-amd64-$SMARTOPS_BUNDLE_VERSION.run" extract --target "$lab" || exit 1
done
python tests/verify_first_inspection.py \
  --cloud "$lab/smartops-cloud-$SMARTOPS_BUNDLE_VERSION" \
  --center "$lab/smartops-center-$SMARTOPS_BUNDLE_VERSION"
```

The script creates two temporary Compose projects on internal networks with no host ports. It tests a temporary 100-host license, activation, heartbeat, pinned SSH to one synthetic Linux host, dashboard evidence and recovery after both backends restart. It removes its projects and volumes on exit. Remove the extracted copies after review. This timing excludes package verification, installation, TLS and user decisions. Time a first-time user separately as described in the [pilot review](architecture-review.md).
