# Build and verify WardFinch releases

[Home](../../README.md) · [Installers](installation.md) · [Upgrade](upgrade.md)

Use a controlled Linux amd64 builder with Docker, OpenSSL, Git, Python 3.11+, PyYAML and cryptography. The build can contact registries for base images and packages. Review dependency provenance, digests, notices and redistribution terms before release. The [architecture review](architecture-review.md) describes additional proposed checks.

## Verify the catalog

From the repository root run `python3 -m scripts.sign_catalog`. Verification covers the six shipped playbooks and three static rule files. The 11 built-in runtime rules have a separate Python implementation.

The branch contains a development publisher pin. Before production, provision an independent offline Ed25519 PKCS8 key outside the checkout with owner-only access. For initial production enrollment or an approved publisher change, run the following in a reviewed release checkout.

```sh
python3 -m scripts.sign_catalog --sign-with /secure/catalog.pem --replace-publisher
python3 -m scripts.sign_catalog
```

Review the new public pin and signatures and record the released revision. For subsequent content changes use `--sign-with` without replacing the pin. Verification alone cannot distinguish an approved production signer from a development pin. Keep this key separate from Cloud licensing and installer signing.

## Build both bundles

Use a separate protected OpenSSL signing key compatible with SHA-256 signing. Set the release version to your approved value.

```sh
export SMARTOPS_BUNDLE_VERSION=1.2.3
export SMARTOPS_BUNDLE_GIT_COMMIT="$(git rev-parse HEAD)"
export SMARTOPS_RELEASE_SIGNING_KEY=/secure/release.pem
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

The builder checks image architecture and packages images, Compose, configuration, the management script, bilingual quick starts, a manifest, hashes and a basic SPDX inventory. It signs the checksums and self-verifies each installer. Reserve unsigned bundles, fake archives and architecture-check bypasses for isolated tests.

## Release gate

```sh
for platform in cloud center; do
  installer="./dist/smartops-$platform-linux-amd64-$SMARTOPS_BUNDLE_VERSION.run"
  "$installer" verify --require-signed || exit 1
  sha256sum "$installer"
done
python -m pytest -q tests/test_release_bundles.py tests/test_repository_artifacts.py
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
```

Publish the complete installer digests through an independent trusted channel. Verify fresh installation, license migration, offline package availability, backup restoration and rollback in isolation. Keep production signing material and customer data outside build contexts.
