# Upgrade and recover WardFinch

[Home](../../README.md) · [Installation](installation.md) · [Quick start](quick-start.md)

## Prepare a maintenance window

Verify both new installers against independent checksums, then run `verify --require-signed` and `check`. Preserve the prior installers, protected configuration, databases, raw evidence, SSH trust and service-specific encryption keys. Store issuer material separately on the provider side. Disable writes and account for pending, running and uncertain actions before stopping workers.

## Migrate Cloud first

Run the verified Cloud installer with `sudo "$bundle" upgrade --lang en-US` on the provider host. Check `health`, sign-in, MFA and the issuer key pair. Distribute only the independently verified public key.

Legacy activation codes and shared-key tokens cannot authorize the new release. An enrolled Cloud administrator can rotate the activation code in a private terminal on the provider host. Substitute the actual license ID and stop screen recording.

```sh
export SMARTOPS_CONFIG_DIR=/etc/smartops
docker compose --env-file /etc/smartops/cloud.env -f /opt/smartops/cloud/current/compose.yaml \
  exec cloud-backend python -m scripts.rotate_activation LICENSE_ID --lang en-US
```

The command asks for the license ID again, the configured administrator, password and fresh authenticator code. Store the new code immediately in an approved secret manager. The customer and license remain unchanged. Rotation invalidates the previous activation code. Existing signed tokens have their own lifetime and revocation checks.

## Upgrade each Center

1. Install the verified Cloud public key under `/etc/smartops/trust/`. Clear the retired `SMARTOPS_LICENSE_KEY` or replace it in the private environment file before upgrading. Preserve the machine fingerprint and encryption key.
2. On the customer host set `bundle` to the new Center installer. Run `sudo "$bundle" upgrade --lang en-US` and `sudo "$bundle" health --lang en-US`. The installer preserves existing configuration, backs up the database, reads the dump back and runs migrations.
3. If the activation setting is empty, sign in locally as administrator and activate using the replacement code. Check the new installation ID, heartbeat, licensed features and model assignments. Request fresh approvals for any outstanding changes.
4. Run [acceptance checks](deployment.md). Keep writes disabled until the read-only pilot passes.

The installer stops the older direct messaging gateway within the same Compose project. Stop separately deployed instances and revoke obsolete credentials at the provider. Existing encrypted settings and audit data remain in place. Test each [group alert](quick-start.md#group-alerts) with a synthetic message. Custom relay URLs are no longer accepted.

## Rollback

On backup, migration or health failure, investigate before resuming consumers. The current bundle's `rollback` command switches application releases and retains the database. The previous release must target the same service, declare `authorization_contract: wardfinch-v1` and support the current schema. Otherwise restore the matched application, configuration, secrets and pre-upgrade database from protected backups in isolation. Reconcile unknown actions against field evidence before resuming.

For a disposable local rehearsal run `python tests/verify_postgres_restore.py` with PostgreSQL 16 tools as a non-root user. This checks both schemas, backups, separate decryption keys, MFA and concurrent decisions.
