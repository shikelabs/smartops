# Deployment acceptance and source installations

[Home](../../README.md) · [Installer](installation.md) · [Upgrade and recovery](upgrade.md)

## Production acceptance

Use the [split deployment](split-deployment.md) for customers. Keep the remote write switch off. Record the release digest, time, service, result and any evidence gaps without copying credentials.

1. Confirm database migrations, API health, HTTPS certificates, sign-in, administrator MFA and secure cookies. Run [pilot readiness](quick-start.md). Verify both consoles and one operator session.
2. Confirm the signed installation and heartbeat under **Settings**. Check that the Center container has the verification key only. Verify the configured SSH host identity against an independent inventory.
3. Add one authorized host. Run a manual inspection, then enable a recurring job in its intended time zone. Check the next scheduled time and run history. A manual run does not prove automatic coverage. Investigate unreadable sources, missing timestamps or overdue jobs.
4. Verify the scheduler and consumers for `default`, `agent-runtime` and `agent-actions`. Confirm that diagnosis can report a missing fact without creating a write request. Repeat a delivery in an isolated test environment and verify one result.
5. Check notification destinations and report languages with synthetic data. Approval links should open the authenticated console. Test Cloud unavailability with a local evidence view. Review disclosure limits in [AI credential security](ai-credential-security.md).
6. Rehearse [recovery](upgrade.md). Only then consider one isolated registered action, with one independent decision and a fresh check of the expected state.

## Center worker sizing

Each of `center-worker`, `center-agent-runtime` and `center-agent-actions` starts one Dramatiq worker process with two task threads. Each consumes only its own queue. The first service shares `default` between collection and reminders. These limits also apply after upgrade. Check the queue wait for both tasks during overlapping jobs.

Start the 100-host pilot with `SMARTOPS_COLLECTION_CONCURRENCY=1`. The setting limits concurrent host reads **per run**. Two simultaneous inspections can use twice the configured width. Each process limits concurrent SSH handshakes to eight. Before adding readers or replicas, measure database connections, memory and the [24-window acceptance report](quick-start.md).

## Combined source checkout

The combined Compose project supports development and compatibility testing. It holds both services' data and keys on one host. Keep it isolated from customer infrastructure.

```sh
sh scripts/install.sh --check --lang en-US
```

Preflight checks the Compose file and available configuration without launching services. For a new source build, create a private `deploy/docker-compose/.env` from the example, select `SMARTOPS_INSTALL_MODE=source` and review local endpoints. Keep generated values and `SMARTOPS_CONFIG_DIR` outside version control. The default checkout trust directory is `deploy/docker-compose/.wardfinch/`.

Run `sh scripts/install.sh --lang en-US` only in the prepared environment. It provisions missing configuration, starts data services, applies migrations, starts the stack and checks health. Review unexpected stops before restarting workers. The historical online tar archive is a compatibility format. Use [signed Linux installers](release.md) for new deliveries.
