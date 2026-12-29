# WardFinch quick start

[简体中文](../zh-CN/quick-start.md) · English

**Your first goal** is to inspect one authorized Linux host and determine whether its authentication evidence is current. Customers install Center. The service provider runs Cloud separately for licensing and managed AI.

Explore the [offline UI tour](../wardfinch-preview.html#en-US/brief) without starting a service. Open `docs/wardfinch-preview.html` in a browser from the local checkout. Switch languages, step through the screens or open the full-size images. The screenshots use simulated data.

## 1. Check prerequisites

Use Linux amd64, Docker Engine, Compose v2 with `up --wait`, OpenSSL, curl, tar and sha256sum. Confirm the package source and compare its checksum with the publisher's value through a trusted channel before running the executable. An embedded signature alone cannot establish publisher identity. Use unsigned builds only in isolated tests.

In Cloud → Releases, paste the 64-digit SHA-256 provided by the publisher through a separate trusted channel. The generated command checks the entire `.run` file before making it executable. For manual installation, run `sha256sum filename.run` and compare the complete value before continuing.

Set the actual version below. `verify --require-signed` checks the compressed payload before extraction, verifies the contents and rejects unsigned packages. `check` validates the environment and Compose configuration without writing installation settings or starting services.

```sh
version=1.2.3
bundle="./smartops-center-linux-amd64-$version.run"
chmod +x "$bundle"
"$bundle" verify --require-signed
```

## 2. Install Center

**New installation**　You can generate these commands under **Releases** in Cloud. Replace the example domain with the HTTPS API origin confirmed by your provider. Start with local access and activate after signing in. For an existing deployment go to step 4.

```sh
cloud_url=https://cloud.example.org
"$bundle" check --cloud-url "$cloud_url" --lang en-US
sudo "$bundle" install --cloud-url "$cloud_url" --lang en-US
sudo "$bundle" health --lang en-US
```

If an HTTPS reverse proxy is already in place, add `--public-url https://center.example.org` to both `check` and `install`, using the actual origin. Supply only a host and optional port. Leave out credentials, paths and license keys. The initial runtime stage remains `off`.

### Alternative for custom configuration

Use `--config` instead of the quick installation for custom listening ports, bind addresses or other settings. Choose one installation method.

Confirm your provider's Cloud endpoint and the local access URL. Extract a private copy of the configuration template.

```sh
umask 077
work="$(mktemp -d)"
"$bundle" extract --target "$work"
config="$work/smartops-center-$version/bundle.env"
chmod 600 "$config"
vi "$config"
```

Review `SMARTOPS_CLOUD_URL` and `SMARTOPS_PUBLIC_BASE_URL`. Use a managed HTTPS endpoint in production. Leave `generate-on-install` values in place. You can leave `SMARTOPS_LICENSE_KEY` empty and activate after signing in. Keep `SMARTOPS_AGENT_RUNTIME_MODE=off` and `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE=off` on a new installation.

```sh
"$bundle" check --config "$config" --lang en-US
sudo "$bundle" install --config "$config" --lang en-US
sudo "$bundle" health --lang en-US
```

### After either installation

On the installation host, open http://127.0.0.1:3000 or the address printed by the installer. Read `SMARTOPS_CENTER_ADMIN_USERNAME` and `SMARTOPS_CENTER_ADMIN_PASSWORD` privately in `/etc/smartops/center.env`. Keep credentials, license keys and settings private. Remove temporary configuration copies securely. Store encryption keys separately from database backups.

When creating a new configuration automatically, `--lang` also sets the language of future AI diagnoses. With `--config`, set `SMARTOPS_DIAGNOSIS_LOCALE=en-US` or `zh-CN` in the file. Upgrades keep existing settings. Check the negotiated language in **Settings**. Center retains the original protocol until Cloud confirms support by heartbeat. Switching console language leaves past conclusions and billing unchanged.

### Add a second factor to an account

Sign in once to create the account. Use the verified package for the installed service on a private interactive terminal. Turn off screen sharing and terminal recording. Use a trusted HTTPS endpoint for remote console access. Enroll Center and Cloud accounts separately. Existing accounts keep their sign-in method after an upgrade.

```sh
sudo "$bundle" mfa-enable --lang en-US
```

1. Enter the username and current password. Enter the setup key shown on the terminal into an authenticator app. Select a time-based entry with 6 digits, 30 seconds and SHA-1. Back up the setup key securely, separately from the password, database and service encryption key.
2. Confirm with the new code. This signs out existing sessions. Wait for the next code, submit your password in the console, then enter that code. Five failed attempts trigger a five-minute wait. Check the clocks on the server and phone.
3. To replace a device, run `sudo "$bundle" mfa-rotate` and confirm with the new and old authenticators. To remove the binding, run `sudo "$bundle" mfa-disable`. Both require the password and the existing authenticator. If a device is lost, restore the old authenticator from the offline setup key, then rotate it. A password reset keeps the second factor. Keep setup keys and codes out of commands, messages and tickets.

## 3. Complete the first inspection

1. Choose a language at sign-in or in the header. An administrator checks activation under **Settings → License**. Operators should contact their administrator if the license is inactive.
2. In **Assets**, add one authorized host, bind a least-privilege read-only credential and test the connection.
3. In **Inspections**, select that host and the Linux template `linux_basic_collect`. Set a schedule, enable it and run it once.
4. Check **Last manual inspection** in **Operations Brief**. Scheduled coverage updates only after the scheduled run. In **Security Center**, find the host and check for authentication records from the last 30 minutes. For missing, stale or undated evidence, check the job scope, log permissions and host clock. There is no need to generate suspicious sign-ins.
5. If an incident appears, open its investigation and review the timeline and gaps. Local rules and the brief work independently. The multi-agent sign-in investigation requires an approved rollout to `diagnosis` or `active`. Switching languages never grants permission to act.

For a sign-in investigation, select **Open investigation** in the brief. Check the timeline, then select **Download bilingual report**. Open the HTML offline to print or save as PDF. The console uses Shanghai time and the report uses UTC. If evidence changes, refresh and review it first.

If the brief flags a break between log batches, open **Security Center → Identity security → Check continuity**. Check host clocks, log rotation and inspection frequency. The template reads the last 1,000 lines. Shorten the interval on busy hosts and review the original logs for any past gaps. Rerun the inspection after replacing a host or changing its SSH port.

### Optional Linux file checks

Under **Security Center → Host baselines**, select an authorized host and choose **Add file inspection**. Check the scope of the separate `linux_file_integrity` job. Save it and run it from **Manage inspections**. It compares fingerprints for `/etc/hosts` and `/etc/ssh/sshd_config`. Existing basic inspections keep their scope.

A system administrator should verify the source and change record before confirming the first result. If access is missing, results are incomplete or evidence is over 24 hours old, check the permissions and job results before running it again. Later changes appear in the brief. **Restore previous** updates the comparison reference only. The host files stay untouched.

### Optional TCP listener checks

In **Security Center → Network listeners**, choose **Add inspection** next to an authorized Linux host with ss and awk. Confirm `linux_tcp_listeners` and run the saved job twice within 24 hours. The view compares counts by address scope. Check service changes and firewall policy if the wildcard count grows. This check cannot establish internet reachability. After a host or endpoint change, create a new assignment.

### Track a risk

Open an incident and expand **Risk tracking**. An administrator checks the evidence, selects the next state and confirms the reason. After remediation, select **Awaiting verification** and rerun the same inspection. Resolve Nginx and Caddy service or configuration issues only with a successful check. Set an expiry for accepted risks, false positives and temporary exceptions. Recording a review runs no remote commands.

## 4. Upgrade and recovery

Verify the new bundle and that your backups can be restored. Run `check` and `sudo "$bundle" upgrade` with the new package. Existing configuration takes precedence over `--config`. Run `health`, then check licensing, historical reports and schedules. Resolve any worker shutdown or backup failure before migrating. Check database compatibility before `rollback`, which switches the application version only. Use the current installer. It stops before interrupting services if the previous release targets another platform or lacks `authorization_contract: wardfinch-v1`. Review uncertain actions manually before retrying.

Schedule a maintenance window. The installer stops writers, creates a `.dump` under `backups/` in the installation directory and reads it back. Back up configuration and evidence files separately. Keep encryption keys apart from the database archive. Test recovery in an isolated empty database and check the schema, history and matching keys before restarting services. Keep keys out of support tickets.

Providers use `smartops-cloud-linux-amd64-<version>.run` and its own template, with the same preflight and install steps. The default console port is 3001. Administrator settings live in `/etc/smartops/cloud.env`. Create a customer and license before connecting Center. Keep upstream model credentials in Cloud.

For a source checkout, `sh scripts/install.sh --check --lang en-US` validates the combined environment without creating `.env` or installing services.
