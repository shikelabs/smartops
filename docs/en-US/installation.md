# Install WardFinch from a single file

[Home](../../README.md) · [Quick start](quick-start.md) · [Split deployment](split-deployment.md) · [Upgrade](upgrade.md)

Customers install Center. Providers install Cloud on a separate host. Use Linux amd64, Docker Engine 24+, Docker Compose v2 with `up --wait`, OpenSSL with Ed25519 support, curl, tar and sha256sum. Plan for persistent storage. Initial sizing guidance is 4 cores, 8 GB RAM and 80 GB free for Center, or 2 cores, 4 GB RAM and 30 GB free for Cloud. Measure log volume and retention before sizing production.

## Verify the download

Set the actual version and choose one service. Obtain the complete installer SHA-256 from the publisher through a separate trusted channel. Compare all digits **before running the file**. The embedded key alone cannot establish who supplied it.

```sh
service=center
version=1.2.3
bundle="./smartops-$service-linux-amd64-$version.run"
sha256sum "$bundle"
```

After the checksum matches, verify the signed contents.

```sh
chmod +x "$bundle"
"$bundle" verify --require-signed
```

## New Center installation

Get the Cloud HTTPS origin from your provider. Verify the license public key independently and place it at `/etc/smartops/trust/license-public.pem`. Register verified pilot host keys in `/etc/smartops/trust/known_hosts`. Keep the activation code private.

```sh
cloud_url=https://cloud.example.org
"$bundle" check --cloud-url "$cloud_url" --lang en-US
sudo "$bundle" install --cloud-url "$cloud_url" --lang en-US
sudo "$bundle" health --lang en-US
```

For a configured HTTPS proxy, add `--public-url https://center.example.org` to both preflight and installation. Open the local console on port 3000, sign in as administrator and activate. Follow [first inspection and readiness](quick-start.md). Keep writes disabled.

## Cloud or custom configuration

For Cloud, set `service=cloud` before verification. For custom Center ports or bindings use the same procedure with `service=center`. Choose this procedure in place of the quick installer.

```sh
umask 077
work="$(mktemp -d)"
"$bundle" extract --target "$work"
config="$work/smartops-$service-$version/bundle.env"
chmod 600 "$config"
vi "$config"
"$bundle" check --config "$config" --lang en-US
sudo "$bundle" install --config "$config" --lang en-US
sudo "$bundle" health --lang en-US
```

Keep generated values private. Review public origins, bind addresses and proxy settings. Cloud starts on port 3001. Protect `/etc/smartops/issuer/` and distribute only the verified public key. Remove temporary copies securely.

## Operations

Configuration lives at `/etc/smartops/<service>.env`. The application, current release and backups live under `/opt/smartops/<service>/`. Docker volumes hold application data. Use [the upgrade procedure](upgrade.md) for existing installations. The `uninstall` command stops services and retains data. The separate `--purge-data` option destroys volumes, application files, configuration and in-tree backups. Preserve external backups before decommissioning.
