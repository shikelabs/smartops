# Deploy Center and Cloud separately

[Home](../../README.md) · [Installation](installation.md) · [Acceptance checks](deployment.md)

## Network and ownership

| Location | Services | Exposure |
|---|---|---|
| Provider | Cloud API, web console and PostgreSQL | Publish a controlled HTTPS origin. Keep port 8001 private. Restrict administrative access. |
| Customer | Center API, web console, PostgreSQL, Redis, workers, scheduler, runtime and Guard | Permit approved local users to reach the console over HTTPS. Keep port 8000 and infrastructure services private. |
| Managed assets | Approved SSH endpoints | Allow Center to contact enrolled hosts under scoped credentials. Use a read-only account for the pilot. |

Default console ports are 3001 for Cloud and 3000 for Center. Bind them to a protected interface or loopback behind a reverse proxy. Restrict direct published ports at the host and network layers. Route `/api/` through the appropriate frontend. When using the Cloud model gateway, preserve streaming for `/v1/responses`.

## Provider checklist

1. Install the [Cloud bundle](installation.md) first. Verify the Cloud administrator can sign in. Enable MFA and secure cookies behind HTTPS.
2. Protect the Cloud database, encryption key, issuer private key and upstream model credentials. Keep separate encrypted backups. Publish the license verification key and independently verifiable fingerprint.
3. Create the customer and license. Deliver the activation code privately. Assign model routes only when licensed and needed.
4. Run `python -m scripts.check_release_readiness cloud --public-url https://cloud.example.org --lang en-US` inside the Cloud backend. Replace the example origin.

## Customer checklist

Set `SMARTOPS_CLOUD_URL` to the provider API origin and `SMARTOPS_PUBLIC_BASE_URL` to the Center console origin. Keep provider keys and issuer private keys off Center. Enroll host identities, confirm the trusted license key and check one heartbeat. Configure a different operator account for change requests. Notifications direct administrators to the signed-in console.

Use separate Compose projects and storage. Inspect [Cloud Compose](../../deploy/docker-compose/docker-compose.cloud.yaml) and [Center Compose](../../deploy/docker-compose/docker-compose.center.yaml) for the service definitions. Test loss of connectivity, license downgrade and restoration in isolation before enabling remote changes.
