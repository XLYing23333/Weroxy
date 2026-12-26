# Docker deployment

The server release contains a Docker image and the `manage` entry point. The host needs Python 3.10 or later, Docker Engine with Compose, systemd and `ss`. If UFW is present, it must be active on a Debian-family host. Otherwise manage firewall rules separately.

## Installation

Download the server archive and `SHA256SUMS` from the [v0.5.5 release](https://github.com/XLYing23333/Weroxy/releases/tag/v0.5.5). In the download directory, verify the archive, extract it, and open the management menu.

```sh
package=weroxy-server_0.5.5_linux_amd64.release.tar.gz
awk -v file="$package" '$2 == file' SHA256SUMS | sha256sum -c - &&
  sudo mkdir -m 700 /opt/weroxy &&
  sudo tar -xzf "$package" -C /opt/weroxy &&
  sudo /opt/weroxy/manage
```

Select **Install** for a fresh database. The menu checks the package, imports the image, and configures publication and firewall access. It displays an initialization URL for creating the administrator. Treat this URL as a credential; it expires when initialization succeeds. There are no default credentials. The normal management address is `http://<server-IP>:9415/`.

| Purpose | Default TCP port |
|---|---|
| Web and optional `/list` | 9415 |
| Weroxy control | 29999 |
| Legacy | 4900 |
| Forward pool | 29000–29099 |
| Data pool | 29100–29199 |

Each pool supports up to 1,024 candidate ports. The publication snapshot supports 2,051 bindings across both pools and the three fixed entries.

Occupied entry ports prevent startup; occupied pool ports are skipped. Check host and cloud firewall rules and verify external reachability. Control traffic and data binding use Noise; the subsequent business stream uses its own protocol. The management interface uses HTTP.

An external HTTPS reverse proxy can forward the management site to the published HTTP port. Preserve the browser-facing `Host` header, including any non-default port. Overwrite `X-Forwarded-Proto` with the public scheme and pass `Origin` and `Sec-Fetch-Site` through unchanged. For separate client connection and login budgets, write the comma-separated TCP peer IPs used exclusively by your proxies to `deploy/data/trusted-proxies` (inside the container, `/data/trusted-proxies`). Use a regular text file readable by the service. Configure each proxy to overwrite `X-Forwarded-For` with one verified client IP. A shared NAT gateway is unsuitable as a trusted peer. Restart WeroxyServer to apply. Management writes through HTTPS require `Sec-Fetch-Site: same-origin`. HTTP and HTTPS have separate sessions, and the HTTPS session cookie uses `Secure`.

## Management

In the terminal menu, use the arrow keys or j/k to move between available actions. An installed deployment opens on **Status**. Home and End move to the first and last available action. Press R to refresh the deployment state. During an update check, Esc or q returns to the menu.

Run `sudo /opt/weroxy/manage` for the interactive menu, or use a command:

```sh
sudo /opt/weroxy/manage status
sudo /opt/weroxy/manage start
sudo /opt/weroxy/manage stop
sudo /opt/weroxy/manage restart
sudo /opt/weroxy/manage update
sudo /opt/weroxy/manage reset-password --username YOUR_USERNAME
sudo /opt/weroxy/manage uninstall
```

Uninstall removes the deployment's containers and tasks while retaining data. Password reset preserves the username; passwords must be at least six bytes.

## Backup and recovery

Stop the service and securely back up the complete `deploy/data` directory and deployment configuration before upgrading. The data directory includes encryption material needed to recover device credentials; a SQLite-only backup is insufficient. Keep a verified package available for recovery. The deployment manager also provides offline backup, upgrade, and rollback operations.

For an existing installation, keep the stopped container. Archive prior `.update-previous/` and `deploy/rollback-data/` directories outside the installation before running `sudo /opt/weroxy/manage update`. The manager verifies the latest stable package, snapshots the offline data, preserves published ports and checks the running version. Reopen the menu after the update. If recovery is needed, pair the previous package with its own data snapshot.

Migration 45 keeps existing deadlines and adds source, reason and a history of up to 4,096 events. Web bans with no specified duration use the configured default, initially permanent. An explicit `permanent: true` overrides a timed default. For timed bans use `ttl_sec` from 60 to 31,536,000. Expired rules remain inactive.

Database migration 43 retains the 65,536 most recently seen visitor identities across the server. Each identity consists of a protocol, device ID, and source IP. Upgrading a larger database removes older visitor details and their checkpoints. Device, forward, and server traffic totals are stored independently.
