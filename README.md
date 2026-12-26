<p align="center"><img src="assets/LOGO-BAR.png" alt="Weroxy TCP tunneling banner" width="880" /></p>

<h1 align="center">Weroxy</h1>

<p align="center"><strong>Expose private TCP services through a public server you control.</strong></p>

<p align="center">
  <a href="https://github.com/XLYing23333/Weroxy/releases/latest"><img src="https://img.shields.io/github/v/release/XLYing23333/Weroxy" alt="Latest Weroxy release" /></a>
  <img src="https://img.shields.io/badge/Go-00ADD8?logo=go&amp;logoColor=white" alt="Written in Go" />
  <img src="https://img.shields.io/badge/Docker-2496ED?logo=docker&amp;logoColor=white" alt="Docker server deployment" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue" alt="Apache License 2.0" /></a>
</p>

<p align="center">
  <strong>English</strong> · <a href="README-CN.md">简体中文</a> · <a href="#downloads">Downloads</a> · <a href="#quick-start">Quick start</a> · <a href="#documentation">Docs</a>
</p>

---

**WeroxyServer** listens on a public TCP port. **WeroxyClient** runs on a Linux machine inside your network and connects out to the server. A visitor can then connect to that public port to reach a service on the client machine or another host the client can reach. You configure the target in the server’s web interface.

The server includes the web interface and stores its configuration and traffic statistics in SQLite. Noise encrypts the Weroxy control connection and protects the handshake for each data connection. After the handshake, Weroxy forwards the application's bytes directly. SSH and HTTPS retain their encryption, and plain HTTP stays in cleartext. The management interface itself uses HTTP by default.

## Downloads

[v0.5.5 release](https://github.com/XLYing23333/Weroxy/releases/tag/v0.5.5) · [SHA256SUMS](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/SHA256SUMS)

For new installations, use the same release on both ends. WeroxyServer v0.5.5 works with WeroxyClient v0.5.4. The ban controls require only a server upgrade. Only the server requires Docker at runtime.

| Component | Linux platform | Download |
| --- | --- | --- |
| WeroxyServer | amd64, Docker image and management menu | [Server archive](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/weroxy-server_0.5.5_linux_amd64.release.tar.gz) |
| WeroxyClient | Debian / Ubuntu | [amd64 .deb](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/weroxy-client_0.5.5_amd64.deb) · [arm64 .deb](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/weroxy-client_0.5.5_arm64.deb) |
| WeroxyClient | RPM-based Linux | [x86_64 .rpm](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/weroxy-client-0.5.5-1.x86_64.rpm) · [aarch64 .rpm](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/weroxy-client-0.5.5-1.aarch64.rpm) |
| WeroxyClient | Arch Linux | [x86_64 pacman package](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5/weroxy-client-0.5.5-1-x86_64.pkg.tar.zst) |

## Quick Start

### 1. Set up the server

Use an amd64 Linux host with Docker Engine, the Docker Compose plugin, Python 3.10 or later, systemd, and `ss`. If UFW is installed, the manager requires an active UFW instance on a Debian-family host and adds rules for published ports. Without UFW, configure firewall access yourself.

For a fresh deployment, paste this block to download and verify the server package, then open the management menu.

```sh
(
  set -e
  release=https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5
  package=weroxy-server_0.5.5_linux_amd64.release.tar.gz
  download_dir=$(mktemp -d)
  trap 'rm -rf -- "$download_dir"' EXIT
  cd "$download_dir"
  wget "$release/$package" "$release/SHA256SUMS"
  awk -v file="$package" '$2 == file' SHA256SUMS | sha256sum -c -
  sudo mkdir -m 700 /opt/weroxy
  sudo tar -xzf "$package" -C /opt/weroxy
  sudo /opt/weroxy/manage
)
```

1. Select **Install**. Open the one-time setup URL from the terminal over a trusted management network and create the administrator account.
2. Sign in at `http://<server-host>:9415/`. In **Config**, add a Weroxy device and copy its key for the client.
3. Add a forward to that device. To reach an SSH service listening on the client machine, choose an available public port (the example uses `29000`) and set the target to `127.0.0.1` on port `22`. For SSH on another LAN host, use its address as seen from the client.

| Entry point | Default TCP port | Who connects |
| --- | --- | --- |
| Web management | `9415` | Administrator |
| Legacy (plain TCP) | `4900` | Legacy clients |
| Weroxy control | `29999` | WeroxyClient |
| Weroxy data pool | `29100–29199` | WeroxyClient |
| Public forward pool | `29000–29099` | Visitors |

Check both the host firewall and the cloud firewall for the ports each party needs. The default pools contain 100 forward ports and 100 data ports. Multiple sessions can share a data port.

### 2. Connect the client

On Debian or Ubuntu with systemd (amd64 or arm64), run this block in a terminal. It downloads and verifies the package, installs it and opens the menu. A fresh install leaves the service stopped with autostart disabled.

```sh
(
  set -e
  release=https://github.com/XLYing23333/Weroxy/releases/download/v0.5.5
  package="weroxy-client_0.5.5_$(dpkg --print-architecture).deb"
  download_dir=$(mktemp -d)
  trap 'rm -rf -- "$download_dir"' EXIT
  cd "$download_dir"
  wget "$release/$package" "$release/SHA256SUMS"
  awk -v file="$package" '$2 == file' SHA256SUMS | sha256sum -c -
  chmod 711 .
  chmod 644 "$package"
  sudo apt install "./$package"
  weroxy-client
)
```

For RPM and Arch packages, see the [client installation guide](WeroxyClient/deploy/INSTALL.md). Client `.tar.gz` files contain a Debian package and documentation. Install the enclosed `.deb` with APT.

In **profile**, enter the server host, control port (default `29999`), and device key. Save the profile and select **start/restart** to apply it to the background service. Open **status** to check whether the control connection is online. To start the service at boot, enable **autostart** in the client menu.

### 3. Verify the SSH forward

From a visitor machine, substitute the SSH account on the private host for `USER` and the public server address for `SERVER_HOST`. Use the public port you assigned in **Config**.

```sh
ssh -p 29000 USER@SERVER_HOST
```

Verify the SSH host key against the private host’s key. A successful login to that host confirms the forward works end to end. If the client is offline, run **doctor** in its menu to check the control port and device key. If the client is online but SSH times out, check the public port from the visitor network, the assigned data ports with **doctor**, and the target SSH service from the client machine.

## Upgrades and daily use

**Client** upgrades restart a running service and may interrupt SSH sessions. Arrange independent access first. Keep the previous package and securely back up `~/.config/weroxy_client/` and `/etc/weroxycli/`, including referenced key files.

For a configured service installed through a native package, select **Update** in the menu or use the commands below. Review the version and enter `y`. The updater downloads and verifies both packages from GitHub. If the service was active, it checks for control reconnection and attempts rollback on failure.

```sh
weroxy-client update
weroxy-client version
sudo weroxy-client status --json
```

To install v0.5.5 specifically, rerun the Debian / Ubuntu installation block above. An in-place APT upgrade preserves the service configuration and autostart setting. It restarts an active service and leaves a stopped service stopped. APT skips the connection check and automatic rollback. Press `q` to exit the menu. Use **start/restart** only when you intend to overwrite the service configuration with your personal profile.

**Server** updates interrupt connections. For an existing managed deployment, arrange independent access and stop the service with `sudo /opt/weroxy/manage stop`. Securely back up all of `deploy/data/` including keys, the deployment configuration and the old package. Archive any previous `.update-previous/` and `deploy/rollback-data/` outside the installation directory. Keep the existing container and its port mappings.

Run **Update** in the management menu or use the commands below to install the latest stable release. Confirm the version before proceeding. Check the published ports, device state and an actual forward afterwards. See the [Docker deployment guide](WeroxyServer/deploy/docker/README.md).

```sh
sudo /opt/weroxy/manage update
sudo /opt/weroxy/manage status
```

Migration 45 preserves device mappings and existing ban deadlines. Expired bans stay inactive. To roll back, restore the matching offline data snapshot with the previous version.

### Connection recovery

Every 10 seconds the client sends a control probe if none is outstanding. After 40 seconds without a matching PONG since SYNC or the last matching response, the client closes the control connection and reconnects with backoff. Healthy bound data streams can continue. With a TCP relay, ensure that both control and assigned data ports are reachable.

The client limits each data write to 60 seconds. After one side closes its write direction, the other can continue until it makes no progress for two minutes. These limits allow fully open connections to stay idle. Linux clients also request a 30-second `TCP_USER_TIMEOUT` on control and data sockets, covering only the immediate TCP peer. Packet loss can still interrupt traffic. Reconnect any broken SSH sessions.

## Web management

| Page | What you can do |
| --- | --- |
| **Dashboard** | Check which devices are online and inspect active sessions and traffic by device. |
| **Config** | Add devices, edit public ports and LAN targets, and restrict incoming connections by source network. Device and forward rules inherit global bans. |
| **Settings** | Choose shared or exclusive data ports for new forwards and check which ports the host publishes. Enabling Quick List makes device names and public ports visible at `/list` without signing in. |

### Source bans and login protection

**Manual bans default to permanent.** In **Settings → Ban**, change the default for future bans or add a global IP address or CIDR. In **Config**, select one or more visitors on a device or add a network in the device or forward policy. Choose 30 minutes, 1 hour, 24 hours, 7 days, 30 days, permanent, or a custom duration from 1 minute to 365 days. Enter an optional reason. A batch accepts up to 256 addresses and succeeds or fails as a whole.

- Rules apply to new visitor connections. If the range includes your management source IP, review the warning before confirming. Behind a reverse proxy, [configure trusted peers](WeroxyServer/deploy/docker/README.md) and overwrite `X-Forwarded-For` with a single verified client IP.
- Active rules show time remaining and local expiry time. Remove a ban at the scope where you created it. **Settings → Ban → Ban history** keeps the latest 4,096 events, including additions, removals and expirations. Search by IP, device, port or reason.
- **Extend limits for repeated login failures** is off by default. Only verified wrong passwords for the same administrator and IP count toward escalation. Reaching the threshold again within seven days after a limit expires multiplies the next limit by 2–10, up to two increases and 30 days total per limit. A successful login clears that pair’s counter. Counters live in memory. TCP connections, short sessions and forwarded SSH logins never count.

## Documentation

- [Docker deployment](WeroxyServer/deploy/docker/README.md)
- [Client installation and service management](WeroxyClient/deploy/INSTALL.md)
- [Installing Weroxy with an agent](INSTALL_AGENT.md)

## License

[Apache License 2.0](LICENSE). Inspired by [lanproxy](https://github.com/ffay/lanproxy).
