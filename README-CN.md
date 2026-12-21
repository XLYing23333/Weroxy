<p align="center"><img src="assets/LOGO-BAR.png" alt="Weroxy TCP 内网穿透项目横幅" width="880" /></p>

<h1 align="center">Weroxy</h1>

<p align="center"><strong>通过自己管理的公网服务器访问内网 TCP 服务。</strong></p>

<p align="center">
  <a href="https://github.com/XLYing23333/Weroxy/releases/latest"><img src="https://img.shields.io/github/v/release/XLYing23333/Weroxy" alt="Weroxy 最新正式版本" /></a>
  <img src="https://img.shields.io/badge/Go-00ADD8?logo=go&amp;logoColor=white" alt="使用 Go 开发" />
  <img src="https://img.shields.io/badge/Docker-2496ED?logo=docker&amp;logoColor=white" alt="服务端通过 Docker 部署" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue" alt="Apache 2.0 许可证" /></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="#下载">下载</a> · <a href="#快速开始">快速开始</a> · <a href="#文档">文档</a>
</p>

---

**WeroxyServer** 在公网主机上监听 TCP 端口，**WeroxyClient** 从内网 Linux 主机主动连接服务端。访客连接公网端口，就能访问客户端本机或客户端可达的其他内网主机上的服务。转发目标在服务端的 Web 管理界面配置。

服务端内置 Web 管理界面，配置和流量统计保存在 SQLite 中。Noise 加密 Weroxy 控制连接，并保护每条数据连接的握手。握手完成后，Weroxy 直接转发应用字节流。SSH、HTTPS 保留自身的加密，普通 HTTP 仍为明文。Web 管理界面默认使用 HTTP。

## 下载

[v0.5.4 发布页](https://github.com/XLYing23333/Weroxy/releases/tag/v0.5.4) · [SHA256SUMS 校验清单](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/SHA256SUMS)

新部署建议选用同一版本。使用 v0.5.2 服务端时，可单独升级到 v0.5.4 客户端。运行时只有服务端需要 Docker。

| 组件 | Linux 平台 | 下载 |
| --- | --- | --- |
| WeroxyServer | amd64，含 Docker 镜像和管理菜单 | [服务端压缩包](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/weroxy-server_0.5.4_linux_amd64.release.tar.gz) |
| WeroxyClient | Debian / Ubuntu | [amd64 .deb](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/weroxy-client_0.5.4_amd64.deb) · [arm64 .deb](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/weroxy-client_0.5.4_arm64.deb) |
| WeroxyClient | RPM 系 Linux | [x86_64 .rpm](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/weroxy-client-0.5.4-1.x86_64.rpm) · [aarch64 .rpm](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/weroxy-client-0.5.4-1.aarch64.rpm) |
| WeroxyClient | Arch Linux | [x86_64 pacman 包](https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4/weroxy-client-0.5.4-1-x86_64.pkg.tar.zst) |

## 快速开始

### 1. 部署服务端

准备 amd64 Linux 主机，以及 Docker Engine、Docker Compose 插件、Python 3.10 或更高版本、systemd 和 `ss`。如果已安装 UFW，管理脚本要求使用 Debian 系系统且 UFW 已启用，并会为发布端口添加规则。未安装 UFW 时需自行配置防火墙。

首次部署时，复制运行以下命令，下载并校验服务端包，解压后打开管理菜单。

```sh
(
  set -e
  release=https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4
  package=weroxy-server_0.5.4_linux_amd64.release.tar.gz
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

1. 选择 **Install**，通过可信管理网络打开终端显示的一次性地址，创建管理员账户。
2. 登录 `http://<server-host>:9415/`，在 **配置** 中添加 Weroxy 设备，复制设备密钥供客户端使用。
3. 为该设备添加一条转发。若 SSH 服务运行在客户端本机，选择一个可用的公网端口（示例使用 `29000`），目标主机填 `127.0.0.1`，目标端口填 `22`。若 SSH 服务在另一台内网主机上，目标主机应填客户端能访问的那台主机的地址。

| 入口 | 默认 TCP 端口 | 使用者 |
| --- | --- | --- |
| Web 管理 | `9415` | 管理员 |
| Legacy（明文 TCP） | `4900` | Legacy 客户端 |
| Weroxy 控制 | `29999` | WeroxyClient |
| Weroxy 数据端口池 | `29100–29199` | WeroxyClient |
| 公网转发端口池 | `29000–29099` | 访客 |

按上表中的连接来源核对宿主机防火墙和云安全组。默认池包含 100 个转发端口和 100 个数据端口，多条会话可以共用一个数据端口。

### 2. 连接客户端

在使用 systemd 的 Debian 或 Ubuntu（amd64 或 arm64）终端运行以下命令，下载、校验、安装对应架构的包并打开菜单。首次安装后服务保持停止，默认不开机自启。

```sh
(
  set -e
  release=https://github.com/XLYing23333/Weroxy/releases/download/v0.5.4
  package="weroxy-client_0.5.4_$(dpkg --print-architecture).deb"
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

RPM 和 Arch 安装步骤见[客户端安装指南](WeroxyClient/deploy/INSTALL.md)。客户端 `.tar.gz` 包含 Debian 安装包和文档，解压后仍需通过 APT 安装其中的 `.deb`。

在 **profile** 中填写服务端地址、控制端口（默认 `29999`）和设备密钥。保存后选择 **start/restart**，让后台服务加载配置，再打开 **status** 查看控制连接是否在线。需要开机自启时，在客户端菜单中启用 **autostart**。

### 3. 验证 SSH 转发

在访客机器上运行以下命令。将 `USER` 换成内网目标主机上的 SSH 用户名，`SERVER_HOST` 换成服务端公网地址，端口使用 **配置** 中分配的公网端口。

```sh
ssh -p 29000 USER@SERVER_HOST
```

核对 SSH 主机密钥是否与内网目标主机一致。成功登录该主机，即可确认整条转发生效。如果客户端离线，在客户端菜单中运行 **doctor** 检查控制端口和设备密钥。如果客户端在线但 SSH 连接超时，从访客网络检查公网端口，用 **doctor** 检查已分配的数据端口，再从客户端主机检查目标 SSH 服务。

## 升级与日常使用

**客户端**　升级会重启正在运行的服务，可能中断当前 SSH 会话。先准备独立的管理通道，保留旧包，并安全备份 `~/.config/weroxy_client/` 和 `/etc/weroxycli/`，包括引用的密钥文件。

已通过原生包安装并配置服务的用户可在菜单选择 **Update**，或运行以下命令。确认版本并输入 `y` 后，更新器从 GitHub 下载并校验新旧包。如果原服务正在运行，更新器会检查控制连接能否恢复，失败时尝试回滚。

```sh
weroxy-client update
weroxy-client version
sudo weroxy-client status --json
```

要固定安装 v0.5.4，可重新运行上方的 Debian / Ubuntu 安装命令。直接通过 APT 升级会保留服务配置和开机自启设置，正在运行的服务会重启，已停止的服务保持停止。APT 路径不做连接检查或自动回滚。菜单打开后按 `q` 退出即可。只有需要把个人配置同步到服务时才选择 **start/restart**，该操作会覆盖服务使用的配置。

**服务端**　先停服并备份整个 `deploy/data/` 和部署配置，再运行 `sudo /opt/weroxy/manage` 选择 **Update**。不要用首次安装命令覆盖已有目录。详见 [Docker 部署指南](WeroxyServer/deploy/docker/README.md)。

### 连接恢复

客户端每 10 秒检查一次是否需要发送控制探测。自 SYNC 或上次收到匹配的 PONG 起 40 秒内未收到新的匹配响应，客户端会关闭控制连接并退避重连。已绑定的健康数据流可以继续传输。通过 TCP 中继时，需确保控制端口和分配的数据端口均可达。

客户端对单次业务写入设置 60 秒超时。单向关闭后，另一方向可继续传输，连续 2 分钟无进展才触发半关闭空闲超时。双向都未关闭的空闲连接不受这两个计时器限制。Linux 客户端还会尝试为控制和数据套接字设置 30 秒的 `TCP_USER_TIMEOUT`，作用范围仅到直接 TCP 对端。链路丢包仍会影响业务，断开的 SSH 会话需重新连接。

## Web 管理

| 页面 | 用途 |
| --- | --- |
| **总览** | 查看在线设备、活跃会话和各设备的流量。 |
| **配置** | 添加设备，编辑公网端口和内网目标，按来源网段限制访问。设备和转发都受全局封禁约束。 |
| **设置** | 为新转发选择共享或独占数据端口，查看宿主机的端口发布情况。开启 Quick List 后，访客无需登录即可在 `/list` 查看设备名称和公网端口。 |

## 文档

- [Docker 部署指南](WeroxyServer/deploy/docker/README.md)
- [客户端安装与服务管理](WeroxyClient/deploy/INSTALL.md)
- [使用 Agent 安装 Weroxy](INSTALL_AGENT.md)

## 许可证

[Apache License 2.0](LICENSE)。项目受 [lanproxy](https://github.com/ffay/lanproxy) 启发。
