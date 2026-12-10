# cfpub

通过 Cloudflare Tunnel 将本地 HTTP 服务发布到固定域名。

[English](README.md)

默认配置隧道入口和 DNS，并在本机启动 `cloudflared`。也可以发布由 Cloudflare Access 服务认证保护的 Streamable HTTP MCP 端点。

## 目录

- [安装](#安装)
  - [依赖](#依赖)
- [使用](#使用)
  - [命令行（CLI）](#命令行cli)
  - [Cloudflare API 令牌与访客权限](#cloudflare-api-令牌与访客权限)
  - [发布 Streamable HTTP MCP 端点](#发布-streamable-http-mcp-端点)
- [贡献](#贡献)
- [许可证](#许可证)

## 安装

```sh
npm install -g @surfwei/cfpub
```

### 依赖

- Node.js 22 或更新版本。
- 你在 Cloudflare 管理的区域中的域名，以及 Cloudflare API 令牌。
- 运行隧道连接器的机器需要安装 [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/)。默认由运行 `cfpub` 的机器启动连接器。

| 系统 | 安装 `cloudflared` |
| --- | --- |
| Windows | 在 PowerShell 中运行 `winget install --id Cloudflare.cloudflared --exact`，安装后打开新的 PowerShell 窗口。没有 WinGet 时可下载官方 `.exe`。 |
| Linux | 按 [Cloudflare 软件源说明](https://pkg.cloudflare.com/) 添加软件源，再运行 `sudo apt install cloudflared`（Debian/Ubuntu）或 `sudo dnf install cloudflared`（Fedora/RHEL）。也可下载对应架构的二进制文件，用 `chmod +x` 添加执行权限。 |
| macOS | 运行 `brew install cloudflared`。 |

运行 `cloudflared --version` 确认当前终端能找到它。如果可执行文件不在 `PATH` 中，PowerShell 可用 `$env:CFPUB_CLOUDFLARED = 'C:\Tools\cloudflared.exe'` 指定路径，Linux/macOS 可用 `export CFPUB_CLOUDFLARED="$HOME/bin/cloudflared"`。自检和发布会使用同一个文件。

## 使用

### 命令行（CLI）

先启动 HTTP 服务，再将 `app.example.com` 换成你在 Cloudflare 管理的域名：

```sh
cfpub check -H app.example.com -p 9010
cfpub -H app.example.com -p 9010
```

默认源站是 `http://127.0.0.1:9010`，发布地址是 `https://app.example.com`。可用 `--origin` 指定连接器能访问的主机名或 IPv4 地址，不带协议和端口。

`check` 只读检查 Cloudflare 配置，不修改配置、不保存令牌、不启动连接器，也不验证写入权限或公网可达性。加上 `--access` 还会检查是否存在匹配的 Access 应用及允许登录的策略。

按 `Ctrl+C` 可停止本机连接器，DNS 和隧道配置会保留。如果要自行运行连接器，用 `--create-tunnel NAME` 创建或复用指定名称的隧道，或设置 `CF_TUNNEL_ID` 使用已有隧道，两者只能选一个。在能访问源站的机器上启动 `cloudflared`。

运行 `cfpub --help` 查看完整参数，或运行 `cfpub --version` 查看当前版本。

### Cloudflare API 令牌与访客权限

- 自动查找区域需要 **Zone: Read**；发布还需 **DNS: Edit** 和 **Cloudflare Tunnel: Edit**。权限只授予目标账号和区域。可用 `CF_ACCOUNT_ID` 和 `CF_ZONE_ID` 显式指定目标。
- 交互终端可以提示输入 API 令牌；脚本中通过 `CF_API_TOKEN` 提供令牌。用 `--replace-token` 可在配置成功后替换本机保存的令牌。
- 首次发布或迁移时，如果没有识别到 MCP，也未指定访问方式，交互终端可以询问访客权限。脚本中请按需明确指定 `--access`、`--mcp` 或 `--public`。管理界面不要用 `--public`；该选项不会移除已有的 Access 保护。
- `--access` 查找已有的 Cloudflare Access 应用和策略，不会创建它们；另需 **Access: Apps and Policies: Read** 和 **Access: Organizations, Identity Providers, and Groups: Read**。也可不用 `--access`，改为同时提供 `--access-team NAME` 和 `--access-aud ID` 来手动指定 Access 标识。
- Access 回源验证（`--access`、手动 Access 参数和 `--mcp`）要求使用默认源站主机 `127.0.0.1` 和 `cfpub` 自管隧道。

### 发布 Streamable HTTP MCP 端点

发布 BrowserOS neo 或其他 Streamable HTTP MCP 服务前，请先初始化 Cloudflare Zero Trust。为 API 令牌增加账号级权限 **Access: Apps and Policies: Edit**、**Access: Service Tokens: Edit**、**Access: Organizations, Identity Providers, and Groups: Read**，以及区域级权限 **Config Rules: Edit**。

```sh
cfpub -H browser.example.com -p 9010 --mcp
```

使用默认自管隧道和源站主机发布时，如果未指定访问方式，`cfpub` 会尝试与本机 `/mcp` 握手，成功后自动选择 MCP 模式。MCP 模式会配置专用的 Access Service Auth 策略，签发一年期服务令牌，开启隧道回源验证，并且只对该域名的 `/mcp` 关闭 Browser Integrity Check。它不会接管其他 Access 应用。重复运行会复用配置和凭据。如果 Cloudflare 确认 DNS 仍指向已删除的本机自管隧道，重跑命令会重建隧道并修复 DNS，无需重建 Access 凭据。

在远程 MCP 客户端选择 **Streamable HTTP**，填入 `https://browser.example.com/mcp`。以下命令从本机读取所需请求头，无需访问 Cloudflare，也无需运行连接器：

```sh
cfpub mcp
cfpub mcp-headers -H browser.example.com
```

`cfpub mcp` 列出已保存的地址、账号 ID 和请求头；`mcp-headers -H` 只显示指定域名的请求头。同一域名存有多个账号的凭据时，用 `CF_ACCOUNT_ID` 选择。把两个请求头的值填入客户端的自定义请求头。输出含密钥，不要分享、写入日志或提交到版本库。用 `initialize` 和 `tools/list` 验证连接；不带凭据的请求不能完成握手。

## 贡献

报告问题或提出改动时，请说明命令、预期行为和实际行为。分享输出前请遮盖令牌和 MCP 请求头。运行 `node cli.js --help` 可以查看本地命令行参数，不会访问 Cloudflare。

## 许可证

UNLICENSED
