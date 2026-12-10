# cfpub

Publish local HTTP services on fixed hostnames with a Cloudflare Tunnel

[简体中文](README.zh-CN.md)

By default, `cfpub` configures tunnel ingress and DNS, then runs `cloudflared` on your machine. It can also publish a Streamable HTTP MCP endpoint protected by Cloudflare Access service authentication.

## Table of Contents

- [Install](#install)
  - [Dependencies](#dependencies)
- [Usage](#usage)
  - [CLI](#cli)
  - [Cloudflare API token and visitor access](#cloudflare-api-token-and-visitor-access)
  - [Publish a Streamable HTTP MCP endpoint](#publish-a-streamable-http-mcp-endpoint)
- [Contributing](#contributing)
- [License](#license)

## Install

```sh
npm install -g @surfwei/cfpub
```

### Dependencies

- Node.js 22 or later.
- A hostname in a zone you manage in Cloudflare and a Cloudflare API token.
- [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/) on the machine running the tunnel connector. In the default mode, that is the machine running `cfpub`.

| System | Install `cloudflared` |
| --- | --- |
| Windows | Run `winget install --id Cloudflare.cloudflared --exact` in PowerShell, then open a new PowerShell window. Without WinGet, download the official `.exe`. |
| Linux | Add the [Cloudflare package repository](https://pkg.cloudflare.com/), then run `sudo apt install cloudflared` on Debian/Ubuntu or `sudo dnf install cloudflared` on Fedora/RHEL. Alternatively, download the binary for your architecture and make it executable with `chmod +x`. |
| macOS | Run `brew install cloudflared`. |

Run `cloudflared --version` to check that your shell can find it. To use a binary outside `PATH`, set `$env:CFPUB_CLOUDFLARED = 'C:\Tools\cloudflared.exe'` in PowerShell or `export CFPUB_CLOUDFLARED="$HOME/bin/cloudflared"` on Linux or macOS. Preflight and publishing use the same executable.

## Usage

### CLI

Start your HTTP service and replace `app.example.com` with a hostname you manage in Cloudflare:

```sh
cfpub check -H app.example.com -p 9010
cfpub -H app.example.com -p 9010
```

The default origin is `http://127.0.0.1:9010`; the published URL is `https://app.example.com`. Use `--origin` to specify a hostname or IPv4 address reachable by the connector, without a scheme or port.

`check` reads Cloudflare configuration without changing it, saving tokens, or starting the connector. It does not verify write permissions or public reachability. Pass `--access` to also check for a matching Access application and login policy.

Press `Ctrl+C` to stop the local connector. DNS and tunnel configuration remain in place. To run the connector yourself, use `--create-tunnel NAME` to create or reuse a named tunnel, or set `CF_TUNNEL_ID` to use an existing tunnel. Start `cloudflared` on a machine that can reach the origin. These two selectors are mutually exclusive.

Run `cfpub --help` for all options or `cfpub --version` for the installed version.

### Cloudflare API token and visitor access

- Use **Zone: Read** for automatic zone discovery, plus **DNS: Edit** and **Cloudflare Tunnel: Edit** to publish. Limit the token to the target account and zone. Set `CF_ACCOUNT_ID` and `CF_ZONE_ID` to select them explicitly.
- An interactive terminal can prompt for an API token; in scripts, supply it through `CF_API_TOKEN`. Use `--replace-token` to replace the locally saved token after successful configuration.
- For a first publish or migration, `cfpub` can prompt for visitor access when it has not detected MCP or been given a mode. In scripts, explicitly select `--access`, `--mcp`, or `--public` as appropriate. Do not use `--public` for admin interfaces; it does not remove existing Access protection.
- `--access` discovers an existing Cloudflare Access application and policy; it does not create them. It also requires **Access: Apps and Policies: Read** and **Access: Organizations, Identity Providers, and Groups: Read**. To supply the Access identity instead, use `--access-team NAME` and `--access-aud ID` together, without `--access`.
- Access origin verification (`--access`, the manual Access options, and `--mcp`) requires the default origin host `127.0.0.1` and a `cfpub`-managed tunnel.

### Publish a Streamable HTTP MCP endpoint

For BrowserOS neo or another Streamable HTTP MCP server, initialize Cloudflare Zero Trust first. Add the account-level permissions **Access: Apps and Policies: Edit**, **Access: Service Tokens: Edit**, and **Access: Organizations, Identity Providers, and Groups: Read**, plus the zone-level permission **Config Rules: Edit**.

```sh
cfpub -H browser.example.com -p 9010 --mcp
```

With the default managed tunnel and origin host, publishing without an explicit access mode probes the local `/mcp` endpoint and selects MCP mode if the handshake succeeds. In MCP mode, `cfpub` configures a dedicated Access Service Auth policy, provisions a one-year service token, enables tunnel origin verification, and disables Browser Integrity Check only for `/mcp` on that hostname. It does not take over other Access applications. Rerunning the command reuses configuration and credentials. If DNS still points to a deleted tunnel that Cloudflare confirms was locally managed by `cfpub`, rerunning recreates the tunnel and repairs DNS without recreating the Access credentials.

In your remote MCP client, select **Streamable HTTP** and enter `https://browser.example.com/mcp`. Read the required request headers from local storage; these commands need neither Cloudflare API access nor a running connector:

```sh
cfpub mcp
cfpub mcp-headers -H browser.example.com
```

`cfpub mcp` lists saved URLs, account IDs, and headers; `mcp-headers -H` shows the headers for one hostname. Set `CF_ACCOUNT_ID` if that hostname has credentials saved for multiple accounts. Copy both header values into your client's custom headers. The output contains a secret: do not share it, log it, or commit it. Use `initialize` and `tools/list` to verify the connection; requests without credentials cannot complete the handshake.

## Contributing

When reporting a problem or proposing a change, describe the command, expected behavior, and actual behavior. Redact tokens and MCP headers before sharing output. Run `node cli.js --help` to review the local CLI options without contacting Cloudflare.

## License

UNLICENSED
