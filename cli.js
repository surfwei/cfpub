#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { isDeepStrictEqual, parseArgs } from "node:util";
import manifest from "./package.json" with { type: "json" };

/**
 * 本次命令共享的认证状态，交互换令牌时就地更新。
 * @typedef {object} AuthState
 * @property {string|false|undefined} token API 令牌；初始化时可能尚未取得。
 * @property {boolean} fromEnv 原令牌是否来自 CF_API_TOKEN。
 * @property {boolean} access 令牌表单是否预填 Access 读取权限。
 * @property {boolean} [mcp] 令牌需要 MCP 管理权限。
 * @property {boolean} [tokenFormShown] 本次运行是否已经引导过令牌表单。
 * @property {boolean|undefined} interactive 能否交互输入或更换令牌。
 * @property {boolean} remember 发布成功后是否保存新令牌。
 */

/**
 * Cloudflare 接口响应，仅列出 CLI 使用的字段。
 * @template T
 * @typedef {object} CloudflareResponse
 * @property {boolean} success API 是否接受请求。
 * @property {T} result 当前端点的返回值。
 * @property {{code: number, message?: string, error?: string}[]} [errors] API 错误编号及说明。
 * @property {{total_pages?: number}} [result_info] 列表分页元数据。
 */

/**
 * 公网域名对应的资源范围。
 * @typedef {object} ZoneScope
 * @property {string} zone Cloudflare 区域 ID。
 * @property {string} account Cloudflare 账号 ID。
 */

/**
 * 区域接口返回的标识字段。
 * @typedef {object} ZoneRecord
 * @property {string} id 区域 ID。
 * @property {{id: string}} account 区域所属账号。
 */

/**
 * Access 应用接口返回的匹配字段。
 * @typedef {object} AccessApp
 * @property {string} id 应用 ID，用于查询策略。
 * @property {string} type 应用类型；仅接受 self_hosted。
 * @property {string} [domain] 未提供 destinations 时用于匹配的域名。
 * @property {string} [aud] Access 应用的 AUD。
 * @property {{type: string, uri: string}[]} [destinations] 应用覆盖的地址及其类型。
 */

/**
 * 通过手动参数或应用发现获得的 Access 标识。
 * @typedef {object} AccessIdentity
 * @property {string} team 不含 cloudflareaccess.com 后缀的团队名。
 * @property {string} aud 应用的十六进制 AUD。
 */

/**
 * 访客访问方式及可用的手动配置。
 * @typedef {object} AccessOptions
 * @property {'access'|'manual'|'public'|'mcp'} [mode] 访客访问方式；未指定时按需询问。
 * @property {boolean} supported 当前回源和连接模式是否支持配置 Access。
 * @property {AccessIdentity} [manual] 手动模式指定的团队和 AUD。
 */

/**
 * 远程入口已有的 Access 验证配置，字段可能不齐全。
 * @typedef {object} OriginAccess
 * @property {boolean} [required] 是否要求有效的 Access 令牌。
 * @property {string} [teamName] 签发令牌的团队。
 * @property {string[]} [audTag] 允许的应用 AUD。
 */

/**
 * 隧道入口的回源请求配置。
 * @typedef {object} OriginRequest
 * @property {string} [httpHostHeader] 发送给源站的 Host 请求头。
 * @property {OriginAccess} [access] Access 回源验证规则。
 */

/**
 * 启用 Access 时写入的完整回源配置。
 * @typedef {object} ProtectedOriginRequest
 * @property {string} httpHostHeader 指向本机端口的 Host 请求头。
 * @property {{required: true, teamName: string, audTag: [string]}} access 要求验证指定团队的单个应用 AUD。
 */

/**
 * Cloudflare Tunnel 的一条入口规则。
 * @typedef {object} IngressRule
 * @property {string} [hostname] 匹配的公网域名；兜底规则不设置。
 * @property {string} [path] 可选的路径匹配条件。
 * @property {string} service 回源 URL 或 http_status 等内置服务。
 * @property {OriginRequest} [originRequest] 可选的回源请求设置。
 */

/**
 * CLI 读写的远程隧道配置；其他字段在更新时原样保留。
 * @typedef {object} TunnelConfig
 * @property {IngressRule[]} [ingress] 按匹配优先级排列的入口规则。
 */

/**
 * 隧道接口返回的标识和管理状态。
 * @typedef {object} TunnelRecord
 * @property {string} id 隧道 UUID。
 * @property {string} name 隧道名称。
 * @property {string} config_src 配置来源；cloudflare 表示由 Cloudflare 管理。
 * @property {string|null} [deleted_at] 删除时间；未删除时为空。
 */

/**
 * 本次选择的目标隧道；尚未创建时可能只有名称。
 * @typedef {object} TunnelSelection
 * @property {string} [id] 复用的隧道 UUID。
 * @property {string} [name] 查找或创建使用的隧道名称。
 */

/**
 * Cloudflare DNS 记录中与复用和迁移有关的字段。
 * @typedef {object} DnsRecord
 * @property {string} id 记录 ID。
 * @property {string} type 记录类型，例如 CNAME、A 或 AAAA。
 * @property {string} content 记录当前指向的目标。
 * @property {boolean} [proxied] 是否启用了 Cloudflare 代理。
 */

/**
 * 发布前的 DNS 检查结果。
 * @typedef {object} DnsPlan
 * @property {DnsRecord|undefined} record 现有地址记录。
 * @property {string|undefined} tunnel 已识别的目标隧道 ID。
 * @property {string|undefined} moveFrom 需要更新的原 CNAME 目标。
 * @property {boolean} repairDeleted 当前 CNAME 可自动修复，因为它指向本机已删除的自管隧道。
 */

/**
 * 命令行解析结果；所有选项均未必提供，origin 除外。
 * @typedef {object} CliValues
 * @property {string} [hostname] 公网域名。
 * @property {string} [port] 尚未转为数字的端口。
 * @property {string} origin 源站主机，默认 127.0.0.1。
 * @property {string} [create-tunnel] 显式隧道名称。
 * @property {boolean} [replace-token] 是否更换本机令牌。
 * @property {boolean} [access] 是否自动发现 Access 应用。
 * @property {string} [access-team] 手动指定的 Access 团队名。
 * @property {string} [access-aud] 手动指定的应用 AUD。
 * @property {boolean} [public] 是否确认公开访问。
 * @property {boolean} [mcp] 自动配置受服务令牌保护的 /mcp。
 * @property {boolean} [help] 是否显示帮助。
 * @property {boolean} [version] 是否显示版本。
 */

/**
 * 可通过环境变量显式指定的资源 ID。
 * @typedef {object} CloudflareIds
 * @property {string} [CF_ACCOUNT_ID] 账号 ID。
 * @property {string} [CF_ZONE_ID] 区域 ID。
 * @property {string} [CF_TUNNEL_ID] 隧道 UUID。
 */

/**
 * 区分权限组键及其预填级别。
 * @typedef {{key: string, type: 'read'|'edit'}} TokenPermission
 */

/**
 * 环境变量校验项：名称、当前值、格式。
 * @typedef {[string, string|undefined, RegExp]} IdCheck
 */

/** @type {string} 命令行帮助文字。 */
const help = `用法：cfpub -H 域名 -p 端口 [--origin 源站主机] [--create-tunnel 隧道名]
      cfpub check -H 域名 -p 端口 [--access]
      cfpub mcp
      cfpub mcp-headers -H 域名

通过 Cloudflare Tunnel 发布 HTTP 服务。
mcp 列出本机所有已保存的 MCP 地址和请求头（含密钥）。
mcp-headers 从本机读取并输出 MCP 请求头（含密钥）；同域名有多个账号时设置 CF_ACCOUNT_ID。

  -H, --hostname          公网域名，例如 api.example.com
  -p, --port              源站 HTTP 端口（1–65535）
      --origin            cloudflared 能访问的主机（默认 127.0.0.1）
      --create-tunnel NAME  创建或复用指定名称的隧道
      --replace-token      发布配置成功后替换本地 API 令牌
      --access             查找此域名已有的 Access 应用
      --access-team NAME   Access 团队名，不带 .cloudflareaccess.com
      --access-aud ID      Access 应用的 AUD，须与 --access-team 一起用
      --public             明确允许首次或迁移时公开访问（不移除已有 Access）
      --mcp                发布 /mcp，自动配置 Access 服务令牌和精确的 BIC 例外
  -h, --help              显示帮助
  -v, --version           显示版本

交互终端会引导补齐发布条件。脚本中首次发布请明确指定 --access、--public 或 --mcp。
cfpub check 只检查本机和 Cloudflare 配置，不修改 DNS、不保存令牌、不启动隧道。
令牌权限：Zone Read（自动查找区域）、DNS Edit、Cloudflare Tunnel Edit。
--access 还需要 Access: Apps and Policies Read 和
Access: Organizations, Identity Providers, and Groups Read。
默认自管发布也会在首次输入或更换令牌时预填这两项读取权限，方便后续选择 Access。
--mcp 需要已初始化的 Zero Trust 组织，还需 Access: Apps and Policies Write、
Access: Service Tokens Write、Access: Organizations, Identity Providers, and Groups Read
以及区域的 Config Rules: Edit。凭据保存在本机，不写入终端日志。
可用环境变量指定目标：CF_ACCOUNT_ID、CF_ZONE_ID、CF_TUNNEL_ID。
默认在本机启动 cloudflared。按 Ctrl+C 停止连接器，不会删除 DNS 记录。
若 cloudflared 不在 PATH，可用 CFPUB_CLOUDFLARED 指定可执行文件路径。
只有确认域名指向另一条隧道时，才提示输入 move；无法核实时保留现有 DNS。
Cloudflare 确认目标是本机已删除的自管隧道时，自动修复该域名的 DNS。
用 --create-tunnel 或 CF_TUNNEL_ID 指定隧道时，由你运行连接器。`;
/** @type {{permission: string}} 隧道操作所需的权限提示。 */
const tunnelAccess = { permission: "Cloudflare Tunnel Edit" };
/** @type {{permission: string}} DNS 操作所需的权限提示。 */
const dnsAccess = { permission: "DNS Edit" };
/** @type {string} 单个 DNS 标签的正则片段。 */
const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
/** @type {RegExp} Access 团队名格式。 */
const teamPattern = new RegExp(`^${label}$`);
/** @type {RegExp} Access 应用 AUD 格式。 */
const audPattern = /^[a-f0-9]{64}$/i;
/** @type {RegExp} 完整公网域名格式。 */
const hostPattern = new RegExp(`^${label}(?:\\.${label})+$`, "i");
/** @type {RegExp} 不含协议和端口的源站主机格式。 */
const originPattern = new RegExp(`^${label}(?:\\.${label})*$`, "i");
/** @type {RegExp} Cloudflare 账号和区域 ID 格式。 */
const idPattern = /^[a-f0-9]{32}$/i;
/** @type {RegExp} 隧道 UUID 格式。 */
const uuidPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
/** @type {string} 本机配置目录，优先遵循 XDG_CONFIG_HOME。 */
const configDir = join(
  process.env.XDG_CONFIG_HOME || join(homedir(), ".config"),
  "cfpub",
);
/** @type {string} 本机 API 令牌文件路径。 */
const tokenFile = join(configDir, "api-token");
/** @type {string|undefined} 用户指定的 cloudflared 可执行文件路径。 */
const cloudflaredPath = process.env.CFPUB_CLOUDFLARED;
/** @type {string} 自检和发布共用的连接器命令。 */
const cloudflared = cloudflaredPath || "cloudflared";
/** @type {string} Cloudflare 官方连接器下载说明。 */
const cloudflaredDownloads =
  "https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/";
/** @type {string} Cloudflare API 令牌管理页。 */
const tokenSettings = "https://dash.cloudflare.com/profile/api-tokens";

/**
 * 构造预填创建权限的令牌表单链接。
 * @param {AuthState} auth 当前令牌权限要求。
 * @returns {string} 表单链接。
 */
function tokenTemplate({ access, mcp }) {
  /** @type {TokenPermission[]} 表单预填的权限组和权限级别。 */
  const permissions = [
    { key: "zone", type: "read" },
    { key: "dns", type: "edit" },
    { key: "argotunnel", type: "edit" }, // Cloudflare's template key for Cloudflare Tunnel.
  ];
  if (access || mcp)
    permissions.push(
      { key: "access", type: mcp ? "edit" : "read" },
      { key: "access_acct", type: "read" },
    );
  if (mcp)
    permissions.push(
      { key: "access_service_token", type: "edit" },
      { key: "config_settings", type: "edit" },
    );
  /** @type {URLSearchParams} 序列化权限及资源范围的查询参数。 */
  const params = new URLSearchParams({
    permissionGroupKeys: JSON.stringify(permissions),
    accountId: "*",
    zoneId: "all",
    name: "cfpub",
  });
  return `${tokenSettings}?${params}`;
}

/**
 * 调用默认浏览器打开令牌表单。
 * @param {string} url 表单链接。
 * @returns {boolean} 平台打开命令是否成功退出。
 */
function openTokenTemplate(url) {
  /** @type {[string, ...string[]]} 当前平台的打开命令及参数。 */
  const [command, ...args] =
    process.platform === "darwin"
      ? ["open", url]
      : process.platform === "win32"
        ? ["rundll32.exe", "url.dll,FileProtocolHandler", url]
        : ["xdg-open", url];
  return (
    spawnSync(command, args, { stdio: "ignore", timeout: 3000 }).status === 0
  );
}

/**
 * 读取本机文件，仅忽略文件缺失。
 * @param {string} file 文件路径。
 * @returns {Promise<string|undefined>} 文件内容；不存在时为 undefined。
 */
function readSaved(file) {
  return readFile(file, "utf8").catch((error) => {
    if (error.code !== "ENOENT") throw error;
  });
}

/**
 * 检查输入和提示输出是否都连到终端。
 * @returns {boolean|undefined} 两端均为终端时为 true。
 */
function isInteractive() {
  return process.stdin.isTTY && process.stderr.isTTY;
}

/**
 * 提示并读取一行输入；输入流关闭时取消。
 * @param {string} message 提示文字。
 * @param {object} [options] 输入选项。
 * @param {boolean} [options.hidden=false] 是否隐藏回显并禁用历史。
 * @returns {Promise<string>} 去除首尾空白的输入。
 */
async function answer(message, { hidden = false } = {}) {
  /** @type {import('node:readline/promises').Interface} 本次提问使用的逐行读取器。 */
  const prompt = createInterface({
    input: process.stdin,
    ...(hidden
      ? { terminal: true, historySize: 0 }
      : { output: process.stderr }),
  });
  process.stderr.write(message);
  try {
    /** @type {string} 从终端读到的原始输入行。 */
    for await (const line of prompt) return line.trim();
    throw new Error("已取消操作。");
  } finally {
    prompt.close();
    if (hidden) process.stderr.write("\n");
  }
}

/**
 * 等待用户修复问题；非交互模式直接报错。
 * @param {string} message 问题和修复提示。
 * @param {boolean} guide 是否允许交互引导。
 * @returns {Promise<void>} 用户确认后完成。
 */
async function waitForFix(message, guide) {
  if (!guide || !isInteractive()) throw new Error(message);
  console.error(message);
  if ((await answer("完成后按回车重新检查；输入 q 取消：")) !== "")
    throw new Error("已取消发布。");
}

/**
 * 引导输入新令牌并更新认证状态。
 * @param {AuthState} auth 可变的认证状态。
 * @returns {Promise<void>} 新令牌录入后完成。
 */
async function enterToken(auth) {
  /** @type {string} 按当前权限要求生成的表单链接。 */
  const url = tokenTemplate(auth);
  if (!auth.interactive) {
    throw new Error(
      `需要在交互终端输入令牌，或设置 CF_API_TOKEN。\n令牌表单：${url}`,
    );
  }
  if (!auth.tokenFormShown) {
    auth.tokenFormShown = true;
    const opened = openTokenTemplate(url);
    console.error(
      `${opened ? "已打开 API 令牌表单" : "请手动打开 API 令牌表单"}：${url}`,
    );
  } else {
    console.error("不再打开新表单。请在已打开的 Cloudflare 页面修正权限，再粘贴有效令牌。");
  }
  console.error(
    "创建前请核对：账号级「Cloudflare 隧道：编辑」，区域级「区域：读取」和「DNS：编辑」。资源范围须覆盖目标账号和区域。",
  );
  if (auth.mcp) {
    console.error(
      "发布 MCP 需要以下全部权限：\n" +
      "  - 账号：Access: Apps and Policies → Edit；Access: Service Tokens → Edit；\n" +
      "    Access: Organizations, Identity Providers, and Groups → Read。\n" +
      "  - 区域：Config Rules → Edit。\n" +
      "这些权限已预填。创建前请确认账号和区域范围；Config Rules 在摘要中显示为 Config Settings Write。",
    );
  } else if (auth.access) {
    console.error(
      "后续查找 Access 应用需要两项「读取」权限，请确认表单都已勾选：",
    );
    console.error("  - Access: Apps and Policies（访问：应用和策略）");
    console.error(
      "  - Access: Organizations, Identity Providers, and Groups（访问：组织、身份提供者和组）",
    );
  }
  if (auth.fromEnv)
    console.error("本次更换只对当前命令生效，请另外更新 CF_API_TOKEN。");
  /** @type {string} 用户隐藏输入的新 API 令牌。 */
  const token = await answer(
    "请粘贴 Cloudflare API 令牌（输入不显示，直接回车取消）：",
    { hidden: true },
  );
  if (!token) throw new Error("未输入令牌，已取消。");
  auth.token = token;
  auth.remember = !auth.fromEnv;
}

/**
 * 从环境变量、本机配置或交互输入取得令牌。
 * @param {boolean|undefined} replace 是否跳过本机旧令牌。
 * @param {boolean} access 是否预填 Access 读取权限。
 * @param {boolean} [guide=true] 是否允许交互。
 * @param {boolean} [mcp=false] 是否需要 MCP 管理权限。
 * @returns {Promise<AuthState>} 含令牌、来源及保存标记的认证状态。
 */
async function resolveToken(replace, access, guide = true, mcp = false) {
  /** @type {string|undefined} 环境变量提供的 API 令牌。 */
  const supplied = process.env.CF_API_TOKEN?.trim();
  if (replace && supplied)
    throw new Error("请先清除 CF_API_TOKEN，再用 --replace-token。");
  /** @type {AuthState} 后续请求共享的可变认证状态。 */
  const auth = {
    token: supplied || (!replace && (await readSaved(tokenFile))?.trim()),
    fromEnv: Boolean(supplied),
    access,
    mcp,
    interactive: guide && isInteractive(),
    remember: false,
  };
  if (!auth.token) await enterToken(auth);
  return auth;
}

/**
 * 用权限受限的临时文件原子替换本机令牌。
 * @param {string} token 要持久化的 API 令牌。
 * @returns {Promise<void>} 文件替换后完成。
 */
async function rememberToken(token) {
  await mkdir(configDir, { recursive: true, mode: 0o700 });
  /** @type {string} 写完后用于原子替换的临时令牌文件。 */
  const pending = join(configDir, `.api-token-${randomUUID()}`);
  try {
    await writeFile(pending, token, { mode: 0o600, flag: "wx" });
    await rename(pending, tokenFile);
  } catch (error) {
    await rm(pending, { force: true });
    throw error;
  }
}

/**
 * 调用 Cloudflare API；认证被拒时可交互换令牌。
 * @param {string} method HTTP 方法。
 * @param {string} path API 相对路径。
 * @param {AuthState} auth 可变的认证状态。
 * @param {object} [body] JSON 请求体。
 * @param {object} [options] 响应和重试选项。
 * @param {boolean} [options.envelope=false] 是否返回完整响应对象。
 * @param {string} [options.permission] 认证失败时提示的权限。
 * @param {string} [options.action] 错误中显示的操作名称。
 * @param {function(): Promise<void>} [options.beforeRetry] 重发前重新核对状态。
 * @returns {Promise<*>} 完整响应或其 result 字段。
 */
async function api(
  method,
  path,
  auth,
  body,
  { envelope = false, permission, action, beforeRetry } = {},
) {
  /** @type {string} 面向用户的请求名称。 */
  const request = action ?? `${method} ${path}`;
  /** @type {string|undefined} 跨重试复用的 JSON 请求体。 */
  const payload = body === undefined ? undefined : JSON.stringify(body);
  for (;;) {
    /** @type {Response} 本次请求的 HTTP 响应。 */
    let response;
    try {
      response = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${auth.token}`,
          "Content-Type": "application/json",
        },
        body: payload,
        signal: AbortSignal.timeout(20_000),
      });
    } catch (error) {
      throw new Error(`${request}失败：${error.message}`);
    }
    /** @type {CloudflareResponse<*>|null} 解析后的 API 响应；无法解析时为 null。 */
    const data = await response.json().catch(() => null);
    if (response.ok && data?.success) return envelope ? data : data.result;

    /** @type {string|undefined} Cloudflare 返回的错误编号和详情。 */
    const details = data?.errors
      ?.map(({ code, message, error }) => (message || error) ? `${code}: ${message || error}` : String(code))
      .join("; ");
    /** @type {boolean|undefined} 是否属于可通过更换令牌处理的拒绝。 */
    const rejected =
      [401, 403].includes(response.status) ||
      data?.errors?.some(({ code }) => code === 9109);
    /** @type {string} 包含 HTTP 状态和 API 详情的错误描述。 */
    const reason = `${request}失败（HTTP ${response.status}${details ? `，${details}` : ""}）`;
    if (!rejected) throw new Error(`${reason}。`);
    /** @type {string} 按请求所需权限给出的认证提示。 */
    const hint = permission
      ? `请检查 API 令牌是否覆盖目标账号和资源，并包含 ${permission} 权限。`
      : "请检查 API 令牌是否有效，并覆盖目标账号和资源。";
    if (!auth.interactive) {
      /** @type {string} 按令牌来源给出的重试建议。 */
      const retry = auth.fromEnv
        ? "请更新 CF_API_TOKEN 后重试。"
        : "请用 --replace-token 重试。";
      throw new Error(`${reason}。${hint}${retry}`);
    }
    console.error(`${reason}。${hint}`);
    await enterToken(auth);
    if (beforeRetry) await beforeRetry();
  }
}

/**
 * 分页遍历 Cloudflare 列表接口的结果。
 * @param {string} path 列表接口路径。
 * @param {Record<string, string>} filters 筛选项。
 * @param {AuthState} token API 认证状态。
 * @param {string} permission 所需权限。
 * @returns {AsyncGenerator<*>} 逐条产生的结果。
 */
async function* list(path, filters, token, permission) {
  /** @type {URLSearchParams} 分页间复用的查询参数。 */
  const query = new URLSearchParams({ ...filters, per_page: "50" });
  /** @type {number} Cloudflare 页码从 1 开始。 */
  for (let page = 1; ; page++) {
    query.set("page", String(page));
    /** @type {CloudflareResponse<Array<*>>} 当前页的记录和分页元数据。 */
    const { result, result_info: info } = await api(
      "GET",
      `${path}?${query}`,
      token,
      undefined,
      { envelope: true, permission },
    );
    yield* result;
    if (page >= (info?.total_pages ?? 1)) return;
  }
}

/** 未找到可用 Cloudflare 区域时的配置错误。 */
class ZoneSetupError extends Error {}

/**
 * 优先使用显式 ID，否则按域名逐级查找最具体的区域。
 * @param {string} host 公网域名。
 * @param {string|undefined} zone 显式区域 ID。
 * @param {string|undefined} account 显式账号 ID。
 * @param {AuthState} token API 认证状态。
 * @returns {Promise<ZoneScope>} 区域和账号 ID。
 */
async function resolveZone(host, zone, account, token) {
  if (zone && account) return { zone, account };
  if (zone) {
    /** @type {ZoneRecord} 显式区域的 API 记录。 */
    const record = await api("GET", `/zones/${zone}`, token, undefined, {
      permission: "Zone Read",
    });
    return { zone, account: record.account.id };
  }
  /** @type {string} 候选区域名，每轮去掉最左侧标签。 */
  for (
    let name = host;
    name.includes(".");
    name = name.slice(name.indexOf(".") + 1)
  ) {
    /** @type {ZoneRecord|undefined} 当前名称的唯一匹配区域。 */
    let match;
    /** @type {Record<string, string>} 区域名称和可选的账号筛选条件。 */
    const filters = account ? { name, "account.id": account } : { name };
    /** @type {ZoneRecord} 当前遍历的区域记录。 */
    for await (const record of list("/zones", filters, token, "Zone Read")) {
      if (match)
        throw new Error(
          `找到多个与 ${name} 匹配的 Cloudflare 区域，请设置 CF_ACCOUNT_ID 或 CF_ZONE_ID。`,
        );
      match = record;
    }
    if (match) return { zone: match.id, account: match.account.id };
  }
  throw new ZoneSetupError(
    `找不到 ${host} 所属的 Cloudflare 区域。请确认域名已添加到 Cloudflare，且令牌拥有该区域的 Zone Read 权限。`,
  );
}

/**
 * 统一大小写，去掉 HTTP 协议及末尾的斜杠和点。
 * @param {string|undefined} uri API 返回的域名或 URL。
 * @returns {string|undefined} 规范化后的值。
 */
function bareHostname(uri) {
  return uri
    ?.toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/$/, "")
    .replace(/\.$/, "");
}

/** Access 应用或登录策略需要补齐时的配置错误。 */
class AccessSetupError extends Error {}

/** @type {string} Cloudflare Zero Trust 控制台入口。 */
const accessDashboard = "https://one.dash.cloudflare.com/";

/**
 * 查找覆盖完整域名的自托管 Access 应用并核对登录策略。
 * @param {string} host 公网域名。
 * @param {string} account Cloudflare 账号 ID。
 * @param {AuthState} token API 认证状态。
 * @returns {Promise<AccessIdentity>} 团队名和应用 AUD。
 */
async function discoverAccess(host, account, token) {
  /** @type {string} 当前账号的 Access API 基路径。 */
  const path = `/accounts/${account}/access`;
  /** @type {AccessApp|undefined} 与完整域名唯一匹配的自托管应用。 */
  let match;
  /** @type {AccessApp} 逐条检查的 Access 应用。 */
  for await (const app of list(
    `${path}/apps`,
    {},
    token,
    "Access: Apps and Policies Read",
  )) {
    if (app.type !== "self_hosted") continue;
    /** @type {boolean} 应用是否精确覆盖此公网域名。 */
    const coversHost = app.destinations?.length
      ? app.destinations.some(
          (destination) =>
            destination.type === "public" &&
            bareHostname(destination.uri) === host,
        )
      : bareHostname(app.domain) === host;
    if (!coversHost) continue;
    if (match)
      throw new Error(
        `找到多个匹配 ${host} 的 Access 应用，请改用 --access-team 和 --access-aud。`,
      );
    match = app;
  }
  if (!match)
    throw new AccessSetupError(`没有自托管 Access 应用匹配完整域名 ${host}。`);
  if (!audPattern.test(match.aud ?? ""))
    throw new Error(`${host} 的 Access 应用未返回有效的 AUD。`);
  /** @type {boolean} 是否至少有一条允许登录的策略。 */
  let canLogIn = false;
  /** @type {{decision: string}} 当前检查的应用策略及其动作。 */
  for await (const policy of list(
    `${path}/apps/${match.id}/policies`,
    {},
    token,
    "Access: Apps and Policies Read",
  )) {
    if (policy.decision === "bypass") {
      throw new AccessSetupError(
        `${host} 的 Access 应用有跳过验证（Bypass）的策略。`,
      );
    }
    if (policy.decision === "allow") canLogIn = true;
  }
  if (!canLogIn)
    throw new AccessSetupError(`${host} 的 Access 应用还没有允许登录的策略。`);
  return { team: await accessTeam(account, token), aud: match.aud };
}

/** 取得 Access JWT 的团队名。 */
async function accessTeam(account, token) {
  const permission = "Access: Organizations, Identity Providers, and Groups Read";
  /** @type {{auth_domain?: string}} 含认证域名的 Access 组织。 */
  const organization = await api(
    "GET",
    `/accounts/${account}/access/organizations`,
    token,
    undefined,
    { permission },
  );
  /** @type {string|undefined} 规范化后的组织认证域名。 */
  const domain = bareHostname(organization.auth_domain);
  /** @type {string} Access 认证域名固定后缀。 */
  const suffix = ".cloudflareaccess.com";
  /** @type {string} 从认证域名提取出的团队名。 */
  const team = domain?.endsWith(suffix) ? domain.slice(0, -suffix.length) : "";
  if (!teamPattern.test(team))
    throw new Error(
      "无法识别 Access 团队名，请检查 Zero Trust 组织的团队域名。",
    );
  return team;
}

const mcpCredentialSuffix = host => `-${host}.mcp.json`;

function parseMcpCredential(saved, file) {
  let credential;
  try {
    credential = JSON.parse(saved);
  } catch {
    throw new Error(`MCP 凭据文件无效：${file}`);
  }
  const { id, headers } = credential ?? {};
  const clientId = headers?.["CF-Access-Client-Id"];
  const clientSecret = headers?.["CF-Access-Client-Secret"];
  if (typeof id !== "string" || !id || typeof clientId !== "string" || !clientId ||
      typeof clientSecret !== "string" || !clientSecret)
    throw new Error(`MCP 凭据文件无效：${file}`);
  return {
    id,
    headers: {
      "CF-Access-Client-Id": clientId,
      "CF-Access-Client-Secret": clientSecret,
    },
  };
}

async function listMcpCredentialFiles() {
  return readdir(configDir, { withFileTypes: true }).catch(error => {
    if (error.code === "ENOENT") return [];
    throw error;
  });
}

async function listMcpEndpoints(args) {
  const { values } = parseArgs({ args, options: { help: { type: "boolean", short: "h" } } });
  if (values.help) {
    console.log(help);
    return;
  }
  const entries = [];
  const files = await listMcpCredentialFiles();
  for (const { name } of files.filter(file => file.isFile()).sort((a, b) => a.name.localeCompare(b.name))) {
    const match = /^([a-f0-9]{32})-(.+)\.mcp\.json$/i.exec(name);
    if (!match || !hostPattern.test(match[2])) continue;
    const [, accountId, hostname] = match;
    const file = join(configDir, name);
    const { headers } = parseMcpCredential(await readFile(file, "utf8"), file);
    entries.push({ url: `https://${hostname}/mcp`, accountId, headers });
  }
  console.log(JSON.stringify(entries, null, 2));
}

/** 只读本地凭据，不需要管理 API 令牌或运行中的连接器。 */
async function showMcpHeaders(args) {
  const { values } = parseArgs({
    args,
    options: {
      hostname: { type: "string", short: "H" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) {
    console.log(help);
    return;
  }
  const host = parseHostname(values.hostname);
  const suffix = mcpCredentialSuffix(host);
  const account = process.env.CF_ACCOUNT_ID;
  if (account && !idPattern.test(account))
    throw new Error("CF_ACCOUNT_ID 格式不正确。");
  const files = await listMcpCredentialFiles();
  const selectedAccount = account?.toLowerCase();
  let name;
  for (const entry of files) {
    if (!entry.isFile()) continue;
    const file = entry.name;
    if (!file.endsWith(suffix)) continue;
    const fileAccount = file.slice(0, -suffix.length);
    if (!idPattern.test(fileAccount) ||
        (selectedAccount && selectedAccount !== fileAccount.toLowerCase()))
      continue;
    if (name)
      throw new Error(account
        ? `${host} 在指定账号下有多个 MCP 凭据文件，无法选择。`
        : `${host} 有多个账号的 MCP 凭据，请设置 CF_ACCOUNT_ID 指定账号。`);
    name = file;
  }
  const file = name && join(configDir, name);
  const saved = file && await readSaved(file);
  if (saved === undefined || !file)
    throw new Error(`本机没有 ${host} 的 MCP 凭据，请先用 cfpub 发布该 MCP。`);
  console.log(JSON.stringify(parseMcpCredential(saved, file).headers, null, 2));
}

/**
 * 创建或复用此域名专用的 Access 应用和客户端凭据。不接管其他 Access 应用。
 */
async function provisionMcpAccess(host, account, token) {
  const path = `/accounts/${account}/access`;
  const appPermission = "Access: Apps and Policies Write";
  const name = `cfpub MCP ${host}`;
  const file = join(configDir, `${account}${mcpCredentialSuffix(host)}`);
  const team = await accessTeam(account, token);
  let app;
  for await (const candidate of list(`${path}/apps`, {}, token, appPermission)) {
    const uris = [candidate.domain, ...(candidate.destinations ?? []).map(d => d.uri)];
    const matches = uris.some(uri => bareHostname(uri)?.split("/", 1)[0] === host);
    if (!matches && candidate.name !== name) continue;
    if (app || candidate.name !== name || candidate.type !== "self_hosted" ||
        !uris.some(uri => bareHostname(uri) === host) ||
        uris.some(uri => uri && bareHostname(uri) !== host)) {
      throw new Error(`${host} 已有其他 Access 应用，不会接管。`);
    }
    app = candidate;
  }
  const saved = await readSaved(file);
  if (app && !saved)
    throw new Error(`${host} 的 MCP 凭据文件缺失：${file}。请恢复文件；不会替换现有访问策略。`);
  let credential;
  if (saved) {
    credential = parseMcpCredential(saved, file);
  } else {
    const created = await api("POST", `${path}/service_tokens`, token,
      { name, duration: "8760h" }, { permission: "Access: Service Tokens Write" });
    if (!created.id || !created.client_id || !created.client_secret)
      throw new Error("Cloudflare 未返回完整的 MCP 服务凭据。");
    credential = {
      id: created.id,
      headers: {
        "CF-Access-Client-Id": created.client_id,
        "CF-Access-Client-Secret": created.client_secret,
      },
    };
    await mkdir(configDir, { recursive: true, mode: 0o700 });
    await writeFile(file, JSON.stringify(credential, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  }
  const include = [{ service_token: { token_id: credential.id } }];
  const verifyPolicy = policy => {
    if (policy?.decision !== "non_identity" || !isDeepStrictEqual(policy.include, include) ||
        policy.require?.length || policy.exclude?.length) {
      throw new Error(`${host} 的 Access 策略不是预期的专用 Service Auth；不会发布。`);
    }
  };
  if (!app) {
    let policy;
    for await (const candidate of list(`${path}/policies`, {}, token, appPermission)) {
      if (candidate.name !== name) continue;
      if (policy) throw new Error(`${host} 有多条同名 Access 策略，不会发布。`);
      verifyPolicy(candidate);
      policy = candidate;
    }
    policy ??= await api("POST", `${path}/policies`, token, {
      name, decision: "non_identity", include,
    }, { permission: appPermission });
    app = await api("POST", `${path}/apps`, token, {
      name,
      type: "self_hosted",
      domain: host,
      policies: [{ id: policy.id, precedence: 1 }],
    }, { permission: appPermission });
  }
  const policies = [];
  for await (const policy of list(`${path}/apps/${app.id}/policies`, {}, token, appPermission))
    policies.push(policy);
  if (policies.length !== 1)
    throw new Error(`${host} 的 Access 应用必须只有一条专用 Service Auth 策略。`);
  verifyPolicy(policies[0]);
  if (!audPattern.test(app.aud ?? ""))
    throw new Error(`${host} 的 Access 应用未返回有效的 AUD。`);
  return { team, aud: app.aud };
}

/** 仅为该主机的 /mcp 关闭 BIC，不覆盖其他配置规则。 */
async function configureMcpBic(host, zone, token) {
  const path = `/zones/${zone}/rulesets`;
  const options = { permission: "Config Rules: Edit (Config Settings Write)" };
  const phase = "http_config_settings";
  const rule = {
    ref: `cfpub_mcp_${createHash("sha256").update(host).digest("hex")}`,
    description: `cfpub MCP ${host}: disable Browser Integrity Check`,
    expression: `(http.host eq "${host}" and http.request.uri.path eq "/mcp")`,
    enabled: true,
    action: "set_config",
    action_parameters: { bic: false },
  };
  const sets = await api("GET", path, token, undefined, options);
  const entry = sets.find(set => set.phase === phase && set.kind === "zone");
  if (!entry) {
    await api("POST", path, token, { name: "Configuration Rules", kind: "zone", phase, rules: [rule] }, options);
    return;
  }
  const { rules } = await api("GET", `${path}/${entry.id}`, token, undefined, options);
  const existing = rules?.find(item => item.ref === rule.ref);
  if (!existing) {
    await api("POST", `${path}/${entry.id}/rules`, token, rule, options);
    return;
  }
  if (existing.expression !== rule.expression || existing.action !== rule.action ||
      existing.enabled === false || !isDeepStrictEqual(existing.action_parameters, rule.action_parameters)) {
    throw new Error(`${host} 的 cfpub MCP Configuration Rule 已被修改，不会覆盖。`);
  }
}

/**
 * 确认访问方式，启用 Access 时生成回源验证配置。
 * @param {object} input 访问配置输入。
 * @param {string} input.host 公网域名。
 * @param {string} input.account Cloudflare 账号 ID。
 * @param {number} input.port 本机源站端口。
 * @param {AuthState} input.auth API 认证状态。
 * @param {AccessOptions} input.options 访问模式及其配置。
 * @param {boolean} input.needsConsent 是否需要用户明确访问方式。
 * @returns {Promise<ProtectedOriginRequest|undefined>} 回源配置；无需配置时为 undefined。
 */
async function prepareAccess({
  host,
  account,
  port,
  auth,
  options,
  needsConsent,
}) {
  /** @type {AccessOptions['mode']} 显式或交互选定的访问模式。 */
  let mode = options.mode;
  if (!mode && needsConsent) {
    if (!auth.interactive)
      throw new Error(
        "请用 --access（登录保护）或 --public（公开访问）明确指定访问方式。",
      );
    console.error(`${host} 的访问方式：`);
    if (options.supported)
      console.error("直接按回车：使用 Cloudflare Access 登录保护（推荐）。");
    else
      console.error(
        "此模式不能自动配置 Access；要使用 Access，请用默认源站和自管隧道。",
      );
    for (;;) {
      /** @type {string} 公开、默认 Access 或取消的输入。 */
      const choice = await answer(
        "输入 public 明确允许任何人访问，或输入 q 取消：",
      );
      if (choice === "q" || (!choice && !options.supported))
        throw new Error("已取消发布。");
      if (!choice || choice === "public") {
        mode = choice || "access";
        break;
      }
      console.error("无法识别该选项。");
    }
  }
  if (!mode || mode === "public") return;

  /** @type {AccessIdentity|undefined} 手动设置或自动发现的 Access 团队和 AUD。 */
  let access = options.manual;
  if (mode === "access") {
    auth.access = true;
    for (;;) {
      try {
        access = await discoverAccess(host, account, auth);
        break;
      } catch (error) {
        if (!(error instanceof AccessSetupError)) throw error;
        /** @type {string} 需要在控制台执行的修复步骤。 */
        const step = `打开 ${accessDashboard}，在「Access → 应用程序」为 ${host} 创建或调整自托管应用及允许登录的策略。`;
        if (!auth.interactive) throw new Error(`${error.message}${step}`);
        console.error(`${error.message}${step}`);
        for (;;) {
          /** @type {string} 重查、更换令牌或取消的输入。 */
          const choice = await answer(
            "完成后按回车重新检查；输入 token 更换令牌，或输入 q 取消：",
          );
          if (choice === "q") throw new Error("已取消发布。");
          if (choice === "token") await enterToken(auth);
          else if (choice) {
            console.error("无法识别该选项。");
            continue;
          }
          break;
        }
      }
    }
  }
  return {
    httpHostHeader: `127.0.0.1:${port}`,
    access: { required: true, teamName: access.team, audTag: [access.aud] },
  };
}

/**
 * 查找唯一同名且由 Cloudflare 管理的未删除隧道。
 * @param {string} account Cloudflare 账号 ID。
 * @param {string} name 隧道名称。
 * @param {AuthState} token API 认证状态。
 * @returns {Promise<TunnelRecord|undefined>} 匹配的隧道记录。
 */
async function findNamedTunnel(account, name, token) {
  /** @type {TunnelRecord|undefined} 当前唯一匹配的隧道。 */
  let match;
  /** @type {TunnelRecord} 列表接口返回的候选隧道。 */
  for await (const tunnel of list(
    `/accounts/${account}/cfd_tunnel`,
    { name, is_deleted: "false" },
    token,
    tunnelAccess.permission,
  )) {
    if (tunnel.name !== name) continue;
    if (match)
      throw new Error(
        `找到多条名为 ${JSON.stringify(name)} 的隧道，请用 CF_TUNNEL_ID 指定。`,
      );
    match = tunnel;
  }
  if (match && match.config_src !== "cloudflare") {
    throw new Error(
      `隧道 ${JSON.stringify(name)} 由本地配置管理，请使用其他名称。`,
    );
  }
  return match;
}

/**
 * 生成不继承旧 API 和连接器令牌的子进程环境。
 * @returns {NodeJS.ProcessEnv} 净化后的环境变量。
 */
function connectorEnv() {
  /** @type {NodeJS.ProcessEnv} 要清除令牌字段的环境副本。 */
  const env = { ...process.env };
  delete env.CF_API_TOKEN;
  delete env.TUNNEL_TOKEN;
  delete env.TUNNEL_TOKEN_FILE;
  return env;
}

/**
 * 用限时 HEAD 请求检查源站能否返回 HTTP 响应。
 * @param {string} service 源站 URL。
 * @param {boolean} [guide=true] 是否允许修复后重查。
 * @returns {Promise<void>} 源站返回任意 HTTP 响应后完成。
 */
async function checkLocalService(service, guide = true) {
  for (;;) {
    try {
      await new Promise((resolve, reject) => {
        /** @type {import('node:http').ClientRequest} 本次探测的 HTTP 请求。 */
        const req = httpRequest(
          service,
          { method: "HEAD", signal: AbortSignal.timeout(2000) },
          (response) => {
            response.resume();
            resolve();
          },
        );
        req.once("error", reject);
        req.end();
      });
      return;
    } catch (error) {
      /** @type {string} 超时描述或连接错误。 */
      const reason =
        error.cause?.name === "TimeoutError"
          ? "连接超时"
          : (error.code ?? error.message);
      await waitForFix(
        `无法访问源站 ${service}（${reason}）。请先启动服务；如果端口写错，请用正确的 -p 重跑。`,
        guide,
      );
    }
  }
}

/**
 * 给出当前系统的安装步骤，不从 CLI 安装或修改 PATH。
 * @returns {string} 可在终端操作的修复提示。
 */
function cloudflaredInstallHint() {
  /** @type {string} 当前系统推荐的安装步骤。 */
  let install;
  switch (process.platform) {
    case "win32":
      install =
        "Windows（PowerShell）：winget install --id Cloudflare.cloudflared --exact\n" +
        "安装或修改 PATH 后，请打开新的 PowerShell，运行 cloudflared --version，再重跑 cfpub；当前窗口不会自动更新 PATH。";
      break;
    case "linux":
      install =
        "Linux：按 https://pkg.cloudflare.com/ 添加 cloudflared 软件源，再用 sudo apt install cloudflared（Debian/Ubuntu）或 sudo dnf install cloudflared（Fedora/RHEL）。\n" +
        "也可下载对应架构的二进制文件，赋予执行权限（chmod +x）后加入 PATH。";
      break;
    case "darwin":
      install = "macOS：brew install cloudflared";
      break;
    default:
      install = "请安装适用于当前系统的 cloudflared，并加入 PATH。";
  }
  return `找不到 cloudflared。\n${install}\n官方下载：${cloudflaredDownloads}\n不修改 PATH 也可以：设置 CFPUB_CLOUDFLARED 为可执行文件路径，再重跑 cfpub。`;
}

/**
 * 检查配置路径或 PATH 中的 cloudflared 能否运行。
 * @param {boolean} [guide=true] 是否允许修复后重查。
 * @returns {Promise<void>} 版本命令成功后完成。
 */
async function requireCloudflared(guide = true) {
  for (;;) {
    /** @type {{status: number|null, error?: NodeJS.ErrnoException}} 版本命令的退出状态及启动错误。 */
    const { status, error } = spawnSync(cloudflared, ["--version"], {
      env: connectorEnv(),
      stdio: "ignore",
      timeout: 5000,
    });
    if (status === 0) return;
    /** @type {string} 区分命令缺失和执行失败的修复提示。 */
    const step =
      !cloudflaredPath && error?.code === "ENOENT"
        ? cloudflaredInstallHint()
        : `无法运行 ${cloudflaredPath ? `CFPUB_CLOUDFLARED 指定的 ${JSON.stringify(cloudflared)}` : "cloudflared"} --version` +
          `（${error?.code ?? `退出码 ${status}`}）。${cloudflaredPath ? "请确认文件存在且可执行；如需修改 CFPUB_CLOUDFLARED，请重跑 cfpub。" : "请检查安装、执行权限和 PATH。"}`;
    await waitForFix(step, guide);
  }
}

/**
 * 解析显式或本机自管隧道；自检不创建本机状态。
 * @param {string} account Cloudflare 账号 ID。
 * @param {AuthState} token API 认证状态。
 * @param {string|undefined} explicitName 显式隧道名称。
 * @param {string|undefined} explicitId 显式隧道 ID。
 * @param {boolean} [checkOnly=false] 是否禁止写入本机配置。
 * @returns {Promise<TunnelSelection>} 已知的隧道 ID 和名称。
 */
async function resolveTunnel(
  account,
  token,
  explicitName,
  explicitId,
  checkOnly = false,
) {
  if (explicitId) return { id: explicitId };
  if (explicitName) {
    return {
      id: (await findNamedTunnel(account, explicitName, token))?.id,
      name: explicitName,
    };
  }

  /** @type {string} 当前账号的自管隧道名称文件。 */
  const file = join(configDir, `${account}.managed-tunnel`);
  /** @type {string|undefined} 已保存或为本机新分配的隧道名。 */
  let name = await readSaved(file);
  if (!name) {
    if (checkOnly) return {};
    await mkdir(configDir, { recursive: true, mode: 0o700 });
    name = `cfpub-${randomUUID()}`;
    try {
      await writeFile(file, name, { flag: "wx", mode: 0o600 });
      return { name };
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      name = await readFile(file, "utf8");
    }
  }
  /** @type {TunnelRecord|undefined} 云端已存在的对应隧道。 */
  const tunnel = await findNamedTunnel(account, name, token);
  return { id: tunnel?.id, name };
}

/**
 * 启动连接器，转发终止信号并等待退出。
 * @param {string} token 隧道连接令牌。
 * @returns {Promise<void>} 连接器停止后完成；意外退出时报错。
 */
async function runConnector(token) {
  /** @type {NodeJS.ProcessEnv} 注入当前隧道令牌的子进程环境。 */
  const env = connectorEnv();
  env.TUNNEL_TOKEN = token;
  console.error(
    "正在启动 cloudflared。请保持此命令运行；按 Ctrl+C 可停止连接器。",
  );
  /** @type {import('node:child_process').ChildProcess} cloudflared 子进程。 */
  const child = spawn(cloudflared, ["tunnel", "run"], {
    env,
    stdio: "inherit",
  });
  /** @type {NodeJS.Signals|undefined} 已转发的首个终止信号。 */
  let stopping;
  /**
   * 只向连接器转发首个终止信号。
   * @param {NodeJS.Signals} signal 收到的终止信号。
   * @returns {void} 信号已转发或已有信号正在处理。
   */
  const stop = (signal) => {
    if (stopping) return;
    stopping = signal;
    child.kill(signal);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  try {
    /** @type {[number|null, NodeJS.Signals|null]} 子进程退出码和退出信号。 */
    const [code, signal] = await once(child, "exit");
    if (stopping) {
      process.exitCode = stopping === "SIGINT" ? 130 : 143;
    } else {
      throw new Error(
        `cloudflared 已退出（${signal ?? `退出码 ${code}`}），可重新运行 cfpub 连接。`,
      );
    }
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}

/** @type {string} 指向 Cloudflare Tunnel 的 DNS 固定后缀。 */
const tunnelSuffix = ".cfargotunnel.com";

/**
 * 查询与公网域名完全同名的 DNS 记录。
 * @param {string} host 公网域名。
 * @param {string} zone 区域 ID。
 * @param {AuthState} token API 认证状态。
 * @returns {Promise<DnsRecord[]>} 同名记录。
 */
async function readDnsRecords(host, zone, token) {
  /** @type {URLSearchParams} 匹配完整记录名称的查询参数。 */
  const query = new URLSearchParams({ "name.exact": host });
  return api(
    "GET",
    `/zones/${zone}/dns_records?${query}`,
    token,
    undefined,
    dnsAccess,
  );
}

/**
 * 要求用户明确输入 move 才能迁移 DNS。
 * @param {string} host 公网域名。
 * @param {string} target 当前 DNS 目标。
 * @param {string} destination 新目标隧道的描述。
 * @returns {Promise<void>} 收到确认后完成。
 */
async function confirmDnsMove(host, target, destination) {
  if (!isInteractive()) {
    throw new Error(
      `${host} 当前指向 ${target}。如需切换到本机隧道 ${destination}，请在交互终端中运行并确认。`,
    );
  }
  console.error(
    `${host} 当前指向 ${target}。迁移后，访问将转到本机隧道 ${destination}。`,
  );
  if ((await answer("输入 move 确认迁移；直接按回车取消：")) !== "move") {
    throw new Error("已取消 DNS 迁移，未更改 Cloudflare 配置。");
  }
}

/**
 * 判断现有 DNS 能否复用、需要迁移或存在冲突。
 * @param {object} input DNS 检查输入。
 * @param {string} input.host 公网域名。
 * @param {string} input.account Cloudflare 账号 ID。
 * @param {string|undefined} input.tunnel 已解析的目标隧道 ID。
 * @param {string|undefined} input.tunnelName 目标隧道名称。
 * @param {AuthState} input.token API 认证状态。
 * @param {DnsRecord[]} input.records 域名现有的 DNS 记录。
 * @param {boolean} input.local 是否为可迁移的自管模式。
 * @returns {Promise<DnsPlan>} 现有记录、目标隧道和可选迁移来源。
 */
async function inspectDns({
  host,
  account,
  tunnel,
  tunnelName,
  token,
  records,
  local,
}) {
  /** @type {DnsRecord[]} 影响域名寻址的 CNAME、A 和 AAAA 记录。 */
  const addresses = records.filter((record) =>
    ["CNAME", "A", "AAAA"].includes(record.type),
  );
  /** @type {DnsRecord[]} 解构首项以检查现有地址记录；数组为空时首项为 undefined。 */
  const [record] = addresses;
  /** @type {string} 用于识别隧道 CNAME 的后缀。 */
  const suffix = tunnelSuffix;
  /** @type {string|undefined} 统一为小写且无尾点的 DNS 目标。 */
  const target = record?.content.replace(/\.$/, "").toLowerCase();
  /** @type {boolean|undefined} 是否只有一条有效的代理隧道 CNAME。 */
  const tunnelRecord =
    addresses.length === 1 &&
    record.type === "CNAME" &&
    record.proxied &&
    target.endsWith(suffix) &&
    uuidPattern.test(target.slice(0, -suffix.length));
  /** @type {string|undefined} 需要更新的原 CNAME 目标。 */
  let moveFrom;
  let repairDeleted = false;
  if (
    record &&
    !(tunnelRecord && target === `${tunnel?.toLowerCase()}${suffix}`)
  ) {
    if (!local || !tunnelRecord) {
      throw new Error(
        `${host} 已有其他 DNS 记录（${addresses.map((r) => r.type).join(", ")}），不会覆盖。`,
      );
    }
    /** @type {string} 从当前 CNAME 提取的隧道 ID。 */
    const targetId = target.slice(0, -suffix.length);
    /** @type {TunnelRecord} 向 Cloudflare 核实的当前隧道记录。 */
    const currentTunnel = await api(
      "GET",
      `/accounts/${account}/cfd_tunnel/${targetId}`,
      token,
      undefined,
      {
        ...tunnelAccess,
        action: `核实 ${host} 当前指向的隧道 ${targetId}（无法核实时保留 DNS）`,
      },
    );
    if (currentTunnel.deleted_at) {
      repairDeleted = currentTunnel.name === tunnelName && currentTunnel.config_src === "cloudflare";
      moveFrom = target;
    } else if (!tunnel && currentTunnel.name === tunnelName) {
      if (currentTunnel.config_src !== "cloudflare") {
        throw new Error(
          `${host} 指向由本地配置管理的隧道 ${targetId}，cfpub 不会接管。`,
        );
      }
      tunnel = targetId;
    } else {
      moveFrom = target;
    }
  }
  return { record, tunnel, moveFrom, repairDeleted };
}

/**
 * 返回可复用的精确入口规则，遇到冲突时拒绝覆盖。
 * @param {IngressRule[]} rules 现有入口规则。
 * @param {string} host 公网域名。
 * @param {string} service 预期的源站 URL。
 * @returns {IngressRule|undefined} 唯一可复用的规则。
 */
function existingRoute(rules, host, service) {
  /** @type {IngressRule[]} 与公网域名完全相符的全部入口规则。 */
  const exact = rules.filter((rule) => rule.hostname?.toLowerCase() === host);
  if (
    exact.length &&
    (exact.length !== 1 || exact[0].path || exact[0].service !== service)
  ) {
    throw new Error(`${host} 已有不同的隧道入口规则，不会覆盖。`);
  }
  return exact[0];
}

/**
 * 确认访问和迁移后，依次写入隧道配置和 DNS。
 * @param {object} input 发布输入。
 * @param {string} input.host 公网域名。
 * @param {string} input.service 源站 URL。
 * @param {number} input.port 源站端口。
 * @param {string} input.account Cloudflare 账号 ID。
 * @param {string|undefined} input.tunnelName 待复用或创建的隧道名。
 * @param {string} input.zone Cloudflare 区域 ID。
 * @param {AuthState} input.token API 认证状态。
 * @param {DnsPlan} input.dnsPlan 已核实的 DNS 状态。
 * @param {AccessOptions} input.accessOptions 访客访问选项。
 * @returns {Promise<string>} 发布使用的隧道 ID。
 */
async function publish({
  host,
  service,
  port,
  account,
  tunnelName,
  zone,
  token,
  dnsPlan,
  accessOptions,
}) {
  /** @type {string} 账号的隧道 API 路径。 */
  const tunnelsPath = `/accounts/${account}/cfd_tunnel`;
  /** @type {string} 区域的 DNS 记录 API 路径。 */
  const dnsPath = `/zones/${zone}/dns_records`;
  /** @type {DnsPlan} 已核实的 DNS 记录及可选的迁移来源。 */
  const { record, moveFrom, repairDeleted } = dnsPlan;
  /** @type {Pick<DnsPlan, 'tunnel'>} 解构得到的目标隧道 ID，新建后才可能取得。 */
  let { tunnel } = dnsPlan;
  /** @type {boolean} 目标隧道是否需要新建。 */
  const creating = !tunnel;
  /** @type {string|undefined} 目标隧道的远程配置路径。 */
  let configPath = tunnel && `${tunnelsPath}/${tunnel}/configurations`;
  /**
   * 读取当前目标隧道的远程配置。
   * @returns {Promise<TunnelConfig>} 隧道配置或空对象。
   */
  const readConfig = async () =>
    (await api("GET", configPath, token, undefined, tunnelAccess))?.config ??
    {};
  /** @type {TunnelConfig} 用于比较并发修改的初始配置快照。 */
  const config = creating ? {} : await readConfig();
  /** @type {IngressRule[]} 配置快照中的入口规则列表。 */
  const rules = config.ingress ?? [];
  /** @type {IngressRule|undefined} 已有的可复用入口。 */
  const existing = existingRoute(rules, host, service);
  /** @type {boolean} 首次配置或迁移是否需要明确访问方式。 */
  const needsConsent = !record || !existing || Boolean(moveFrom);
  const guidedOrigin = accessOptions.mode === "mcp" ? undefined
    : await prepareAccess({ host, account, port, auth: token, options: accessOptions, needsConsent });
  if (repairDeleted)
    console.error(`${host} 指向本机已删除的隧道，将自动修复 DNS。`);
  else if (moveFrom)
    await confirmDnsMove(
      host,
      moveFrom,
      tunnel ?? `（新建）${JSON.stringify(tunnelName)}`,
    );
  const mcp = accessOptions.mode === "mcp" ? await provisionMcpAccess(host, account, token) : undefined;
  /** @type {ProtectedOriginRequest|undefined} 待写入入口规则的可选回源验证配置。 */
  const originRequest = mcp
    ? { httpHostHeader: `127.0.0.1:${port}`, access: { required: true, teamName: mcp.team, audTag: [mcp.aud] } }
    : guidedOrigin;

  if (creating) {
    /** @type {TunnelRecord} 新建隧道的 API 结果。 */
    const created = await api(
      "POST",
      tunnelsPath,
      token,
      { name: tunnelName, config_src: "cloudflare" },
      tunnelAccess,
    );
    tunnel = created.id;
    configPath = `${tunnelsPath}/${tunnel}/configurations`;
    console.error(
      `已创建 Cloudflare 隧道 ${JSON.stringify(tunnelName)}（${tunnel}）。`,
    );
  }

  /** @type {OriginRequest|undefined} 现有入口的回源请求配置。 */
  const request = existing?.originRequest;
  /** @type {OriginAccess|undefined} 现有入口的 Access 验证配置。 */
  const access = request?.access;
  /** @type {boolean|undefined} 现有回源保护是否与所需配置不同。 */
  const updateProtection =
    originRequest &&
    (request?.httpHostHeader !== originRequest.httpHostHeader ||
      access?.required !== true ||
      access.teamName !== originRequest.access.teamName ||
      access.audTag?.length !== 1 ||
      access.audTag[0] !== originRequest.access.audTag[0]);
  if (!existing || updateProtection) {
    /** @type {IngressRule} 待写入的入口规则，保留原规则的其他字段。 */
    const route = { ...existing, hostname: host, service };
    if (originRequest) route.originRequest = { ...request, ...originRequest };
    /** @type {IngressRule[]} 除当前域名外的其他入口规则。 */
    const rest = existing ? rules.filter((rule) => rule !== existing) : rules;
    /** @type {IngressRule[]} 按优先顺序写入的规则；无其余规则时补上 404。 */
    const ingress = [
      route,
      ...(rest.length ? rest : [{ service: "http_status:404" }]),
    ];
    /**
     * 重读隧道配置，避免覆盖交互或换令牌期间发生的修改。
     * @returns {Promise<void>} 配置仍与原快照一致时完成。
     */
    const verifyIngress = async () => {
      if (!isDeepStrictEqual(config, await readConfig())) {
        throw new Error("隧道入口已变化，未覆盖。请重新运行 cfpub。");
      }
    };
    if (
      !creating &&
      (mcp || (token.interactive && (needsConsent || accessOptions.mode === "access")))
    )
      await verifyIngress();
    await api(
      "PUT",
      configPath,
      token,
      { config: { ...config, ingress } },
      {
        ...tunnelAccess,
        beforeRetry: verifyIngress,
      },
    );
  }
  if (mcp) await configureMcpBic(host, zone, token);
  /** @type {string} 在 DNS 中写入的目标隧道 CNAME 内容。 */
  const content = `${tunnel.toLowerCase()}${tunnelSuffix}`;
  if (moveFrom) {
    /**
     * 确认迁移仍会更新最初确认的代理 CNAME。
     * @returns {Promise<void>} DNS 记录未变时完成。
     */
    const verifyDns = async () => {
      /** @type {DnsRecord[]} 写入前重读的地址记录。 */
      const current = (await readDnsRecords(host, zone, token)).filter((r) =>
        ["CNAME", "A", "AAAA"].includes(r.type),
      );
      if (
        current.length !== 1 ||
        current[0].id !== record.id ||
        current[0].content !== record.content ||
        current[0].type !== "CNAME" ||
        !current[0].proxied
      ) {
        throw new Error(
          `准备迁移时 ${host} 的 DNS 记录发生了变化，未覆盖。请重新运行 cfpub。`,
        );
      }
    };
    await verifyDns();
    await api(
      "PATCH",
      `${dnsPath}/${record.id}`,
      token,
      { content },
      { ...dnsAccess, beforeRetry: verifyDns },
    );
  } else if (!record) {
    try {
      await api(
        "POST",
        dnsPath,
        token,
        {
          type: "CNAME",
          name: host,
          content,
          proxied: true,
          ttl: 1,
        },
        dnsAccess,
      );
    } catch (error) {
      throw new Error(
        `隧道入口已配置，但未确认 DNS 创建成功。请解决以下问题后重试：\n${error.message}`,
      );
    }
  }
  if (mcp) {
    console.error(`MCP 客户端地址：https://${host}/mcp`);
    console.error(`运行 cfpub mcp-headers -H ${host} 查看客户端请求头；请勿分享输出。`);
  }
  return tunnel;
}

/**
 * 只读检查本机与 Cloudflare 设置，汇总各项结果。
 * @param {object} input 自检输入。
 * @param {string} input.host 公网域名。
 * @param {string} input.service 源站 URL。
 * @param {boolean} input.local 是否使用本机连接器。
 * @param {string|undefined} input.zoneId 显式区域 ID。
 * @param {string|undefined} input.accountId 显式账号 ID。
 * @param {string|undefined} input.tunnelName 显式隧道名称。
 * @param {string|undefined} input.tunnelId 显式隧道 ID。
 * @param {AccessOptions} input.accessOptions 访客访问选项。
 * @param {number} input.port 源站端口。
 * @returns {Promise<void>} 自检结束；任一项失败则设置退出码。
 */
async function selfCheck({
  host,
  service,
  local,
  zoneId,
  accountId,
  tunnelName,
  tunnelId,
  accessOptions,
  port,
}) {
  /** @type {boolean} 是否至少有一项自检失败。 */
  let failed = false;
  /**
   * 执行单项自检并报告结果，不中断其余检查。
   * @param {string} label 步骤名称。
   * @param {function(): Promise<string|void>} check 检查函数及可选说明。
   * @returns {Promise<void>} 输出该步骤结果后完成。
   */
  async function step(label, check) {
    try {
      /** @type {string|void} 成功时附带的可选说明。 */
      const detail = await check();
      console.log(`通过：${label}${detail ? `（${detail}）` : ""}`);
    } catch (error) {
      failed = true;
      console.error(`失败：${label}。${error.message}`);
    }
  }
  if (local) {
    await step(`源站 ${service}`, () => checkLocalService(service, false));
    await step("cloudflared 可运行", () => requireCloudflared(false));
  } else {
    console.log("跳过本机源站和连接器检查：当前使用自备连接器。");
  }
  /**
   * 只读检查云端配置，并给出 DNS 当前状态。
   * @returns {Promise<string>} DNS 状态或正式发布所需的迁移说明。
   */
  await step("Cloudflare 读取和配置检查", async () => {
    /** @type {AuthState} 禁止交互换令牌的自检认证状态。 */
    const token = await resolveToken(
      false,
      accessOptions.mode === "access",
      false,
    );
    /** @type {ZoneScope} 公网域名所属的区域和账号 ID。 */
    const { zone, account } = await resolveZone(host, zoneId, accountId, token);
    /** @type {DnsRecord[]} Cloudflare 返回的同名 DNS 记录。 */
    const records = await readDnsRecords(host, zone, token);
    /** @type {TunnelSelection} 在不写本机配置的前提下解析出的目标隧道。 */
    const selected = await resolveTunnel(
      account,
      token,
      tunnelName,
      tunnelId,
      true,
    );
    /** @type {DnsPlan} 当前记录、可用目标及可能的迁移来源。 */
    const { record, tunnel, moveFrom, repairDeleted } = await inspectDns({
      host,
      account,
      tunnel: selected.id,
      tunnelName: selected.name,
      token,
      records,
      local,
    });
    if (tunnel) {
      /** @type {string} 目标隧道配置的 API 路径。 */
      const configPath = `/accounts/${account}/cfd_tunnel/${tunnel}/configurations`;
      /** @type {TunnelConfig} 当前读取的远程配置。 */
      const config =
        (await api("GET", configPath, token, undefined, tunnelAccess))
          ?.config ?? {};
      /** @type {IngressRule|undefined} 无需重写即可使用的入口规则。 */
      const route = existingRoute(config.ingress ?? [], host, service);
      console.log(`隧道入口：${route ? "已有匹配规则" : "待配置"}`);
    } else {
      if (!selected.name) {
        await api(
          "GET",
          `/accounts/${account}/cfd_tunnel?per_page=1`,
          token,
          undefined,
          tunnelAccess,
        );
      }
      console.log("目标隧道：待创建。");
    }
    if (accessOptions.mode === "access") {
      await prepareAccess({
        host,
        account,
        port,
        auth: token,
        options: accessOptions,
        needsConsent: false,
      });
      console.log("Access：找到匹配应用及允许登录的策略。");
    }
    if (repairDeleted) return `DNS 当前指向 ${moveFrom}，正式运行时会自动修复`;
    if (moveFrom) return `DNS 当前指向 ${moveFrom}，正式运行时需确认迁移`;
    return record ? "DNS 已指向目标隧道" : "DNS 尚未设置";
  });
  console.log("自检不会验证写入权限或公网可达性，也不会修改配置。");
  if (failed) process.exitCode = 1;
}

/** 通过本机 MCP 握手识别协议，不凭端口猜测。 */
async function isLocalMcp(service) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 1500);
  const matches = value => value?.jsonrpc === "2.0" && value.id === 1 &&
    typeof value.result?.protocolVersion === "string";
  try {
    const response = await fetch(`${service}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "initialize",
        params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "cfpub", version: manifest.version } },
      }),
      redirect: "manual",
      signal: controller.signal,
    });
    if (!response.ok) return false;
    const type = response.headers.get("content-type")?.split(";", 1)[0];
    if (type === "application/json") return matches(await response.json());
    if (type !== "text/event-stream") return false;
    let buffer = "";
    const decoder = new TextDecoder();
    for await (const chunk of response.body) {
      buffer += decoder.decode(chunk, { stream: true });
      for (let end; (end = buffer.indexOf("\n")) >= 0;) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 1);
        if (line.startsWith("data:") && line.slice(5).trim() && matches(JSON.parse(line.slice(5))))
          return true;
      }
      if (buffer.length > 65536) return false;
    }
    return false;
  } catch {
    return false;
  } finally {
    clearTimeout(timeout);
    controller.abort();
  }
}

function parseHostname(value) {
  const host = value?.toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253 || !hostPattern.test(host))
    throw new Error("请用 -H 或 --hostname 提供完整域名，例如 app.example.com。");
  return host;
}

/**
 * 解析命令行，处理帮助和版本，并执行自检或发布。
 * @returns {Promise<void>} 当前命令执行结束。
 */
async function main() {
  if (process.argv[2] === "mcp")
    return listMcpEndpoints(process.argv.slice(3));
  if (process.argv[2] === "mcp-headers")
    return showMcpHeaders(process.argv.slice(3));
  /** @type {boolean} 是否执行只读自检。 */
  const checkOnly = process.argv[2] === "check";
  /** @type {{values: CliValues}} 去掉子命令后的解析选项。 */
  const { values } = parseArgs({
    args: process.argv.slice(checkOnly ? 3 : 2),
    options: {
      hostname: { type: "string", short: "H" },
      port: { type: "string", short: "p" },
      origin: { type: "string", default: "127.0.0.1" },
      "create-tunnel": { type: "string" },
      "replace-token": { type: "boolean" },
      access: { type: "boolean" },
      mcp: { type: "boolean" },
      "access-team": { type: "string" },
      "access-aud": { type: "string" },
      public: { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" },
    },
  });
  if (values.help) {
    console.log(help);
    return;
  }
  if (values.version) {
    console.log(manifest.version);
    return;
  }
  if (checkOnly && values["replace-token"])
    throw new Error("check 是只读自检，不能与 --replace-token 同用。");
  if (values.mcp && (checkOnly || values.access || values["access-team"] !== undefined ||
      values["access-aud"] !== undefined || values.public))
    throw new Error("--mcp 仅用于发布，不能与 check、--public 或其他 Access 选项同用。");
  const host = parseHostname(values.hostname);
  /** @type {number} 源站端口的数值。 */
  const port = Number(values.port);
  if (!/^\d+$/.test(values.port ?? "") || port < 1 || port > 65535)
    throw new Error("请用 -p 提供 1–65535 之间的端口。");
  if (!originPattern.test(values.origin))
    throw new Error("--origin 必须是主机名或 IPv4 地址，不带协议和端口。");
  /** @type {CloudflareIds} 环境变量提供的显式账号、区域及隧道 ID。 */
  const { CF_ACCOUNT_ID, CF_ZONE_ID, CF_TUNNEL_ID } = process.env;
  /** @type {string|undefined} 去除首尾空白的显式隧道名。 */
  const tunnelName = values["create-tunnel"]?.trim();
  if (tunnelName === "")
    throw new Error("--create-tunnel 需要非空的隧道名称。");
  if (tunnelName && CF_TUNNEL_ID)
    throw new Error("--create-tunnel 和 CF_TUNNEL_ID 只能二选一。");
  /** @type {boolean} 是否使用了至少一项手动 Access 参数。 */
  const explicitAccess =
    values["access-team"] !== undefined || values["access-aud"] !== undefined;
  if (values.public && (values.access || explicitAccess)) {
    throw new Error("--public 不能与 Access 选项同用。");
  }
  /** @type {AccessIdentity|undefined} 通过校验的手动 Access 配置。 */
  let access;
  if (explicitAccess) {
    if (values.access)
      throw new Error("--access 不能与 --access-team、--access-aud 同用。");
    /** @type {string|undefined} 用户指定的团队名和应用 AUD，未通过校验前可能缺失。 */
    const team = values["access-team"],
      aud = values["access-aud"];
    if (!teamPattern.test(team ?? "") || !audPattern.test(aud ?? "")) {
      throw new Error(
        "请成对提供 --access-team（仅团队名）和 --access-aud（Access 应用的 64 位十六进制 AUD）。",
      );
    }
    access = { team, aud };
  }
  /** @type {boolean} 是否由 cfpub 自管隧道和本机连接器。 */
  const local = !tunnelName && !CF_TUNNEL_ID;
  /** @type {boolean} 当前模式是否支持配置 Access 回源验证。 */
  const accessSupported = local && values.origin === "127.0.0.1";
  if ((values.access || explicitAccess || values.mcp) && !accessSupported) {
    throw new Error(
      "此 Access 配置要求使用默认回源地址 127.0.0.1 和 cfpub 自管隧道。",
    );
  }
  /** @type {IdCheck} 待校验的环境变量名称、值及格式。 */
  for (const [name, value, pattern] of [
    ["CF_ACCOUNT_ID", CF_ACCOUNT_ID, idPattern],
    ["CF_ZONE_ID", CF_ZONE_ID, idPattern],
    ["CF_TUNNEL_ID", CF_TUNNEL_ID, uuidPattern],
  ]) {
    if (value && !pattern.test(value)) throw new Error(`${name} 格式不正确。`);
  }
 
  /** @type {string} 提供给 cloudflared 的 HTTP 源站地址。 */
  const service = `http://${values.origin}:${port}`;
  /** @type {AccessOptions} 汇总后的访问模式、支持情况及手动配置。 */
  const accessOptions = {
    mode: values.mcp ? "mcp" : values.access
      ? "access"
      : explicitAccess
        ? "manual"
        : values.public
          ? "public"
          : undefined,
    supported: accessSupported,
    manual: access,
  };
  if (checkOnly) {
    return selfCheck({
      host,
      service,
      local,
      zoneId: CF_ZONE_ID,
      accountId: CF_ACCOUNT_ID,
      tunnelName,
      tunnelId: CF_TUNNEL_ID,
      accessOptions,
      port,
    });
  }
  if (local) {
    await checkLocalService(service);
    await requireCloudflared();
  }
  if (accessSupported && !accessOptions.mode && await isLocalMcp(service)) {
    accessOptions.mode = "mcp";
    console.error("检测到本机 /mcp，使用 Cloudflare Access 服务令牌保护。");
  }
  /** @type {boolean} 令牌创建表单是否需要预填 Access 读取权限。 */
  const prefillAccess = accessSupported && !values.public && !explicitAccess;
  /** @type {AuthState} 发布流程共享的 API 认证状态。 */
  const token = await resolveToken(values["replace-token"], prefillAccess, true, accessOptions.mode === "mcp");
  /** @type {ZoneScope} 验证令牌后确定的区域和账号范围。 */
  let scope;
  for (;;) {
    try {
      scope = await resolveZone(host, CF_ZONE_ID, CF_ACCOUNT_ID, token);
      break;
    } catch (error) {
      if (!(error instanceof ZoneSetupError) || !isInteractive()) throw error;
      console.error(error.message);
      await enterToken(token);
    }
  }
  /** @type {ZoneScope} 发布使用的区域和账号 ID。 */
  const { zone, account } = scope;
  /** @type {DnsRecord[]} 发布前读取的同名 DNS 记录。 */
  const records = await readDnsRecords(host, zone, token);
  /** @type {TunnelSelection} 已解析的目标隧道。 */
  const tunnel = await resolveTunnel(account, token, tunnelName, CF_TUNNEL_ID);
  /** @type {DnsPlan} DNS 的创建、复用或迁移计划。 */
  const dnsPlan = await inspectDns({
    host,
    account,
    tunnel: tunnel.id,
    tunnelName: tunnel.name,
    token,
    records,
    local,
  });
  /** @type {string} 发布完成后使用的隧道 ID。 */
  const id = await publish({
    host,
    service,
    port,
    account,
    tunnelName: tunnel.name,
    zone,
    token,
    dnsPlan,
    accessOptions,
  });
  /** @type {string|undefined} 仅启动本机连接器时获取的隧道令牌。 */
  const connectorToken = local
    ? await api(
        "GET",
        `/accounts/${account}/cfd_tunnel/${id}/token`,
        token,
        undefined,
        tunnelAccess,
      )
    : undefined;
  if (token.remember) {
    await rememberToken(token.token);
    console.error("新 API 令牌已保存到本机。");
  }
  console.log(`https://${host} → ${service}`);
  if (tunnelName) {
    console.error(
      `如果 ${JSON.stringify(tunnelName)} 还没有连接器，请在能访问 ${service} 的机器上，按 Cloudflare Zero Trust（https://one.dash.cloudflare.com/）的「网络 → 连接器 → Cloudflare 隧道」页面指引运行 cloudflared。`,
    );
  }
  if (local) await runConnector(connectorToken);
}

try {
  await main();
} catch (error) {
  /** @type {string} 参数解析错误附带的帮助提示。 */
  const hint = error.code?.startsWith("ERR_PARSE_ARGS_")
    ? "参数有误，请查看 --help。"
    : "";
  console.error(`cfpub: ${hint}${error.message}`);
  process.exitCode = 1;
}
