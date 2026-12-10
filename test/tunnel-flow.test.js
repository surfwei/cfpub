import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const account = 'a'.repeat(32);
const zone = 'b'.repeat(32);
const current = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
const destination = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
const host = 'browser.example.com';
const service = 'http://127.0.0.1:9010';
const name = 'cfpub-local';
const cli = fileURLToPath(new URL('../cli.js', import.meta.url));

const mcpSecret = 'fixture-mcp-secret';
const mcpHeaders = {
  'CF-Access-Client-Id': 'fixture-client-id',
  'CF-Access-Client-Secret': mcpSecret,
};

async function installFixture({ account, zone, current, destination, host, service, name, scenario, interactive, check, platform, connector, mcpHeaders, bicRef }) {
  const childProcess = (await import('node:child_process')).default;
  const http = (await import('node:http')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const { EventEmitter } = await import('node:events');
  let sourceChecks = 0;
  http.request = (url, options, respond) => {
    if (url !== service || options.method !== 'HEAD') throw new Error('unexpected source request');
    const req = new EventEmitter();
    req.end = () => {
      if (scenario === 'setup' && ++sourceChecks === 1) req.emit('error', new Error('ECONNREFUSED'));
      else respond({ resume() {} });
    };
    return req;
  };
  let connectorChecks = 0;
  childProcess.spawnSync = (command, args) => {
    if (args[0] !== '--version') {
      if (check) throw new Error('self-check tried to open a browser');
      return { status: 0 };
    }
    if (command !== connector) throw new Error(`unexpected connector version command: ${command}`);
    if (scenario === 'connector-missing' || (scenario === 'setup' && ++connectorChecks === 1)) {
      return { status: null, error: { code: 'ENOENT' } };
    }
    return { status: 0 };
  };
  childProcess.spawn = (command, args) => {
    if (check) throw new Error('self-check tried to start a connector');
    if (command !== connector || args.join(' ') !== 'tunnel run') {
      throw new Error(`unexpected connector launch: ${command} ${args.join(' ')}`);
    }
    const child = new EventEmitter();
    child.kill = signal => child.emit('exit', null, signal);
    queueMicrotask(() => process.emit('SIGTERM', 'SIGTERM'));
    return child;
  };
  syncBuiltinESMExports();
  if (platform) Object.defineProperty(process, 'platform', { value: platform });
  if (interactive) {
    process.stdin.isTTY = true;
    process.stderr.isTTY = true;
  }

  const tunnels = `/client/v4/accounts/${account}/cfd_tunnel`;
  const dns = `/client/v4/zones/${zone}/dns_records`;
  const record = { id: 'dns', type: 'CNAME', proxied: true, content: `${current}.cfargotunnel.com` };
  const first = ['first', 'setup', 'config-raced', 'mcp-first', 'mcp-append', 'mcp-conflict', 'mcp-denied'].includes(scenario);
  const selected = ['reuse', 'renew', 'no-route', 'mcp-repeat', 'mcp-drift'].includes(scenario) ? current : destination;
  const access = `/client/v4/accounts/${account}/access`;
  const aud = 'c'.repeat(64);
  const mcp = scenario.startsWith('mcp-');
  const deleted = scenario.startsWith('mcp-deleted');
  const appName = `cfpub MCP ${host}`;
  const app = { id: 'app', name: appName, type: 'self_hosted', domain: host, aud };
  const policy = { id: 'policy', name: appName, decision: 'non_identity', include: [{ service_token: { token_id: 'service-token' } }] };
  const rulesets = `/client/v4/zones/${zone}/rulesets`;
  const protectedOrigin = { httpHostHeader: '127.0.0.1:9010', access: { required: true, teamName: 'team', audTag: [aud] } };
  const bicRule = { ref: bicRef, action: 'set_config', expression: `(http.host eq "${host}" and http.request.uri.path eq "/mcp")`, action_parameters: { bic: false }, enabled: true };
  let dnsReads = 0, appChecks = 0, policyChecks = 0, configReads = 0;
  const denied = () => Response.json({ success: false, errors: [{ code: 1001, message: 'Not authorized' }] }, { status: 401 });
  globalThis.fetch = async (url, options) => {
    if (url === `${service}/mcp` && !check) {
      if (scenario !== 'mcp-first' && !deleted) return new Response(null, { status: 404 });
      if (options.method !== 'POST' || JSON.parse(options.body).method !== 'initialize')
        throw new Error('unexpected MCP probe');
      return new Response('data: \n\ndata: {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}\n\n', {
        headers: { 'Content-Type': 'text/event-stream' },
      });
    }
    if (check && options.method !== 'GET') {
      console.error(`UNEXPECTED_REQUEST ${options.method} ${url}`);
      throw new Error('self-check sent a mutation');
    }
    const path = new URL(url).pathname;
    const key = `${options.method} ${path}`;
    const ok = result => Response.json({ success: true, result });
    switch (key) {
      case `GET ${dns}`:
        dnsReads++;
        if (first) return ok([]);
        return ok((scenario === 'raced' || scenario === 'mcp-deleted-raced') && dnsReads > 1 || scenario === 'patch-raced' && dnsReads > 2
          ? [{ ...record, proxied: false }] : [record]);
      case `GET ${tunnels}`:
        return ok(first || ['different', 'raced', 'patch-raced'].includes(scenario)
          ? [{ id: destination, name, config_src: 'cloudflare' }]
          : []);
      case `POST ${tunnels}`:
        if (!deleted) throw new Error('unexpected tunnel creation');
        console.error('TUNNEL_CREATE');
        return ok({ id: destination, name, config_src: 'cloudflare' });
      case `GET ${tunnels}/${current}`:
        if (scenario === 'denied' || (scenario === 'renew' && options.headers.Authorization !== 'Bearer new-token')) {
          return denied();
        }
        if (deleted) return ok({ id: current, name: scenario === 'mcp-deleted-foreign' ? 'previous' : name,
          config_src: 'cloudflare', deleted_at: '2026-01-02T00:00:00Z' });
        return ok({ id: current, name: selected === current ? name : 'previous', config_src: 'cloudflare' });
      case `GET ${access}/apps`:
        if (mcp) return ok(scenario === 'mcp-conflict'
          ? [{ ...app, name: 'other app', domain: `${host}/mcp` }]
          : first ? [] : [app]);
        return ok(++appChecks === 1 ? [] : [{ id: 'app', type: 'self_hosted', domain: host, aud }]);
      case `GET ${access}/apps/app/policies`:
        if (mcp) return ok(scenario === 'mcp-drift' ? [policy, { decision: 'bypass' }] : [policy]);
        return ok(++policyChecks === 1 ? [{ decision: 'bypass' }] : policyChecks === 2 ? [] : [{ decision: 'allow' }]);
      case `GET ${access}/policies`:
        return ok([]);
      case `POST ${access}/service_tokens`:
        if (scenario === 'mcp-denied') {
          return Response.json({ success: false, errors: [{ code: 1010, error: 'auth.forbidden' }] }, { status: 403 });
        }
        console.error('CREATE_SERVICE_TOKEN');
        return ok({ id: 'service-token', client_id: mcpHeaders['CF-Access-Client-Id'], client_secret: mcpHeaders['CF-Access-Client-Secret'] });
      case `POST ${access}/policies`:
        console.error(`CREATE_POLICY ${options.body}`);
        return ok(policy);
      case `POST ${access}/apps`:
        console.error(`CREATE_APP ${options.body}`);
        return ok(app);
      case `GET ${rulesets}`:
        return ok(scenario === 'mcp-first' ? [] : [{ id: 'config', kind: 'zone', phase: 'http_config_settings' }]);
      case `GET ${rulesets}/config`:
        return ok({ rules: scenario === 'mcp-append' ? [{ ref: 'unrelated' }] : [bicRule] });
      case `POST ${rulesets}`:
        console.error(`CREATE_RULESET ${options.body}`);
        return ok({});
      case `POST ${rulesets}/config/rules`:
        console.error(`APPEND_RULE ${options.body}`);
        return ok({});
      case `GET ${access}/organizations`:
        return ok({ auth_domain: 'team.cloudflareaccess.com' });
      case `GET ${tunnels}/${selected}/configurations`:
        if (scenario === 'config-raced' && ++configReads > 1) {
          return ok({ config: { ingress: [{ hostname: host, service: 'http://elsewhere:9010' }] } });
        }
        return ok({ config: { ingress: first || scenario === 'no-route' ? [] : [
          mcp ? { hostname: host, service, originRequest: protectedOrigin } : { hostname: host, service },
        ] } });
      case `PUT ${tunnels}/${selected}/configurations`:
        console.error(`INGRESS ${JSON.stringify(JSON.parse(options.body).config.ingress[0])}`);
        return ok({});
      case `GET ${tunnels}/${selected}/token`:
        return ok('fixture-connector-token');
      case `POST ${dns}`:
        console.error(`DNS_CREATE ${JSON.parse(options.body).content}`);
        return ok(record);
      case `PATCH ${dns}/${record.id}`:
        if (scenario === 'patch-raced' && options.headers.Authorization !== 'Bearer new-token') return denied();
        console.error(`DNS_PATCH ${JSON.parse(options.body).content}`);
        return ok(record);
      default:
        console.error(`UNEXPECTED_REQUEST ${key}`);
        throw new Error('unexpected Cloudflare request');
    }
  };
}

async function run(t, scenario, {
  steps = [], args = [], env = {}, check = false, empty = false, terminal = steps.length > 0,
  platform, connector = 'cloudflared',
} = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'cfpub-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = join(dir, 'cfpub');
  await mkdir(config);
  const managedFile = join(config, `${account}.managed-tunnel`);
  if (!empty) await writeFile(managedFile, name);
  const tokenFile = join(config, 'api-token');
  await writeFile(tokenFile, 'previous-token');
  const mcpFile = join(config, `${account}-${host}.mcp.json`);
  if (['mcp-repeat', 'mcp-drift'].includes(scenario) || scenario.startsWith('mcp-deleted'))
    await writeFile(mcpFile, JSON.stringify({ id: 'service-token', headers: mcpHeaders }), { mode: 0o600 });
  const bicRef = `cfpub_mcp_${createHash('sha256').update(host).digest('hex')}`;
  const preload = `(${installFixture})(${JSON.stringify({
    account, zone, current, destination, host, service, name, scenario, interactive: terminal, check, platform, connector,
    mcpHeaders, bicRef,
  })});`;
  const child = spawn(process.execPath, [
    '--import', `data:text/javascript,${encodeURIComponent(`await ${preload}`)}`,
    cli, ...(check ? ['check'] : []), '-H', host, '-p', '9010', ...args,
  ], {
    env: { ...process.env, NODE_OPTIONS: '', CF_API_TOKEN: '', CF_ACCOUNT_ID: account,
      CF_ZONE_ID: zone, CF_TUNNEL_ID: '', CFPUB_CLOUDFLARED: '', XDG_CONFIG_HOME: dir, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
    timeout: 5000,
  });
  let stdout = '';
  let stderr = '';
  let cursor = 0, sent = 0;
  child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
  child.stderr.setEncoding('utf8').on('data', chunk => {
    stderr += chunk;
    const step = steps[sent];
    if (!step) return;
    const index = stderr.indexOf(step[0], cursor);
    if (index === -1) return;
    cursor = index + step[0].length;
    if (++sent === steps.length) child.stdin.end(step[1]);
    else child.stdin.write(step[1]);
  });
  if (!steps.length) child.stdin.end();
  const [code] = await once(child, 'close');
  assert.doesNotMatch(stderr, /UNEXPECTED_REQUEST/);
  assert.equal(sent, steps.length, stderr);
  if (empty) await assert.rejects(readFile(managedFile), { code: 'ENOENT' });
  return { code, stdout, stderr, token: await readFile(tokenFile, 'utf8'), mcpFile };
}

const tokenStep = ['输入不显示', 'new-token\n'];
const moveStep = ['输入 move', 'move\n'];

test('令牌表单使用 Cloudflare 隧道预填键；明确公开时不申请 Access 读取权限', async t => {
  for (const args of [[], ['--public']]) {
    const { code, stderr } = await run(t, 'denied', { args, steps: [['输入不显示', '\n']] });
    assert.equal(code, 1);
    const url = new URL(stderr.match(/https:\/\/dash\.cloudflare\.com\/profile\/api-tokens\?\S+/)[0]);
    const permissions = JSON.parse(url.searchParams.get('permissionGroupKeys'));
    assert.deepEqual(permissions.slice(0, 3), [
      { key: 'zone', type: 'read' }, { key: 'dns', type: 'edit' }, { key: 'argotunnel', type: 'edit' },
    ]);
    assert.match(stderr, /账号级「Cloudflare 隧道：编辑」/);
    const access = permissions.filter(({ key }) => key === 'access' || key === 'access_acct');
    if (args.length) {
      assert.deepEqual(access, []);
    } else {
      assert.deepEqual(access, [{ key: 'access', type: 'read' }, { key: 'access_acct', type: 'read' }]);
      assert.match(stderr, /访问：应用和策略/);
      assert.match(stderr, /访问：组织、身份提供者和组/);
    }
  }
});

test('隧道查询无权访问且取消更换：不迁移，也不替换旧令牌', async t => {
  const { code, stderr, token } = await run(t, 'denied', {
    args: ['--replace-token'], steps: [tokenStep, ['输入不显示', '\n']],
  });
  assert.equal(code, 1);
  assert.match(stderr, /HTTP 401.*Not authorized.*Cloudflare Tunnel Edit/s);
  assert.doesNotMatch(stderr, /输入 move|DNS_PATCH|new-token/);
  assert.equal(token, 'previous-token');
});

test('同一次运行中换令牌，确认并复用 DNS 当前指向的隧道', async t => {
  const { code, stdout, stderr, token } = await run(t, 'renew', { steps: [tokenStep] });
  assert.equal(code, 143, stderr);
  assert.equal(stdout.trim(), `https://${host} → ${service}`);
  assert.doesNotMatch(stderr, /输入 public|输入 move|DNS_PATCH|new-token/);
  assert.equal(token, 'new-token');
});

test('环境变量提供的令牌在交互更换后只对当前运行生效', async t => {
  const { code, stderr, token } = await run(t, 'renew', {
    steps: [tokenStep], env: { CF_API_TOKEN: 'env-token' },
  });
  assert.equal(code, 143, stderr);
  assert.match(stderr, /本次更换只对当前命令生效/);
  assert.equal(token, 'previous-token');
});

test('首次发布：补齐源站和连接器，等到 Access 应用和策略就绪才创建 DNS', async t => {
  const { code, stderr } = await run(t, 'setup', {
    steps: [
      ['重新检查；输入 q 取消', '\n'],
      ['重新检查；输入 q 取消', '\n'],
      ['输入 public', '\n'],
      ['输入 token 更换令牌', '\n'],
      ['输入 token 更换令牌', '\n'],
      ['输入 token 更换令牌', '\n'],
    ],
  });
  assert.equal(code, 143, stderr);
  assert.match(stderr, /无法访问源站.*找不到 cloudflared.*没有自托管 Access 应用.*Bypass.*还没有允许登录的策略/s);
  const rule = JSON.parse(stderr.match(/^INGRESS (.+)$/m)[1]);
  assert.deepEqual(rule.originRequest, {
    httpHostHeader: '127.0.0.1:9010', access: { required: true, teamName: 'team', audTag: ['c'.repeat(64)] },
  });
  assert.match(stderr, /INGRESS .*DNS_CREATE/s);
});

test('MCP 首次配置：专用 Service Auth、回源验证、仅 /mcp 的例外，之后才写 DNS', async t => {
  for (const scenario of ['mcp-first', 'mcp-append']) {
    const { code, stdout, stderr, mcpFile } = await run(t, scenario, { args: scenario === 'mcp-first' ? [] : ['--mcp'] });
    assert.equal(code, 143, stderr);
    assert.match(stderr, /CREATE_SERVICE_TOKEN.*CREATE_POLICY.*CREATE_APP.*INGRESS.*(?:CREATE_RULESET|APPEND_RULE).*DNS_CREATE/s);
    const policy = JSON.parse(stderr.match(/^CREATE_POLICY (.+)$/m)[1]);
    assert.equal(policy.decision, 'non_identity');
    assert.deepEqual(policy.include, [{ service_token: { token_id: 'service-token' } }]);
    const app = JSON.parse(stderr.match(/^CREATE_APP (.+)$/m)[1]);
    assert.equal(app.domain, host);
    assert.deepEqual(app.policies, [{ id: 'policy', precedence: 1 }]);
    const ingress = JSON.parse(stderr.match(/^INGRESS (.+)$/m)[1]);
    assert.deepEqual(ingress.originRequest.access, { required: true, teamName: 'team', audTag: ['c'.repeat(64)] });
    const rule = scenario === 'mcp-first'
      ? JSON.parse(stderr.match(/^CREATE_RULESET (.+)$/m)[1]).rules[0]
      : JSON.parse(stderr.match(/^APPEND_RULE (.+)$/m)[1]);
    assert.equal(rule.expression, `(http.host eq "${host}" and http.request.uri.path eq "/mcp")`);
    assert.deepEqual(rule.action_parameters, { bic: false });
    assert.equal((await stat(mcpFile)).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(await readFile(mcpFile, 'utf8')).headers, mcpHeaders);
    assert.doesNotMatch(stdout + stderr, /fixture-mcp-secret/);
  }
});

test('MCP 重启不轮换凭据；既有应用冲突或新增 Bypass 时不发布', async t => {
  for (const [scenario, message] of [['mcp-repeat', /MCP 客户端地址/], ['mcp-conflict', /不会接管/], ['mcp-drift', /必须只有一条专用/]]) {
    const { code, stderr, mcpFile } = await run(t, scenario, { args: ['--mcp'] });
    assert.equal(code, scenario === 'mcp-repeat' ? 143 : 1, stderr);
    assert.match(stderr, message);
    assert.doesNotMatch(stderr, /CREATE_|INGRESS|DNS_PATCH|APPEND_RULE/);
    if (scenario === 'mcp-repeat') {
      assert.deepEqual(JSON.parse(await readFile(mcpFile, 'utf8')).headers, mcpHeaders);
    } else {
      assert.doesNotMatch(stderr, /正在启动 cloudflared/);
    }
  }
});

test('MCP API 令牌缺少 Service Tokens 写权限时不会发布', async t => {
  const retry = await run(t, 'mcp-denied', {
    args: ['--mcp', '--replace-token'],
    steps: [tokenStep, ['输入不显示', '\n']],
  });
  assert.equal(retry.code, 1);
  assert.equal(retry.stderr.match(/已打开 API 令牌表单/g)?.length, 1);
  const url = new URL(retry.stderr.match(/https:\/\/dash\.cloudflare\.com\/profile\/api-tokens\?\S+/)[0]);
  const permissions = JSON.parse(url.searchParams.get('permissionGroupKeys'));
  assert.deepEqual(permissions, [
    { key: 'zone', type: 'read' }, { key: 'dns', type: 'edit' }, { key: 'argotunnel', type: 'edit' },
    { key: 'access', type: 'edit' }, { key: 'access_acct', type: 'read' },
    { key: 'access_service_token', type: 'edit' }, { key: 'config_settings', type: 'edit' },
  ]);
  const firstPrompt = retry.stderr.split('请粘贴 Cloudflare API 令牌', 1)[0];
  assert.match(firstPrompt, /Access: Service Tokens → Edit[\s\S]*Config Rules → Edit/);
  assert.match(retry.stderr, /auth\.forbidden[\s\S]*不再打开新表单/);
  assert.equal(retry.token, 'previous-token');
  const { code, stderr, mcpFile } = await run(t, 'mcp-denied', { args: ['--mcp'] });
  assert.equal(code, 1);
  assert.match(stderr, /1010: auth\.forbidden.*Access: Service Tokens Write/s);
  assert.doesNotMatch(stderr, /CREATE_|INGRESS|DNS_PATCH|APPEND_RULE|正在启动 cloudflared/);
  await assert.rejects(stat(mcpFile), { code: 'ENOENT' });
});

test('Windows 缺少连接器时给出 PowerShell 安装与重开提示，取消不会发布', async t => {
  const { code, stderr } = await run(t, 'connector-missing', {
    platform: 'win32', steps: [['重新检查；输入 q 取消', 'q\n']],
  });
  assert.equal(code, 1);
  assert.match(stderr, /winget install --id Cloudflare\.cloudflared --exact.*新的 PowerShell.*已取消发布/s);
  assert.doesNotMatch(stderr, /brew install|DNS_CREATE|INGRESS|正在启动 cloudflared/);
});

test('Linux 和 macOS 自检各自给出安装步骤且不等待输入', async t => {
  for (const [platform, hint, other] of [
    ['linux', /pkg\.cloudflare\.com.*apt install cloudflared.*dnf install cloudflared/s, /winget|brew install/],
    ['darwin', /brew install cloudflared/, /winget|apt install/],
  ]) {
    const { code, stderr } = await run(t, 'connector-missing', { platform, check: true, terminal: true });
    assert.equal(code, 1);
    assert.match(stderr, hint);
    assert.doesNotMatch(stderr, other);
    assert.doesNotMatch(stderr, /按回车/);
  }
});

test('自检和发布支持不在 PATH 中、路径含空格的连接器', async t => {
  const connector = 'C:\\Program Files\\Cloudflare\\cloudflared.exe';
  const options = { platform: 'win32', connector, env: { CFPUB_CLOUDFLARED: connector } };
  const checked = await run(t, 'reuse', { ...options, check: true });
  assert.equal(checked.code, 0, checked.stderr);
  const published = await run(t, 'reuse', options);
  assert.equal(published.code, 143, published.stderr);
  assert.equal(published.stdout.trim(), `https://${host} → ${service}`);

  const missing = await run(t, 'connector-missing', { ...options, check: true });
  assert.equal(missing.code, 1);
  assert.ok(missing.stderr.includes(`CFPUB_CLOUDFLARED 指定的 ${JSON.stringify(connector)}`), missing.stderr);
  assert.doesNotMatch(missing.stderr, /winget/);
});

test('首次发布取消时不创建规则或 DNS；非交互模式必须显式选择访问方式', async t => {
  const cancelled = await run(t, 'first', { steps: [['输入 public', 'q\n']] });
  assert.equal(cancelled.code, 1);
  assert.doesNotMatch(cancelled.stderr, /INGRESS|DNS_CREATE/);

  const noChoice = await run(t, 'first');
  assert.equal(noChoice.code, 1);
  assert.match(noChoice.stderr, /明确指定访问方式/);
  assert.doesNotMatch(noChoice.stderr, /输入 public|INGRESS|DNS_CREATE/);

  const allowed = await run(t, 'first', { args: ['--public'] });
  assert.equal(allowed.code, 143, allowed.stderr);
  assert.match(allowed.stderr, /DNS_CREATE/);
});

test('已有 DNS 但没有入口：不能把首次开放服务当成重启', async t => {
  const { code, stderr } = await run(t, 'no-route');
  assert.equal(code, 1);
  assert.match(stderr, /明确指定访问方式/);
  assert.doesNotMatch(stderr, /INGRESS|DNS_CREATE|DNS_PATCH/);
});

test('选择访问方式期间入口规则变了，不覆盖别人写入的配置', async t => {
  const { code, stderr } = await run(t, 'config-raced', { steps: [['输入 public', 'public\n']] });
  assert.equal(code, 1);
  assert.match(stderr, /隧道入口已变化，未覆盖/);
  assert.doesNotMatch(stderr, /INGRESS|DNS_CREATE/);
});

test('非交互模式遇到权限不足时不打开令牌引导', async t => {
  const { code, stderr } = await run(t, 'denied');
  assert.equal(code, 1);
  assert.match(stderr, /HTTP 401.*--replace-token/s);
  assert.doesNotMatch(stderr, /请粘贴|输入 move|DNS_PATCH/);
});

test('从另一条隧道迁移：允许公开后，仍须另外输入 move', async t => {
  const cancelled = await run(t, 'different', { steps: [['输入 public', 'public\n'], ['输入 move', '\n']] });
  assert.equal(cancelled.code, 1);
  assert.match(cancelled.stderr, /输入 move.*已取消 DNS 迁移/s);
  assert.doesNotMatch(cancelled.stderr, /DNS_PATCH/);

  const approved = await run(t, 'different', { args: ['--public'], steps: [moveStep] });
  assert.equal(approved.code, 143, approved.stderr);
  assert.ok(approved.stderr.includes(`DNS_PATCH ${destination}.cfargotunnel.com`), approved.stderr);
});

test('裸命令重建已删除的自管 MCP 隧道，保留凭据并修复原 CNAME', async t => {
  const { code, stderr, mcpFile } = await run(t, 'mcp-deleted');
  assert.equal(code, 143, stderr);
  assert.match(stderr, /将自动修复 DNS.*TUNNEL_CREATE.*INGRESS.*DNS_PATCH/s);
  assert.ok(stderr.includes(`DNS_PATCH ${destination}.cfargotunnel.com`));
  assert.doesNotMatch(stderr, /输入 move|DNS_CREATE|CREATE_SERVICE_TOKEN|CREATE_APP/);
  assert.deepEqual(JSON.parse(await readFile(mcpFile, 'utf8')).headers, mcpHeaders);
  const checked = await run(t, 'mcp-deleted', { check: true });
  assert.equal(checked.code, 0, checked.stderr);
  assert.match(checked.stdout, /正式运行时会自动修复/);
});

test('重建不覆盖其他已删除隧道的 DNS，也不覆盖启动期间修改的记录', async t => {
  for (const [scenario, reason] of [
    ['mcp-deleted-foreign', /在交互终端中运行并确认/],
    ['mcp-deleted-raced', /DNS 记录发生了变化，未覆盖/],
  ]) {
    const { code, stderr } = await run(t, scenario);
    assert.equal(code, 1, stderr);
    assert.match(stderr, reason);
    assert.doesNotMatch(stderr, /DNS_PATCH|DNS_CREATE|正在启动 cloudflared/);
  }
});

test('无法确认归属的已删除隧道可在同一次运行确认迁移', async t => {
  const { code, stderr } = await run(t, 'mcp-deleted-foreign', { steps: [moveStep] });
  assert.equal(code, 143, stderr);
  assert.match(stderr, /输入 move.*TUNNEL_CREATE.*INGRESS.*DNS_PATCH/s);
});

test('迁移时及更换令牌后重新核对 DNS，记录已改变就不覆盖', async t => {
  for (const scenario of ['raced', 'patch-raced']) {
    const { code, stderr } = await run(t, scenario, {
      args: ['--public'],
      steps: scenario === 'raced' ? [moveStep] : [moveStep, tokenStep],
    });
    assert.equal(code, 1);
    assert.match(stderr, /DNS 记录发生了变化，未覆盖/);
    assert.doesNotMatch(stderr, /DNS_PATCH/);
  }
});

test('自检不发布，不创建本机隧道状态，即使在交互终端也不弹表单', async t => {
  const fresh = await run(t, 'first', { check: true, empty: true, terminal: true });
  assert.equal(fresh.code, 0, fresh.stderr);
  assert.match(fresh.stdout, /目标隧道：待创建/);
  assert.match(fresh.stdout, /DNS 尚未设置/);
  assert.doesNotMatch(fresh.stderr, /输入 public|请粘贴|启动 cloudflared/);
  assert.equal(fresh.token, 'previous-token');

  const denied = await run(t, 'denied', { check: true, terminal: true });
  assert.equal(denied.code, 1);
  assert.match(denied.stderr, /Cloudflare 读取和配置检查.*HTTP 401/s);
  assert.doesNotMatch(denied.stderr, /输入 move|请粘贴/);
});

test('自检继续报告其他检查项，不因源站不可达而跳过全部检查', async t => {
  const result = await run(t, 'setup', { check: true, terminal: true });
  assert.equal(result.code, 1);
  assert.match(result.stderr, /失败：源站.*失败：cloudflared/s);
  assert.match(result.stdout, /通过：Cloudflare 读取和配置检查/);
  assert.doesNotMatch(result.stderr, /重新检查；输入 q/);
});

test('mcp-headers 按域名读取本机请求头，多个账号时不猜测', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'cfpub-headers-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const folder = join(dir, 'cfpub');
  const runHeaders = (hostname, selectedAccount = '') => spawnSync(process.execPath, [
    cli, ...(hostname === undefined ? ['mcp'] : ['mcp-headers', '-H', hostname]),
  ], {
    env: { ...process.env, NODE_OPTIONS: '', CF_API_TOKEN: '', CF_ACCOUNT_ID: selectedAccount, XDG_CONFIG_HOME: dir },
    encoding: 'utf8',
    timeout: 2000,
  });
  const missing = runHeaders(host);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /本机没有.*MCP 凭据/);
  assert.equal(missing.stdout, '');
  assert.deepEqual(JSON.parse(runHeaders(undefined).stdout), []);

  await mkdir(folder);
  const file = join(folder, `${account}-${host}.mcp.json`);
  await writeFile(file, JSON.stringify({ id: 'local-id', headers: { ...mcpHeaders, Authorization: 'not-exported' } }));
  await writeFile(join(folder, `${zone}-other.example.com.mcp.json`), '{}');
  const found = runHeaders(`${host.toUpperCase()}.`);
  assert.equal(found.status, 0, found.stderr);
  assert.deepEqual(JSON.parse(found.stdout), mcpHeaders);

  const second = { ...mcpHeaders, 'CF-Access-Client-Id': 'second-account-client' };
  await writeFile(join(folder, `${zone}-${host}.mcp.json`), JSON.stringify({ id: 'second-id', headers: second }));
  await rm(join(folder, `${zone}-other.example.com.mcp.json`));
  await writeFile(join(folder, 'api-token'), 'not-an-mcp-header');
  const all = runHeaders(undefined, account);
  assert.equal(all.status, 0, all.stderr);
  assert.deepEqual(JSON.parse(all.stdout), [
    { url: `https://${host}/mcp`, accountId: account, headers: mcpHeaders },
    { url: `https://${host}/mcp`, accountId: zone, headers: second },
  ]);
  const ambiguous = runHeaders(host);
  assert.equal(ambiguous.status, 1);
  assert.match(ambiguous.stderr, /多个账号.*CF_ACCOUNT_ID/);
  assert.equal(ambiguous.stdout, '');
  const selected = runHeaders(host, account.toUpperCase());
  assert.equal(selected.status, 0, selected.stderr);
  assert.deepEqual(JSON.parse(selected.stdout), mcpHeaders);

  await writeFile(file, `invalid json ${mcpSecret}`);
  const corrupt = runHeaders(host, account);
  assert.equal(corrupt.status, 1);
  assert.match(corrupt.stderr, /MCP 凭据文件无效/);
  assert.doesNotMatch(corrupt.stderr, /fixture-mcp-secret/);
  assert.equal(corrupt.stdout, '');
});
