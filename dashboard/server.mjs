// Atomic-Lab C2 Web Console — local-only backend (127.0.0.1), proxies C2 HTTPS API, never exposes token to browser.
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LAB = path.resolve(__dirname, '..');
const PORT = Number(process.env.C2_UI_PORT || 3088);
const HOST = '127.0.0.1';
const WORKER_PID_FILE = path.join(__dirname, 'worker.pid');
const WORKER_LOG = path.join(__dirname, 'worker.log');

function readCreds() {
  const out = {};
  try {
    for (const line of fs.readFileSync(path.join(LAB, 'lab-credentials.txt'), 'utf8').split(/\r?\n/)) {
      const m = /^([A-Za-z0-9_.\-]+)\s*=\s*(.*)$/.exec(line);
      if (m) out[m[1]] = m[2].trim();
    }
  } catch (e) { /* ignore */ }
  return out;
}
let creds = readCreds();
const apiBase = creds['api.base_url'] || 'https://127.0.0.1:8443';
const up = new URL(apiBase);

function c2(method, apiPath, bodyObj, tokenOverride) {
  return new Promise((resolve, reject) => {
    const body = bodyObj === undefined ? null : Buffer.from(JSON.stringify(bodyObj));
    const headers = { Accept: 'application/json' };
    const token = tokenOverride || creds['api.token'];
    if (token) headers.Authorization = 'Bearer ' + token;
    if (body) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = body.length; }
    const req = https.request({ host: up.hostname, port: up.port || 443, path: apiPath, method, headers, rejectUnauthorized: false, timeout: 8000 }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch { /* keep text */ }
        resolve({ status: res.statusCode, json, text });
      });
    });
    req.on('timeout', () => req.destroy(new Error('upstream timeout')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function listOf(j, key) {
  if (!j) return [];
  if (Array.isArray(j)) return j;
  if (Array.isArray(j[key])) return j[key];
  if (Array.isArray(j.data)) return j.data;
  return [];
}

function readLogs(limit = 80) {
  const out = [];
  try {
    const lines = fs.readFileSync(path.join(LAB, 'c2.log'), 'utf8').split(/\r?\n/).filter(Boolean);
    for (const line of lines.slice(-limit)) {
      try {
        const j = JSON.parse(line);
        out.push({ time: j.time, level: j.level, msg: j.msg, component: j.component, agent_id: j.agent_id, remote: j.remote, arch: j.arch, version: j.version, err: j.err, raw: line });
      } catch { out.push({ time: '', level: 'INFO', msg: line, raw: line }); }
    }
  } catch { /* ignore */ }
  return out.reverse();
}

function tailText(file, lines = 60) {
  try { return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).slice(-lines).join('\n'); }
  catch { return ''; }
}

function pidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

function workerStatus() {
  let pid = null;
  try { pid = Number(fs.readFileSync(WORKER_PID_FILE, 'utf8').trim()); } catch { /* none */ }
  const running = !!(pid && Number.isFinite(pid) && pidAlive(pid));
  return { running, pid: running ? pid : null, worker_id: 'worker-1', allowed_cidrs: '127.0.0.1/32', artifact: 'artifacts/agent-bootstrapped-linux-amd64', log: tailText(WORKER_LOG, 30) };
}

function startWorker(opts = {}) {
  creds = readCreds();
  const cur = workerStatus();
  if (cur.running) return { ...cur, already: true };
  const allowed = String(opts.allowed_cidrs || '127.0.0.1/32').trim();
  if (!allowed) throw new Error('allowed_cidrs is required (fail-closed)');
  const workerId = String(opts.worker_id || 'worker-1').trim();
  const artifact = String(opts.artifact || 'artifacts/agent-bootstrapped-linux-amd64').trim();
  if (!fs.existsSync(path.join(LAB, artifact))) throw new Error('artifact not found: ' + artifact);
  const password = creds['vm.root_password'] || '';
  const token = creds['api.token'] || '';
  if (!password || !token) throw new Error('lab credentials missing root password or api token');
  const args = ['-rpc-url', 'https://127.0.0.1:7443', '-rpc-cert', 'certs/worker.crt', '-rpc-key', 'certs/worker.key', '-rpc-ca', 'certs/internal-ca.crt',
    '-worker-id', workerId, '-allowed-cidrs', allowed, '-username', 'root', '-artifact', artifact,
    '-api-url', 'https://127.0.0.1:8443', '-api-ca', 'certs/c2-server.crt', '-artifact-pub', 'secrets/artifact-signing.pub',
    '-cred-stop-on-success', '-poll', '500ms', '-heartbeat', '10s'];
  if (opts.protected_ips) args.push('-protected-ips', String(opts.protected_ips));
  const env = { ...process.env, ATOMIC_LAB_PASSWORD: password, ATOMIC_API_TOKEN: token };
  const logfd = fs.openSync(WORKER_LOG, 'a');
  fs.writeSync(logfd, `\n[${new Date().toISOString()}] starting worker_id=${workerId} allowed_cidrs=${allowed} artifact=${artifact}\n`);
  const child = spawn(path.join(LAB, 'bin', 'propagator-worker.exe'), args, { cwd: LAB, env, detached: true, stdio: ['ignore', logfd, logfd], windowsHide: true });
  child.unref();
  fs.writeFileSync(WORKER_PID_FILE, String(child.pid));
  fs.closeSync(logfd);
  return { running: true, pid: child.pid, worker_id: workerId, allowed_cidrs: allowed, artifact };
}

function stopWorker() {
  const cur = workerStatus();
  if (!cur.running) { try { fs.unlinkSync(WORKER_PID_FILE); } catch { /* ignore */ } return { running: false, stopped: false }; }
  spawnSync('taskkill', ['/PID', String(cur.pid), '/T', '/F'], { windowsHide: true });
  try { fs.unlinkSync(WORKER_PID_FILE); } catch { /* ignore */ }
  return { running: false, stopped: true, pid: cur.pid };
}

function createJob(opts = {}) {
  const name = String(opts.name || '').trim();
  const mode = String(opts.mode || 'credential').trim();
  const cidrs = String(opts.cidrs || '').trim();
  const targets = String(opts.targets || '').trim();
  if (!name) throw new Error('name is required');
  if (!cidrs && !targets) throw new Error('cidrs or targets is required');
  if (!['credential', 'exploit', 'auto'].includes(mode)) throw new Error('mode must be credential, exploit or auto');
  const args = ['create-job', '-db', path.join(LAB, 'data', 'c2.sqlite3'), '-name', name, '-mode', mode,
    '-protocol', String(opts.protocol || 'ssh'), '-ports', String(opts.ports || '22'), '-concurrency', String(Math.max(1, parseInt(opts.concurrency || '1', 10) || 1)),
    '-check-only=' + (opts.check_only === false ? 'false' : 'true'), '-max-exploit-attempts', String(Math.max(1, parseInt(opts.max_exploit_attempts || '1', 10) || 1)),
    '-created-by', 'web-console', '-profile', String(opts.profile || 'lab')];
  if (cidrs) args.push('-cidrs', cidrs);
  if (targets) args.push('-targets', targets);
  if (opts.plugin_ids) args.push('-plugin-ids', String(opts.plugin_ids));
  if (opts.artifact_path) args.push('-artifact-path', String(opts.artifact_path));
  if (opts.remote_path) args.push('-remote-path', String(opts.remote_path));
  const r = spawnSync(path.join(LAB, 'bin', 'c2-tool.exe'), args, { cwd: LAB, encoding: 'utf8', timeout: 20000, windowsHide: true });
  const out = ((r.stdout || '') + (r.stderr || '')).trim();
  if (r.status !== 0) throw new Error(out || 'create-job failed with exit ' + r.status);
  const m = /id=(\S+)/.exec(out);
  return { ok: true, id: m ? m[1] : '', output: out };
}

function send(res, status, obj, type = 'application/json; charset=utf-8') {
  const buf = Buffer.isBuffer(obj) ? obj : Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj));
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', 'Content-Length': buf.length });
  res.end(buf);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > 2 * 1024 * 1024) { reject(new Error('body too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(new Error('invalid JSON')); } });
    req.on('error', reject);
  });
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

/* ---------- GeoIP: local/private fast path + cached public lookup (ipwho.is) ---------- */
const GEO_CACHE_FILE = path.join(__dirname, 'geo-cache.json');
let geoCache = {};
try { geoCache = JSON.parse(fs.readFileSync(GEO_CACHE_FILE, 'utf8')) || {}; } catch { geoCache = {}; }
const geoInflight = new Map();

function isPrivateIP(ip) {
  if (!ip) return true;
  ip = String(ip).replace(/^::ffff:/, '');
  if (ip === '::1' || ip === '0.0.0.0' || ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.')) return true;
  if (ip.startsWith('169.254.') || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  const m = /^172\.(\d+)\./.exec(ip);
  if (m && +m[1] >= 16 && +m[1] <= 31) return true;
  const m2 = /^100\.(\d+)\./.exec(ip);
  if (m2 && +m2[1] >= 64 && +m2[1] <= 127) return true;
  return false;
}
function flagFromCC(cc) {
  cc = String(cc || '').toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) return '🌐';
  return String.fromCodePoint(...[...cc].map(ch => 0x1F1E6 + ch.charCodeAt(0) - 65));
}
function saveGeoCache() { try { fs.writeFileSync(GEO_CACHE_FILE, JSON.stringify(geoCache)); } catch { /* ignore */ } }
function publicGeo(ip) {
  return new Promise((resolve) => {
    const url = 'https://ipwho.is/' + encodeURIComponent(ip) + '?fields=success,country,country_code,region,city,connection';
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    const req = https.get(url, { headers: { 'User-Agent': 'AtomicLab-Dashboard/1.0', 'Accept': 'application/json' }, timeout: 3500 }, (res) => {
      let b = '';
      res.setEncoding('utf8');
      res.on('data', c => { if (b.length < 65536) b += c; });
      res.on('end', () => {
        try {
          const j = JSON.parse(b);
          if (j.success === true && j.country_code) {
            const out = { code: String(j.country_code).toUpperCase(), country: j.country || j.country_code, flag: flagFromCC(j.country_code), region: j.region || '', city: j.city || '', isp: (j.connection && j.connection.isp) || '', kind: 'public', source: 'ipwho.is' };
            geoCache[ip] = { ts: Date.now(), geo: out }; saveGeoCache(); finish(out);
          } else finish(null);
        } catch { finish(null); }
      });
    });
    req.on('timeout', () => { req.destroy(); finish(null); });
    req.on('error', () => finish(null));
  });
}
async function geoFor(ip) {
  if (!ip) return { code: '', country: '未知', flag: '🌐', region: '', city: '', isp: '', kind: 'unknown' };
  ip = String(ip).replace(/^::ffff:/, '');
  if (isPrivateIP(ip)) {
    const loop = ip.startsWith('127.') || ip === '::1';
    return { code: 'LAN', country: loop ? '本地 / 内网' : '内网 / LAN', flag: loop ? '🏠' : '🖥', region: loop ? '回环地址 · QEMU SLIRP' : '私有地址', city: '', isp: '', kind: loop ? 'local' : 'private', source: 'local' };
  }
  const c = geoCache[ip];
  if (c && Date.now() - c.ts < 24 * 3600 * 1000) return c.geo;
  if (geoInflight.has(ip)) return geoInflight.get(ip);
  const p = publicGeo(ip).then(g => {
    if (g) return g;
    const neg = { code: '', country: '未知', flag: '🌐', region: '', city: '', isp: '', kind: 'unknown', source: 'ipwho.is' };
    geoCache[ip] = { ts: Date.now() - (24 * 3600 * 1000) + 5 * 60 * 1000, geo: neg }; saveGeoCache();
    return neg;
  }).finally(() => geoInflight.delete(ip));
  geoInflight.set(ip, p);
  return p;
}

async function overview() {
  creds = readCreds();
  const [health, metrics, agents, tasks, jobs, assets, findings] = await Promise.all([
    c2('GET', '/api/v1/healthz').catch(e => ({ status: 0, json: { status: 'unreachable', error: e.message } })),
    c2('GET', '/api/v1/metrics').catch(() => null),
    c2('GET', '/api/v1/agents').catch(() => null),
    c2('GET', '/api/v1/tasks').catch(() => null),
    c2('GET', '/api/v1/propagation/jobs').catch(() => null),
    c2('GET', '/api/v1/assets').catch(() => null),
    c2('GET', '/api/v1/findings').catch(() => null),
  ]);
  const agentList = listOf(agents && agents.json, 'agents');
  await Promise.all(agentList.map(async a => { try { a.geo = await geoFor(a.source_ip); } catch { a.geo = { code: '', country: '未知', flag: '🌐', kind: 'unknown' }; } }));
  // A single failed /healthz call does not mean the API is offline: some collection endpoints may still answer.
  // Keep c2.status raw for API compatibility and expose this independent reachability signal for the UI health strip.
  const reachableSources = [metrics, agents, tasks, jobs, assets, findings].filter(r => r && Number(r.status) > 0).length;
  return {
    collected_at: Math.floor(Date.now() / 1000),
    c2: { status: health.json && health.json.status || 'unknown', healthHttp: health.status, apiReachable: reachableSources > 0, reachableSources },
    metrics: metrics && metrics.json || null,
    agents: agentList,
    tasks: listOf(tasks && tasks.json, 'tasks'),
    jobs: listOf(jobs && jobs.json, 'jobs'),
    assets: listOf(assets && assets.json, 'assets'),
    findings: listOf(findings && findings.json, 'findings'),
    logs: readLogs(80),
    worker: workerStatus(),
    api: { base: apiBase, token_scopes: creds['api.token_scopes'] || '', token_expires: creds['api.token_expires'] || '' },
  };
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, `http://${HOST}:${PORT}`);
    const p = u.pathname;
    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      return send(res, 200, fs.readFileSync(path.join(__dirname, 'index.html')), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/overview') {
      return send(res, 200, await overview());
    }
    if (req.method === 'GET' && p === '/api/logs') {
      return send(res, 200, { logs: readLogs(200) });
    }
    if (req.method === 'POST' && p === '/api/task') {
      const body = await readBody(req);
      if (!body.type || !body.target_selector) return send(res, 400, { error: 'type and target_selector are required' });
      const r = await c2('POST', '/api/v1/tasks', body);
      return send(res, r.status, r.json || { raw: r.text });
    }
    if (req.method === 'GET' && p === '/api/worker/status') {
      return send(res, 200, workerStatus());
    }
    if (req.method === 'POST' && p === '/api/worker/start') {
      const body = await readBody(req);
      return send(res, 200, startWorker(body));
    }
    if (req.method === 'POST' && p === '/api/worker/stop') {
      return send(res, 200, stopWorker());
    }
    if (req.method === 'POST' && p === '/api/propagation/job') {
      const body = await readBody(req);
      return send(res, 200, createJob(body));
    }
    if (req.method === 'POST' && /^\/api\/task\/[^/]+\/cancel$/.test(p)) {
      const id = decodeURIComponent(p.split('/')[3]);
      const r = await c2('POST', `/api/v1/tasks/${encodeURIComponent(id)}/cancel`, {});
      return send(res, r.status, r.json || { raw: r.text });
    }
    // read-only passthrough for other C2 GET endpoints
    if (req.method === 'GET' && p.startsWith('/c2/')) {
      const r = await c2('GET', '/api/v1/' + p.slice(4) + u.search);
      return send(res, r.status, r.json || { raw: r.text });
    }
    if (p === '/favicon.ico') { res.writeHead(204); return res.end(); }
    // static
    const file = path.join(__dirname, path.normalize(p).replace(/^([/\\])+/, ''));
    if (file.startsWith(__dirname) && fs.existsSync(file) && fs.statSync(file).isFile()) {
      return send(res, 200, fs.readFileSync(file), MIME[path.extname(file)] || 'application/octet-stream');
    }
    send(res, 404, { error: 'not found' });
  } catch (e) {
    send(res, 502, { error: e.message });
  }
});
server.listen(PORT, HOST, () => console.log(`[${new Date().toISOString()}] Atomic-Lab C2 Console on http://${HOST}:${PORT}`));
