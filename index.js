
'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const net = require('net');
const { spawn, execFileSync } = require('child_process');
const https = require('https');
const WebSocket = require('ws');

const app = express();
const CLOUDFLARE_CONFIG = process.env.NEXUS_CLOUDFLARED_CONFIG || path.join(__dirname, 'cloudflare', '.cloudflared', 'config.yml');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'nexus-data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

const MANAGED_PORT_KEYS = ['panelRelayPort', 'backendPort', 'xhttpRelayPort', 'xrayPort'];
const MANAGED_PORT_MIN = 10000;
const MANAGED_PORT_MAX = 60000;

function randomManagedPort(excluded = []) {
  const used = new Set(excluded.map(Number));
  for (let attempt = 0; attempt < 2000; attempt++) {
    const port = crypto.randomInt(MANAGED_PORT_MIN, MANAGED_PORT_MAX + 1);
    if (!used.has(port)) return port;
  }
  throw new Error('Unable to allocate a unique managed port.');
}

function createManagedPorts() {
  const ports = {};
  for (const key of MANAGED_PORT_KEYS) ports[key] = randomManagedPort(Object.values(ports));
  return ports;
}

function isValidManagedPorts(value) {
  if (!value || typeof value !== 'object') return false;
  const values = MANAGED_PORT_KEYS.map(key => Number(value[key]));
  return values.every(port => Number.isInteger(port) && port >= MANAGED_PORT_MIN && port <= MANAGED_PORT_MAX) && new Set(values).size === MANAGED_PORT_KEYS.length;
}

function normalizeManagedPorts(value) {
  if (isValidManagedPorts(value)) return Object.fromEntries(MANAGED_PORT_KEYS.map(key => [key, Number(value[key])]));
  return createManagedPorts();
}

function persistManagedPorts(patch) {
  const d = readData();
  const next = { ...d.settings.transport.managedPorts, ...patch };
  if (!isValidManagedPorts(next)) throw new Error('Managed port allocation is invalid or contains duplicates.');
  d.settings.transport.managedPorts = next;
  writeData(d);
  return next;
}

function initialData() {
  return {
    users: [],
    configs: [],
    settings: {
      panelName: 'NEXUS',
      wsPath: '/ws',
      host: process.env.PROXY_HOST || '',
      address: process.env.PROXY_ADDRESS || process.env.PROXY_HOST || '',
      port: Number(process.env.PROXY_PORT || 443),
      tls: true,
      transport: {
        xrayPath: path.join(__dirname, 'bin', 'xray-26.1.23'),
        managedPorts: createManagedPorts(),
        argoDomain: 'altraux.ispot4u89.dpdns.org'
      }
    },
    usage: {
      note: 'WebSocket VLESS traffic is counted by this Node.js backend.',
      totalBytes: 0
    },
    security: null
  };
}

function writeData(data) {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
  try {
    fs.chmodSync(DB_FILE, 0o600);
  } catch {}
}

function readData() {
  try {
    const d = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const base = initialData();
    const savedTransport = (d.settings && d.settings.transport) || {};
    const managedPorts = normalizeManagedPorts(savedTransport.managedPorts);
    const out = {
      ...base,
      ...d,
      users: Array.isArray(d.users) ? d.users : [],
      configs: Array.isArray(d.configs) ? d.configs : [],
      settings: {
        ...base.settings,
        ...(d.settings || {}),
        transport: {
          ...base.settings.transport,
          xrayPath: savedTransport.xrayPath || base.settings.transport.xrayPath,
          argoDomain: FIXED_XHTTP_HOST,
          managedPorts
        }
      },
      usage: { ...base.usage, ...(d.usage || {}) }
    };
    if (!isValidManagedPorts(savedTransport.managedPorts) || savedTransport.argoToken || savedTransport.cloudflaredPath || savedTransport.xhttpPort !== undefined || savedTransport.mode !== undefined) {
      writeData(out);
    }

    if (out.security) {
      if (!Array.isArray(out.security.admins) || !out.security.admins.length) {
        out.security.admins = [{
          id: 'super-admin-legacy',
          username: 'admin',
          role: 'superadmin',
          passwordSalt: out.security.passwordSalt,
          passwordHash: out.security.passwordHash,
          createdAt: out.security.createdAt || new Date().toISOString()
        }];
      }

      const ownerId =
        out.security.admins.find(a => a.role === 'superadmin')?.id ||
        out.security.admins[0].id;

      let changed = false;

      out.users = out.users.map(u => {
        if (u.ownerId) return u;
        changed = true;
        return { ...u, ownerId };
      });

      out.configs = out.configs.map(c => {
        if (c.ownerId) return c;
        changed = true;
        return { ...c, ownerId };
      });

      if (changed) writeData(out);
    }

    return out;
  } catch {
    return initialData();
  }
}

if (!fs.existsSync(DB_FILE)) writeData(initialData());

app.disable('x-powered-by');
app.set('trust proxy', true);
app.use(express.json({ limit: '10mb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

const sessions = new Map();

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function cookieValue(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) {
      try {
        return decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        return '';
      }
    }
  }
  return '';
}

function makeSecretPath() {
  return '/' + crypto.randomBytes(24).toString('base64url');
}

function getSecurity() {
  return readData().security;
}

function isSecureRequest(req) {
  return req.secure || req.headers['x-forwarded-proto'] === 'https';
}

function setSessionCookie(req, res, token, clear = false) {
  const security = getSecurity();
  const cookiePath = security?.adminPath ? security.adminPath + '/' : '/';
  const parts = [
    `nexus_session=${clear ? '' : token}`,
    'HttpOnly',
    'SameSite=Strict',
    `Path=${cookiePath}`
  ];

  if (clear) parts.push('Max-Age=0');
  if (isSecureRequest(req)) parts.push('Secure');

  res.setHeader('Set-Cookie', parts.join('; '));
}

function auth(req, res, next) {
  const token = cookieValue(req, 'nexus_session');
  const session = token && sessions.get(token);

  if (session) {
    const d = readData();
    const admin = d.security?.admins?.find(a => a.id === session.adminId);

    if (admin) {
      req.admin = {
        id: admin.id,
        username: admin.username,
        role: admin.role
      };
      return next();
    }

    sessions.delete(token);
  }

  return res.status(401).json({ error: 'Authentication required' });
}

function requireSuperAdmin(req, res, next) {
  if (req.admin?.role !== 'superadmin') {
    return res.status(403).json({ error: 'Super administrator permission required.' });
  }
  next();
}

function getPanelHostname(req) {
  const raw = String(req.hostname || req.get('host') || '')
    .trim()
    .toLowerCase();

  const hostname = raw
    .replace(/:\d+$/, '')
    .replace(/[^a-z0-9.-]/g, '');

  return hostname && hostname.length <= 253 ? hostname : '';
}

function makeLink(user, settings, panelHostname = '') {
  const domain = panelHostname || settings.host || '';
  const query = new URLSearchParams();

  query.set('encryption', 'none');
  query.set('security', settings.tls ? 'tls' : 'none');

  if (settings.tls) {
    query.set('sni', domain);
    query.set('insecure', '0');
    query.set('allowInsecure', '0');
  }

  query.set('type', 'ws');
  query.set('host', domain);
  query.set('path', settings.wsPath || '/ws');

  return `vless://${user.uuid}@${domain}:${settings.port}?${query.toString()}#${encodeURIComponent('NEXUS-' + user.name + '-WS')}`;
}

const XRAY_PINNED_VERSION = '26.1.23';
const XRAY_RELEASE_TAG = `v${XRAY_PINNED_VERSION}`;
const XRAY_ASSET_NAME = 'Xray-linux-64.zip';
const XRAY_ARCHIVE_SHA256 = '85b23d6556f6fba9b7503c4f5ae567644af23004053e1f847ea267aec9ae4e71';
const XRAY_MANAGED_PATH = path.join(__dirname, 'bin', `xray-${XRAY_PINNED_VERSION}`);
const XRAY_RELEASE_BASE = `https://github.com/XTLS/Xray-core/releases/download/${XRAY_RELEASE_TAG}`;
const FIXED_XHTTP_HOST = String(
  process.env.NEXUS_PUBLIC_HOST || 'altraux.ispot4u89.dpdns.org'
).trim().toLowerCase();

const transportRuntime = {
  xray: null,
  status: 'stopped',
  error: '',
  startedAt: null,
  activeUuids: [],
  xraySpawned: false,
  restartTimer: null,
  restartAttempts: [],
  forceRotateXrayPort: false,
  installerBusy: false,
  installStatus: 'not_installed',
  installedVersion: '',
  installError: ''
};

function transportConfig() {
  return readData().settings.transport || {};
}

function validLocalBinary(file) {
  if (!file || !path.isAbsolute(file)) return false;
  try { return fs.accessSync(file, fs.constants.X_OK) === undefined && fs.statSync(file).isFile(); }
  catch { return false; }
}

function xhttpLink(user, host, port, pathValue) {
  if (!host) return '';
  const q = new URLSearchParams({ encryption: 'none', security: 'tls', sni: host, type: 'xhttp', path: pathValue, mode: 'auto' });
  if (port !== 443) q.set('port', String(port));
  return `vless://${user.uuid}@${host}:${port}?${q.toString()}#${encodeURIComponent('NEXUS-' + user.name + '-XHTTP')}`;
}

function buildXrayConfig() {
  const d = readData();
  const t = d.settings.transport || {};
  const port = Number(t.managedPorts?.xrayPort);
  const clients = d.users.filter(u => u.enabled && Date.parse(u.expiresAt) > Date.now()).map(u => ({ id: u.uuid, email: `nexus-${u.id}` }));
  return {
    log: { loglevel: 'none' },
    inbounds: [{
      tag: 'nexus-xhttp-in', listen: '127.0.0.1', port, protocol: 'vless',
      settings: { clients, decryption: 'none' },
      streamSettings: { network: 'xhttp', security: 'none', xhttpSettings: { path: '/nexus-xhttp', mode: 'auto' } }
    }],
    outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }],
    routing: { rules: [{ type: 'field', ip: ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'], outboundTag: 'block' }] }
  };
}

function downloadHttps(url, destination, redirects = 5) {
  return new Promise((resolve, reject) => {
    const request = https.get(url, { headers: { 'User-Agent': 'NEXUS-Xray-Pinned-Installer', 'Accept': 'application/octet-stream' } }, response => {
      if ([301, 302, 303, 307, 308].includes(response.statusCode) && response.headers.location && redirects > 0) {
        response.resume();
        return resolve(downloadHttps(new URL(response.headers.location, url).toString(), destination, redirects - 1));
      }
      if (response.statusCode !== 200) { response.resume(); return reject(new Error(`Download failed with HTTP ${response.statusCode}.`)); }
      const output = fs.createWriteStream(destination, { mode: 0o600 });
      response.pipe(output);
      output.once('finish', () => output.close(resolve));
      output.once('error', reject);
    });
    request.setTimeout(120000, () => request.destroy(new Error('Download timed out.')));
    request.once('error', reject);
  });
}

function xrayVersion(binary) {
  try {
    const output = execFileSync(binary, ['version'], { encoding: 'utf8', timeout: 10000, stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, GOMAXPROCS: '1' } });
    const match = output.match(/\b(\d+\.\d+\.\d+)\b/);
    return match ? match[1] : '';
  } catch { return ''; }
}

function refreshInstalledVersion() {
  const d = readData();
  const candidate = d.settings.transport.xrayPath || XRAY_MANAGED_PATH;
  const version = validLocalBinary(candidate) ? xrayVersion(candidate) : '';
  transportRuntime.installedVersion = version;
  if (!transportRuntime.installerBusy) transportRuntime.installStatus = version === XRAY_PINNED_VERSION ? 'installed' : (version ? 'version_mismatch' : 'not_installed');
  return version;
}

async function installPinnedXray() {
  if (transportRuntime.installerBusy) throw new Error('Xray installation is already running.');
  transportRuntime.installerBusy = true;
  transportRuntime.installStatus = 'downloading';
  transportRuntime.installError = '';
  const tempDir = path.join(DATA_DIR, `.xray-install-${process.pid}`);
  const archive = path.join(tempDir, XRAY_ASSET_NAME);
  const digestFile = archive + '.dgst';
  try {
    if (process.platform !== 'linux' || process.arch !== 'x64') throw new Error('The pinned installer currently supports Linux x86_64 only.');
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.mkdirSync(tempDir, { recursive: true, mode: 0o700 });
    await downloadHttps(`${XRAY_RELEASE_BASE}/${XRAY_ASSET_NAME}`, archive);
    await downloadHttps(`${XRAY_RELEASE_BASE}/${XRAY_ASSET_NAME}.dgst`, digestFile);
    const digestText = fs.readFileSync(digestFile, 'utf8');
    const expected = digestText.match(/(?:SHA2-256|256)\s*=\s*([a-f0-9]{64})\b/i)?.[1]?.toLowerCase();
    if (!expected) throw new Error('Official SHA-256 checksum was not found in the release digest.');
    if (expected !== XRAY_ARCHIVE_SHA256) throw new Error('The official digest does not match the pinned Xray 26.1.23 archive checksum.');
    const actual = crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
    if (actual !== expected) throw new Error('Xray archive SHA-256 verification failed.');
    transportRuntime.installStatus = 'verifying';
    execFileSync('unzip', ['-oq', archive, 'xray', '-d', tempDir], { stdio: 'ignore', timeout: 180000 });
    const extracted = path.join(tempDir, 'xray');
    fs.chmodSync(extracted, 0o700);
    if (xrayVersion(extracted) !== XRAY_PINNED_VERSION) throw new Error(`Downloaded binary is not Xray ${XRAY_PINNED_VERSION}.`);
    const config = buildXrayConfig();
    const configPath = path.join(tempDir, 'xray-test.json');
    fs.writeFileSync(configPath, JSON.stringify(config), { mode: 0o600 });
    execFileSync(extracted, ['run', '-test', '-c', configPath], { stdio: 'ignore', timeout: 15000, env: { ...process.env, GOMAXPROCS: '1', XRAY_LOCATION_ASSET: tempDir } });
    fs.mkdirSync(path.dirname(XRAY_MANAGED_PATH), { recursive: true, mode: 0o700 });
    if (transportRuntime.xray) await stopTransportAsync();
    const staged = XRAY_MANAGED_PATH + '.new';
    fs.copyFileSync(extracted, staged);
    fs.chmodSync(staged, 0o700);
    fs.renameSync(staged, XRAY_MANAGED_PATH);
    const d = readData();
    d.settings.transport = { ...d.settings.transport, xrayPath: XRAY_MANAGED_PATH, argoDomain: FIXED_XHTTP_HOST };
    writeData(d);
    transportRuntime.installStatus = 'installed';
    transportRuntime.installedVersion = XRAY_PINNED_VERSION;
    transportRuntime.installError = '';
    await startTransport();
    return { version: XRAY_PINNED_VERSION, path: XRAY_MANAGED_PATH };
  } catch (error) {
    transportRuntime.installStatus = 'error';
    transportRuntime.installError = error.message || 'Xray installation failed.';
    throw error;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
    transportRuntime.installerBusy = false;
  }
}

function stopChild(child) {
  if (!child || child.killed) return;
  try { child.kill('SIGTERM'); } catch {}
  const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, 2500);
  if (timer.unref) timer.unref();
}

function stopTransport() {
  if (transportRuntime.restartTimer) clearTimeout(transportRuntime.restartTimer);
  transportRuntime.restartTimer = null;
  transportRuntime.status = 'stopping';
  const child = transportRuntime.xray;
  transportRuntime.xray = null;
  transportRuntime.xraySpawned = false;
  stopChild(child);
  transportRuntime.activeUuids = [];
  transportRuntime.startedAt = null;
  transportRuntime.status = 'stopped';
}

function stopTransportAsync() {
  const child = transportRuntime.xray;
  stopTransport();
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise(resolve => {
    const timer = setTimeout(resolve, 1800);
    timer.unref?.();
    child.once('exit', () => { clearTimeout(timer); resolve(); });
  });
}

function scheduleTransportRestart(reason) {
  if (transportRuntime.restartTimer) clearTimeout(transportRuntime.restartTimer);
  const now = Date.now();
  transportRuntime.restartAttempts = transportRuntime.restartAttempts.filter(ts => now - ts < 60000);
  if (transportRuntime.restartAttempts.length >= 5) {
    transportRuntime.status = 'error';
    transportRuntime.error = 'Xray stopped repeatedly. Automatic restart paused; check the XHTTP port and configuration.';
    return;
  }
  transportRuntime.restartAttempts.push(now);
  transportRuntime.status = 'restarting';
  transportRuntime.error = reason;
  transportRuntime.restartTimer = setTimeout(() => {
    transportRuntime.restartTimer = null;
    startTransport().catch(error => {
      transportRuntime.status = 'error';
      transportRuntime.error = error.message || 'Automatic Xray restart failed.';
    });
  }, 1800);
  transportRuntime.restartTimer.unref?.();
}

function canBindLocalPort(port) {
  return new Promise(resolve => {
    const probe = net.createServer();
    probe.once('error', () => resolve(false));
    probe.listen(port, '127.0.0.1', () => probe.close(() => resolve(true)));
  });
}

async function ensureXrayPort(forceRotate = false) {
  const d = readData();
  const current = d.settings.transport.managedPorts;
  const excluded = MANAGED_PORT_KEYS.filter(key => key !== 'xrayPort').map(key => current[key]);
  if (forceRotate) excluded.push(current.xrayPort);
  if (!forceRotate && !excluded.includes(current.xrayPort) && await canBindLocalPort(current.xrayPort)) return current.xrayPort;
  for (let attempt = 0; attempt < 200; attempt++) {
    const candidate = randomManagedPort(excluded);
    if (await canBindLocalPort(candidate)) {
      persistManagedPorts({ xrayPort: candidate });
      return candidate;
    }
  }
  throw new Error('Unable to find a free Xray port in the managed range.');
}

async function startTransport() {
  if (transportRuntime.xray) return;
  const d = readData();
  const t = d.settings.transport || {};
  const binary = t.xrayPath || XRAY_MANAGED_PATH;
  if (!validLocalBinary(binary)) {
    transportRuntime.status = 'not_installed';
    transportRuntime.error = 'Install the pinned Xray 26.1.23 binary from the installer section.';
    refreshInstalledVersion();
    return;
  }
  const version = xrayVersion(binary);
  transportRuntime.installedVersion = version;
  transportRuntime.installStatus = version === XRAY_PINNED_VERSION ? 'installed' : (version ? 'version_mismatch' : 'not_installed');
  if (version !== XRAY_PINNED_VERSION) {
    transportRuntime.status = 'version_mismatch';
    transportRuntime.error = `Only Xray ${XRAY_PINNED_VERSION} is permitted. Found: ${version || 'unknown version'}.`;
    return;
  }
  try {
    await ensureXrayPort(transportRuntime.forceRotateXrayPort);
    transportRuntime.forceRotateXrayPort = false;
  } catch (error) { transportRuntime.status = 'error'; transportRuntime.error = error.message; return; }
  const config = buildXrayConfig();
  transportRuntime.activeUuids = config.inbounds[0].settings.clients.map(client => client.id);
  const configFile = path.join(DATA_DIR, 'xray-xhttp.json');
  fs.writeFileSync(configFile, JSON.stringify(config), { mode: 0o600 });
  try { fs.chmodSync(configFile, 0o600); } catch {}
  try { execFileSync(binary, ['run', '-test', '-c', configFile], { stdio: 'ignore', timeout: 15000, env: { ...process.env, GOMAXPROCS: '1', XRAY_LOCATION_ASSET: DATA_DIR } }); }
  catch { transportRuntime.status = 'error'; transportRuntime.error = 'Xray 26.1.23 rejected the generated XHTTP configuration.'; return; }

  transportRuntime.status = 'starting';
  transportRuntime.error = '';
  transportRuntime.startedAt = new Date().toISOString();
  const xray = spawn(binary, ['run', '-c', configFile], { stdio: ['ignore', 'ignore', 'pipe'], cwd: DATA_DIR, env: { ...process.env, GOMAXPROCS: '1', XRAY_LOCATION_ASSET: DATA_DIR } });
  let xrayErrorText = '';
  xray.stderr?.on('data', chunk => { xrayErrorText = (xrayErrorText + chunk.toString()).slice(-2048); });
  transportRuntime.xray = xray;
  xray.once('spawn', () => {
    if (transportRuntime.xray !== xray) return;
    transportRuntime.xraySpawned = true;
    transportRuntime.status = 'running';
    transportRuntime.error = '';
  });
  xray.once('error', () => {
    if (transportRuntime.xray !== xray) return;
    transportRuntime.xray = null;
    scheduleTransportRestart('Xray process could not be started.');
  });
  xray.once('exit', code => {
    if (transportRuntime.xray !== xray) return;
    transportRuntime.xray = null;
    transportRuntime.xraySpawned = false;
    if (transportRuntime.status !== 'stopping' && transportRuntime.status !== 'stopped') {
      const busy = /address already in use|EADDRINUSE|bind:.*in use/i.test(xrayErrorText);
      if (busy) transportRuntime.forceRotateXrayPort = true;
      scheduleTransportRestart(busy ? 'Xray port was occupied; selecting another random port and retrying.' : `Xray exited (${code === null ? 'unknown' : code}); restarting automatically.`);
    }
  });
}

function restartTransportAfterDataChange() {
  if (transportRuntime.restartTimer) clearTimeout(transportRuntime.restartTimer);
  const wasEnabled = transportRuntime.status !== 'not_installed' && transportRuntime.installStatus === 'installed';
  if (!wasEnabled && !transportRuntime.xray) return;
  stopTransport();
  const timer = setTimeout(() => {
    startTransport().catch(error => { transportRuntime.status = 'error'; transportRuntime.error = error.message; });
  }, 1500);
  timer.unref?.();
}

function transportPublicState(panelHost = '') {
  const t = transportConfig();
  const version = refreshInstalledVersion();
  return {
    status: transportRuntime.status,
    publicHost: panelHost,
    error: transportRuntime.error || managedStartupError,
    startedAt: transportRuntime.startedAt,
    xrayRunning: !!transportRuntime.xray,
    xrayVersion: version,
    requiredVersion: XRAY_PINNED_VERSION,
    installStatus: transportRuntime.installStatus,
    installError: transportRuntime.installError,
    binaryPath: validLocalBinary(t.xrayPath || XRAY_MANAGED_PATH) ? (t.xrayPath || XRAY_MANAGED_PATH) : '',
    managedPortsReady: isValidManagedPorts(t.managedPorts),
    cloudflareConfigReady: cloudflareConfigReady,
    note: 'Four internal ports are allocated randomly and persisted. XHTTP traffic is not included in NEXUS WS quota accounting. Public HTTPS requests to /nexus-xhttp are forwarded to the local Xray XHTTP listener.'
  };
}

const setupHtml = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEXUS Setup</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:#080b14;color:#eef2ff;font:15px/1.6 system-ui}.card{width:min(480px,100%);padding:28px;background:#101626;border:1px solid #27334a;border-radius:18px}input,button{width:100%;padding:12px;margin-top:9px;border-radius:9px;border:1px solid #2a354c;background:#080e1b;color:#eef2ff}button{background:#8b5cf6;color:white;font-weight:bold;cursor:pointer}.muted{color:#8b98b7}.error{color:#fda4af}.result{overflow-wrap:anywhere}
</style>
</head>
<body>
<main class="card">
<h1>NEXUS</h1>
<p class="muted">First-run administrator setup</p>
<form id="form">
<label>Administrator username</label>
<input id="username" value="admin" minlength="3" maxlength="32" required>
<label>Administrator password</label>
<input id="password" type="password" minlength="12" autocomplete="new-password" required>
<label>Confirm password</label>
<input id="confirm" type="password" minlength="12" autocomplete="new-password" required>
<button>Initialize NEXUS</button>
</form>
<p id="message" class="error"></p>
<p id="result" class="result"></p>
</main>
<script>
const $=id=>document.getElementById(id);
fetch('/__nexus_setup/status',{cache:'no-store'}).then(r=>r.json()).then(d=>{
 if(d.initialized){$('form').hidden=true;$('message').textContent='Setup is already complete. Use your saved private URL.'}
}).catch(()=>{});
$('form').addEventListener('submit',async e=>{
 e.preventDefault();$('message').textContent='';
 const username=$('username').value.trim();
 const password=$('password').value;
 if(password!==$('confirm').value){$('message').textContent='Passwords do not match.';return}
 try{
  const r=await fetch('/__nexus_setup/initialize',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password})});
  const d=await r.json();if(!r.ok)throw Error(d.error||'Setup failed');
  $('form').hidden=true;$('message').textContent='Setup complete. Save this private URL:';
  $('result').textContent=d.url;
  const a=document.createElement('a');a.href=d.url;a.textContent='Open NEXUS';a.style.color='#22d3ee';$('result').appendChild(document.createElement('br'));$('result').appendChild(a);
 }catch(err){$('message').textContent=err.message}
});
</script>
</body>
</html>`;

app.get('/__nexus_setup/status', (req, res) => {
  res.json({ initialized: !!getSecurity() });
});

app.post('/__nexus_setup/initialize', (req, res) => {
  const d = readData();

  if (d.security) {
    return res.status(409).json({ error: 'NEXUS has already been initialized.' });
  }

  const username = String(req.body.username || 'admin').trim();
  const password = String(req.body.password || '');

  if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
    return res.status(400).json({ error: 'Username must be 3-32 characters and use letters, numbers, dot, underscore or hyphen.' });
  }

  if (password.length < 12 || password.length > 256) {
    return res.status(400).json({ error: 'Password must be 12-256 characters.' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const adminPath = makeSecretPath();
  const firstAdmin = {
    id: crypto.randomUUID(),
    username,
    role: 'superadmin',
    passwordSalt: salt,
    passwordHash: hashPassword(password, salt),
    createdAt: new Date().toISOString()
  };

  d.security = {
    passwordSalt: salt,
    passwordHash: hashPassword(password, salt),
    adminPath,
    admins: [firstAdmin],
    createdAt: new Date().toISOString()
  };

  d.users = d.users.map(u => ({ ...u, ownerId: u.ownerId || firstAdmin.id }));
  d.configs = d.configs.map(c => ({ ...c, ownerId: c.ownerId || firstAdmin.id }));
  writeData(d);

  const proto = isSecureRequest(req) ? 'https' : 'http';
  res.status(201).json({
    ok: true,
    url: `${proto}://${req.get('host')}${adminPath}/`
  });
});

app.get('/', (req, res) => {
  if (getSecurity()) return res.status(404).type('text').send('Not found');
  res.type('html').send(setupHtml);
});

app.get('/index.html', (req, res) => {
  if (getSecurity()) return res.status(404).type('text').send('Not found');
  res.type('html').send(setupHtml);
});

const panel = express.Router();
panel.use(express.json({ limit: '10mb' }));

panel.post('/api/login', (req, res) => {
  const d = readData();
  const security = d.security;

  if (!security) {
    return res.status(503).json({ error: 'First-run setup is required at the main subdomain.' });
  }

  const username = String(req.body.username || '').trim().toLowerCase();
  const supplied = String(req.body.password || '');
  const admin = (security.admins || []).find(a => String(a.username).toLowerCase() === username);

  if (!admin || !safeEqual(hashPassword(supplied, admin.passwordSalt), admin.passwordHash)) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { adminId: admin.id, createdAt: Date.now() });
  setSessionCookie(req, res, token);

  res.json({
    ok: true,
    admin: { id: admin.id, username: admin.username, role: admin.role }
  });
});

panel.post('/api/logout', auth, (req, res) => {
  sessions.delete(cookieValue(req, 'nexus_session'));
  setSessionCookie(req, res, '', true);
  res.json({ ok: true });
});

panel.get('/api/state', auth, (req, res) => {
  const d = readData();
  const panelHost = getPanelHostname(req);
  const effectiveSettings = { ...d.settings, host: panelHost, address: panelHost, transport: { managed: true } };
  const adminNames = new Map((d.security?.admins || []).map(a => [a.id, a.username]));

  const visibleUsers = req.admin.role === 'superadmin'
    ? d.users
    : d.users.filter(u => u.ownerId === req.admin.id);

  const users = visibleUsers.map(u => ({
    ...u,
    ownerAdminId: u.ownerId || '',
    ownerAdminUsername: adminNames.get(u.ownerId) || 'Unknown admin',
    wsLink: makeLink(u, effectiveSettings, panelHost),
    xhttpLink: transportRuntime.status === 'running' && transportRuntime.activeUuids.includes(u.uuid) ? xhttpLink(u, panelHost, 443, '/nexus-xhttp') : ''
  }));

  res.json({
    panelName: 'NEXUS',
    users,
    currentAdmin: req.admin,
    admins: req.admin.role === 'superadmin'
      ? (d.security.admins || []).map(a => ({
          id: a.id,
          username: a.username,
          role: a.role,
          createdAt: a.createdAt
        }))
      : [],
    settings: effectiveSettings,
    usage: d.usage,
    transport: { ...transportPublicState(getPanelHostname(req)), settings: { managed: true } },
    backend: {
      connected: true,
      label: 'NEXUS WS backend enabled',
      message: 'WebSocket backend is enabled. External reachability depends on hosting WebSocket support.'
    }
  });
});

panel.post('/api/users', auth, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60);
  const quotaGB = Number(req.body.quotaGB);
  const days = Number(req.body.days);
  const customUuid = String(req.body.uuid || '').trim();

  if (!name) return res.status(400).json({ error: 'Enter a user name.' });
  if (!Number.isFinite(quotaGB) || quotaGB < 0.1 || quotaGB > 100000) {
    return res.status(400).json({ error: 'Quota must be between 0.1 and 100000 GB.' });
  }
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    return res.status(400).json({ error: 'Validity must be 1–3650 days.' });
  }
  if (customUuid && !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(customUuid)) {
    return res.status(400).json({ error: 'UUID must be a valid canonical UUID.' });
  }

  const d = readData();
  const requestedOwnerId = req.admin.role === 'superadmin' && req.body.ownerAdminId
    ? String(req.body.ownerAdminId)
    : req.admin.id;

  const validOwner = (d.security?.admins || []).some(a => a.id === requestedOwnerId);
  if (!validOwner) return res.status(400).json({ error: 'Invalid user owner administrator.' });
  if (customUuid && d.users.some(u => String(u.uuid).toLowerCase() === customUuid.toLowerCase())) {
    return res.status(409).json({ error: 'This UUID is already in use.' });
  }

  const now = new Date();
  const user = {
    id: crypto.randomUUID(),
    name,
    uuid: customUuid || crypto.randomUUID(),
    quotaGB,
    usedBytes: 0,
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + days * 86400000).toISOString(),
    enabled: true,
    ownerId: requestedOwnerId
  };

  d.users.unshift(user);
  writeData(d);
  restartTransportAfterDataChange();

  const panelHost = getPanelHostname(req);
  res.status(201).json({
    ...user,
    wsLink: makeLink(user, { ...d.settings, host: panelHost, address: panelHost }, panelHost)
  });
});

panel.patch('/api/users/:id', auth, (req, res) => {
  const d = readData();
  const user = d.users.find(u => u.id === req.params.id);

  if (!user || (req.admin.role !== 'superadmin' && user.ownerId !== req.admin.id)) {
    return res.status(404).json({ error: 'User not found.' });
  }

  if (typeof req.body.enabled === 'boolean') user.enabled = req.body.enabled;
  if (req.body.name !== undefined) user.name = String(req.body.name).trim().slice(0, 60) || user.name;

  if (req.body.quotaGB !== undefined) {
    const quota = Number(req.body.quotaGB);
    if (!Number.isFinite(quota) || quota < 0.1 || quota > 100000) {
      return res.status(400).json({ error: 'Invalid quota.' });
    }
    user.quotaGB = quota;
  }

  if (req.body.resetUsage === true) user.usedBytes = 0;

  writeData(d);
  restartTransportAfterDataChange();
  res.json({ ok: true });
});

panel.delete('/api/users/:id', auth, (req, res) => {
  const d = readData();
  const user = d.users.find(u => u.id === req.params.id);

  if (!user || (req.admin.role !== 'superadmin' && user.ownerId !== req.admin.id)) {
    return res.status(404).json({ error: 'User not found.' });
  }

  d.users = d.users.filter(u => u.id !== req.params.id);
  writeData(d);
  restartTransportAfterDataChange();
  res.json({ ok: true });
});

panel.patch('/api/settings', auth, (req, res) => {
  const d = readData();

  if (req.body.port !== undefined) {
    const port = Number(req.body.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return res.status(400).json({ error: 'Invalid port.' });
    }
    d.settings.port = port;
  }

  writeData(d);
  res.json({ ok: true });
});

panel.post('/api/xray/install', auth, requireSuperAdmin, async (req, res) => {
  try {
    const result = await installPinnedXray();
    res.json({ ok: true, result, transport: transportPublicState(getPanelHostname(req)) });
  } catch (error) {
    res.status(400).json({ error: error.message, transport: transportPublicState(getPanelHostname(req)) });
  }
});
panel.get('/api/transport/status', auth, (req, res) => res.json(transportPublicState(getPanelHostname(req))));

panel.get('/api/backup', auth, (req, res) => {
  const d = readData();
  let exportData = d;

  if (req.admin.role !== 'superadmin') {
    exportData = {
      ...initialData(),
      users: d.users.filter(u => u.ownerId === req.admin.id),
      configs: d.configs.filter(c => c.ownerId === req.admin.id),
      settings: { ...d.settings, transport: { ...d.settings.transport, argoToken: '' } },
      usage: { note: 'Personal backup.', totalBytes: 0 },
      security: null
    };
  }

  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="nexus-backup-${new Date().toISOString().slice(0, 10)}.json"`
  );

  res.send(JSON.stringify({
    format: 'nexus-backup',
    version: 2,
    exportedAt: new Date().toISOString(),
    data: exportData
  }, null, 2));
});

panel.post('/api/restore', auth, requireSuperAdmin, (req, res) => {
  const body = req.body || {};
  const incoming = body.data && typeof body.data === 'object' ? body.data : body;

  if (!incoming || !Array.isArray(incoming.users) ||
      !incoming.settings || typeof incoming.settings !== 'object') {
    return res.status(400).json({ error: 'Invalid backup file. Expected a NEXUS JSON backup.' });
  }

  if (incoming.users.length > 10000 ||
      incoming.users.some(u => !u || typeof u.uuid !== 'string' || !u.id)) {
    return res.status(400).json({ error: 'Backup user data is invalid or exceeds limits.' });
  }

  stopTransport();
  const current = readData();
  const admins = current.security?.admins || [];
  const validIds = new Set(admins.map(a => a.id));
  const superAdminId = admins.find(a => a.role === 'superadmin')?.id || req.admin.id;

  const restored = {
    ...initialData(),
    ...incoming,
    settings: { ...initialData().settings, ...incoming.settings, transport: { ...initialData().settings.transport, ...((incoming.settings && incoming.settings.transport) || {}) } },
    users: incoming.users,
    configs: Array.isArray(incoming.configs) ? incoming.configs.slice(0, 2000) : [],
    security: current.security
  };

  restored.users = restored.users.map(u => ({
    ...u,
    ownerId: validIds.has(u.ownerId) ? u.ownerId : superAdminId,
    usedBytes: Math.max(0, Number(u.usedBytes) || 0)
  }));

  restored.configs = restored.configs.map(c => ({
    ...c,
    ownerId: validIds.has(c.ownerId) ? c.ownerId : req.admin.id
  }));

  restored.usage = {
    ...initialData().usage,
    ...(incoming.usage || {}),
    totalBytes: restored.users.reduce((sum, u) => sum + u.usedBytes, 0)
  };

  restored.settings.transport = {
    xrayPath: current.settings.transport.xrayPath || XRAY_MANAGED_PATH,
    argoDomain: FIXED_XHTTP_HOST,
    managedPorts: current.settings.transport.managedPorts
  };
  writeData(restored);
  restartTransportAfterDataChange();
  res.json({
    ok: true,
    users: restored.users.length,
    configs: restored.configs.length,
    note: 'Current administrator credentials were preserved.'
  });
});

panel.post('/api/admins', auth, requireSuperAdmin, (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');

  if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
    return res.status(400).json({ error: 'Username must be 3-32 characters and use letters, numbers, dot, underscore or hyphen.' });
  }
  if (password.length < 12 || password.length > 256) {
    return res.status(400).json({ error: 'Password must be 12-256 characters.' });
  }

  const d = readData();
  if ((d.security.admins || []).some(a => a.username.toLowerCase() === username.toLowerCase())) {
    return res.status(409).json({ error: 'That administrator username already exists.' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const admin = {
    id: crypto.randomUUID(),
    username,
    role: 'admin',
    passwordSalt: salt,
    passwordHash: hashPassword(password, salt),
    createdAt: new Date().toISOString()
  };

  d.security.admins.push(admin);
  writeData(d);

  res.status(201).json({
    ok: true,
    admin: {
      id: admin.id,
      username: admin.username,
      role: admin.role,
      createdAt: admin.createdAt
    }
  });
});

panel.delete('/api/admins/:id', auth, requireSuperAdmin, (req, res) => {
  const d = readData();
  const target = (d.security.admins || []).find(a => a.id === req.params.id);

  if (!target) return res.status(404).json({ error: 'Administrator not found.' });
  if (target.role === 'superadmin') {
    return res.status(400).json({ error: 'The super administrator cannot be deleted.' });
  }

  const superAdminId = d.security.admins.find(a => a.role === 'superadmin')?.id;
  d.security.admins = d.security.admins.filter(a => a.id !== target.id);

  d.configs = d.configs.filter(c => c.ownerId !== target.id);
  if (superAdminId) {
    d.users = d.users.map(u =>
      u.ownerId === target.id ? { ...u, ownerId: superAdminId } : u
    );
  }

  writeData(d);
  for (const [token, session] of sessions) {
    if (session.adminId === target.id) sessions.delete(token);
  }

  res.json({ ok: true });
});

panel.get('/health', (req, res) => {
  res.json({ ok: true, app: 'NEXUS', version: '1.3.0', mode: 'container' });
});

panel.use((req, res, next) => {
  if (req.method !== 'GET') return next();

  fs.readFile(path.join(PUBLIC_DIR, 'index.html'), 'utf8', (err, html) => {
    if (err) return res.status(500).send('Unable to load NEXUS interface.');
    res.type('html').send(html.replaceAll('__NEXUS_BASE__', req.nexusBase || ''));
  });
});

app.use((req, res, next) => {
  const security = getSecurity();

  if (!security) return next();

  const base = security.adminPath;

  if (req.path === base) return res.redirect(308, base + '/');

  if (req.path === base + '/' || req.path.startsWith(base + '/')) {
    req.nexusBase = base;
    req.url = req.url.slice(base.length) || '/';
    return panel(req, res, next);
  }

  if (req.path.startsWith('/__nexus_setup/')) return next();
  return res.status(404).type('text').send('Not found');
});

app.use((req, res) => {
  if (!getSecurity() && (req.path === '/' || req.path === '/index.html')) {
    return res.type('html').send(setupHtml);
  }
  res.status(404).type('text').send('Not found');
});

/* Keep unexpected application errors from being printed by Express. */
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'Internal server error.' });
});

/* VLESS over WebSocket. TLS terminates at the hosting provider. */
const server = http.createServer(app);

// Separate HTTP listener for the hosting provider.
const upstreamPort = process.env.PORT ? Number(process.env.PORT) : 0;
// The platform proxy reaches this container from outside, so the public
// listener must bind on all interfaces rather than loopback.
const upstreamHost = process.env.IP || '0.0.0.0';

if (process.env.PORT &&
    (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535)) {
  throw new Error('Invalid hosting provider PORT.');
}

const upstreamServer = process.env.PORT
  ? http.createServer((req, res) => {
      let pathname = '';
      try {
        pathname = new URL(req.url, 'http://localhost').pathname;
      } catch {}

      if (pathname === '/nexus-xhttp' || pathname.startsWith('/nexus-xhttp/')) {
        const ports = readData().settings.transport.managedPorts;
        return proxyHttpRequest(ports.xhttpRelayPort)(req, res);
      }

      app(req, res);
    })
  : null;

const wss = new WebSocket.Server({
  noServer: true,
  maxPayload: 2 * 1024 * 1024
});

const pendingUsage = new Map();
let flushBusy = false;

function addUsage(userId, bytes) {
  if (!bytes || bytes < 0) return;
  pendingUsage.set(userId, (pendingUsage.get(userId) || 0) + bytes);
}

function flushUsage() {
  if (flushBusy || pendingUsage.size === 0) return;

  flushBusy = true;
  try {
    const d = readData();

    for (const [id, amount] of pendingUsage.entries()) {
      const user = d.users.find(u => u.id === id);
      if (user) user.usedBytes = Number(user.usedBytes || 0) + amount;
    }

    d.usage.totalBytes = d.users.reduce(
      (sum, u) => sum + Number(u.usedBytes || 0),
      0
    );

    pendingUsage.clear();
    writeData(d);
  } catch {
    /* Intentionally do not write usage errors to stderr. */
  } finally {
    flushBusy = false;
  }
}

const usageTimer = setInterval(flushUsage, 1500);
if (usageTimer.unref) usageTimer.unref();

function accountAllowed(user) {
  return !!user &&
    user.enabled &&
    Date.parse(user.expiresAt) > Date.now() &&
    Number(user.usedBytes || 0) < Number(user.quotaGB) * 1024 ** 3;
}

function parseVlessHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 24) {
    throw new Error('Invalid request');
  }

  const version = buf[0];
  const uuid = [...buf.subarray(1, 17)]
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');

  const addonLen = buf[17];
  let i = 18 + addonLen;
  if (buf.length < i + 4) throw new Error('Incomplete request');

  const command = buf[i++];
  if (command !== 1) throw new Error('Unsupported command');

  const port = buf.readUInt16BE(i);
  i += 2;
  const atyp = buf[i++];
  let host;

  if (atyp === 1) {
    if (buf.length < i + 4) throw new Error('Invalid address');
    host = [...buf.subarray(i, i + 4)].join('.');
    i += 4;
  } else if (atyp === 2) {
    if (buf.length < i + 1) throw new Error('Invalid address');
    const len = buf[i++];
    if (buf.length < i + len) throw new Error('Invalid address');
    host = buf.subarray(i, i + len).toString('utf8');
    i += len;
  } else if (atyp === 3) {
    if (buf.length < i + 16) throw new Error('Invalid address');
    const parts = [];
    for (let j = 0; j < 16; j += 2) {
      parts.push(buf.readUInt16BE(i + j).toString(16));
    }
    host = parts.join(':');
    i += 16;
  } else {
    throw new Error('Invalid address type');
  }

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid destination');
  }

  return { version, uuid, host, port, payload: buf.subarray(i) };
}

function handleWebSocketUpgrade(req, socket, head) {
  let pathname;

  try {
    pathname = new URL(req.url, 'http://localhost').pathname;
  } catch {
    socket.destroy();
    return;
  }

  const d = readData();
  if (pathname !== (d.settings.wsPath || '/ws')) {
    socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    return;
  }

  wss.handleUpgrade(req, socket, head, ws => {
    wss.emit('connection', ws, req);
  });
}

server.on('upgrade', handleWebSocketUpgrade);

if (upstreamServer) {
  upstreamServer.on('upgrade', handleWebSocketUpgrade);
  upstreamServer.listen(upstreamPort, upstreamHost, () => {
    console.log(`NEXUS public listener on ${upstreamHost}:${upstreamPort}`);
  });
}

wss.on('connection', ws => {
  let stream = null;
  let dest = null;
  let finished = false;
  let user = null;

  const closeAll = () => {
    if (finished) return;
    finished = true;

    try { if (stream) stream.destroy(); } catch {}
    try { if (dest) dest.destroy(); } catch {}
    try {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close();
      }
    } catch {}
  };

  ws.once('message', raw => {
    try {
      const request = parseVlessHeader(Buffer.from(raw));
      const d = readData();

      user = d.users.find(u =>
        String(u.uuid).replace(/-/g, '').toLowerCase() === request.uuid.toLowerCase()
      );

      if (!accountAllowed(user)) {
        try {
          if (ws.readyState === WebSocket.OPEN) ws.close(1008, 'Account unavailable');
        } catch {}
        return;
      }

      stream = WebSocket.createWebSocketStream(ws, { encoding: null });
      dest = net.connect({ host: request.host, port: request.port });

      const enforceQuota = chunk => {
        if (finished || !user) return false;

        const current = readData().users.find(u => u.id === user.id);
        const used = Number(current?.usedBytes || 0) + (pendingUsage.get(user.id) || 0);
        const max = Number(current?.quotaGB || 0) * 1024 ** 3;

        if (!accountAllowed(current) || used + chunk.length > max) {
          if (max > used) addUsage(user.id, max - used);
          closeAll();
          return false;
        }

        addUsage(user.id, chunk.length);
        return true;
      };

      dest.once('connect', () => {
        if (finished || ws.readyState !== WebSocket.OPEN) {
          closeAll();
          return;
        }

        ws.send(Buffer.from([request.version, 0]), error => {
          if (error || finished) {
            closeAll();
            return;
          }

          if (request.payload.length) {
            if (!enforceQuota(request.payload)) return;
            dest.write(request.payload);
          }

          stream.pipe(dest);
          dest.pipe(stream);
        });
      });

      stream.on('data', chunk => {
        if (!enforceQuota(chunk)) return;
      });

      dest.on('data', chunk => {
        if (!enforceQuota(chunk)) return;
      });

      /* Connection errors are handled silently to avoid log-file growth. */
      dest.on('error', closeAll);
      dest.on('close', closeAll);
      stream.on('error', closeAll);
      ws.on('close', closeAll);
      ws.on('error', closeAll);
    } catch {
      closeAll();
    }
  });

  ws.on('error', closeAll);
});

let cloudflareConfigReady = false;
let managedStartupError = '';

function proxyHttpRequest(targetPort) {
  return (req, res) => {
    const upstream = http.request({
      hostname: '127.0.0.1',
      port: targetPort,
      method: req.method,
      path: req.url,
      headers: req.headers
    }, upstreamResponse => {
      res.writeHead(upstreamResponse.statusCode || 502, upstreamResponse.headers);
      upstreamResponse.pipe(res);
    });
    upstream.once('error', () => {
      if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain', 'Connection': 'close' });
      res.end('NEXUS upstream unavailable');
    });
    req.once('aborted', () => upstream.destroy());
    res.once('close', () => { if (!res.writableEnded) upstream.destroy(); });
    req.pipe(upstream);
  };
}

function proxyWebSocketUpgrade(req, socket, head, targetPort) {
  const upstream = net.connect({ host: '127.0.0.1', port: targetPort });
  upstream.once('connect', () => {
    const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    }
    upstream.write(lines.join('\r\n') + '\r\n\r\n');
    if (head?.length) upstream.write(head);
    socket.pipe(upstream);
    upstream.pipe(socket);
  });
  upstream.once('error', () => socket.destroy());
  socket.once('error', () => upstream.destroy());
  socket.once('close', () => upstream.destroy());
}

const panelRelayServer = http.createServer((req, res) => {
  const ports = readData().settings.transport.managedPorts;
  proxyHttpRequest(ports.backendPort)(req, res);
});
panelRelayServer.on('upgrade', (req, socket, head) => {
  proxyWebSocketUpgrade(req, socket, head, readData().settings.transport.managedPorts.backendPort);
});

const xhttpRelayServer = http.createServer((req, res) => {
  const ports = readData().settings.transport.managedPorts;
  proxyHttpRequest(ports.xrayPort)(req, res);
});

async function listenOnManagedPort(listener, key) {
  for (let attempt = 0; attempt < 120; attempt++) {
    const ports = readData().settings.transport.managedPorts;
    const excluded = MANAGED_PORT_KEYS.filter(name => name !== key).map(name => ports[name]);
    const candidate = attempt === 0 && !excluded.includes(ports[key]) ? ports[key] : randomManagedPort(excluded);
    try {
      await new Promise((resolve, reject) => {
        const onError = error => { listener.removeListener('listening', onListening); reject(error); };
        const onListening = () => { listener.removeListener('error', onError); resolve(); };
        listener.once('error', onError);
        listener.once('listening', onListening);
        listener.listen(candidate, '127.0.0.1');
      });
      if (ports[key] !== candidate) persistManagedPorts({ [key]: candidate });
      return candidate;
    } catch (error) {
      if (error.code !== 'EADDRINUSE') throw error;
      const next = randomManagedPort([...excluded, candidate]);
      persistManagedPorts({ [key]: next });
    }
  }
  throw new Error(`Unable to bind ${key} after repeated port conflicts.`);
}

function updateCloudflareIngress(ports) {
  if (!fs.existsSync(CLOUDFLARE_CONFIG)) throw new Error(`Cloudflared config was not found at ${CLOUDFLARE_CONFIG}.`);
  const original = fs.readFileSync(CLOUDFLARE_CONFIG, 'utf8');
  if (!/^tunnel:\s*\S+/m.test(original) || !/^credentials-file:\s*\S+/m.test(original)) {
    throw new Error('Cloudflared config must retain its tunnel ID and credentials-file entries.');
  }
  const ingress = [
    'ingress:',
    `  - hostname: ${FIXED_XHTTP_HOST}`,
    '    path: ^/nexus-xhttp(?:/.*)?$',
    `    service: http://127.0.0.1:${ports.xhttpRelayPort}`,
    `  - hostname: ${FIXED_XHTTP_HOST}`,
    `    service: http://127.0.0.1:${ports.panelRelayPort}`,
    '  - service: http_status:404',
    ''
  ].join('\n');
  const index = original.search(/^ingress:\s*$/m);
  const updated = index >= 0 ? original.slice(0, index) + ingress : original.trimEnd() + '\n\n' + ingress;
  const temp = CLOUDFLARE_CONFIG + `.nexus-${process.pid}.tmp`;
  fs.writeFileSync(temp, updated, { mode: 0o600 });
  fs.renameSync(temp, CLOUDFLARE_CONFIG);
  try { fs.chmodSync(CLOUDFLARE_CONFIG, 0o600); } catch {}
  return true;
}

async function startManagedInfrastructure() {
  try {
    const backendPort = await listenOnManagedPort(server, 'backendPort');
    const xhttpRelayPort = await listenOnManagedPort(xhttpRelayServer, 'xhttpRelayPort');
    const panelRelayPort = await listenOnManagedPort(panelRelayServer, 'panelRelayPort');
    persistManagedPorts({ backendPort, xhttpRelayPort, panelRelayPort });
    cloudflareConfigReady = false;
    managedStartupError = '';
    const timer = setTimeout(() => {
      startTransport().catch(error => {
        transportRuntime.status = 'error';
        transportRuntime.error = error.message || 'XHTTP auto-start failed.';
      });
    }, 1200);
    timer.unref?.();
  } catch (error) {
    managedStartupError = error.message || 'Managed listener startup failed.';
    transportRuntime.status = 'error';
    transportRuntime.error = managedStartupError;
  }
}

startManagedInfrastructure();

function closeHttpServer(listener) {
  return new Promise(resolve => {
    if (!listener || !listener.listening) return resolve();
    listener.close(() => resolve());
  });
}

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  stopTransport();
  clearInterval(usageTimer);
  flushUsage();
  for (const client of wss.clients) {
    try { client.terminate(); } catch {}
  }
  Promise.all([
    closeHttpServer(server),
    closeHttpServer(upstreamServer),
    closeHttpServer(panelRelayServer),
    closeHttpServer(xhttpRelayServer)
  ]).finally(() => process.exit(0));
  setTimeout(() => process.exit(0), 3500).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
