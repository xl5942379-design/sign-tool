'use strict';
/**
 * 盘古签名 · 自用 iOS 签名服务
 *
 * 纯 Node 实现，没有第三方依赖。签名靠服务器上的 zsign。
 *   node server.js
 *
 * 环境变量：
 *   PORT           监听端口，默认 3002
 *   SIGN_PASS      第一次启动时的登录密码（不给就随机生成，写在 data/首次密码.txt）
 *   ZSIGN_BIN      zsign 路径，默认 /usr/local/bin/zsign
 *   MAX_UPLOAD_MB  单个 IPA 上限，默认 800
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { makeCaptcha } = require('./captcha');

const PORT = Number(process.env.PORT || 3002);
const ROOT = __dirname;
const DATA = path.join(ROOT, 'data');
const FILES = path.join(DATA, 'files');
const CERTS = path.join(DATA, 'certs');
const REPO_DIR = path.join(DATA, 'repo');   // 软件源里的 ipa 和图标
const CONF = path.join(DATA, 'config.json');
const PUBLIC = path.join(ROOT, 'public');
const ZSIGN = process.env.ZSIGN_BIN || '/usr/local/bin/zsign';
const MAX_UP = Number(process.env.MAX_UPLOAD_MB || 800) * 1024 * 1024;
// 服务器地址固定死，所有人都改不了。装到别人手机上也不会因为 Host 不同变成别的地址。
const PUBLIC_BASE = (process.env.PUBLIC_BASE || 'https://pan.ipa888.top').replace(/\/+$/, '');

// 软件源后台只有这个官方账号能进；软件源在 App 里显示的名字
const ADMIN_NAME = 'admin';
const REPO_NAME = '盘古签官方源';

fs.mkdirSync(FILES, { recursive: true });
fs.mkdirSync(CERTS, { recursive: true });
fs.mkdirSync(REPO_DIR, { recursive: true });

const cfg = {
  users: [],          // {id, name, nick, salt, pass, createdAt}
  tokens: [],         // {token, uid, at}  永久有效，App 关了再开自动登录
  files: [],
  p12Pass: '',
  hasP12: false,
  hasProfile: false,
  profile: null,
  captchas: {},
  repo: null,   // 软件源：{ name, apps: [], codes: [] }
};

function load() {
  try {
    if (fs.existsSync(CONF)) Object.assign(cfg, JSON.parse(fs.readFileSync(CONF, 'utf8')));
  } catch (e) {
    console.error('读配置失败：', e.message);
  }
  // 旧的单密码版本升级上来：原密码直接变成 admin 账号的密码
  if (!cfg.users.length && cfg.passHash) {
    cfg.users.push({
      id: uid(),
      name: 'admin',
      nick: 'admin',
      salt: cfg.passSalt || crypto.randomBytes(16).toString('hex'),
      pass: cfg.passHash,
      createdAt: now(),
    });
    delete cfg.passHash;
    delete cfg.passSalt;
    save();
    console.log('已把原来的登录密码迁移成账号 admin');
  }
}

function save() {
  try {
    fs.writeFileSync(CONF, JSON.stringify(cfg));
    fs.chmodSync(CONF, 0o600);
  } catch (e) {
    console.error('写配置失败：', e.message);
  }
}

function hashPass(pass, salt) {
  return crypto.scryptSync(pass, salt, 32).toString('hex');
}

function now() {
  return Date.now();
}

function uid() {
  return crypto.randomBytes(8).toString('hex');
}

// ------------------------------------------------------------ HTTP 小工具

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendHtml(res, status, html) {
  const body = Buffer.from(html, 'utf8');
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const raw = await readRaw(req, 8 * 1024 * 1024);
  if (!raw.length) return {};
  try {
    return JSON.parse(raw.toString('utf8'));
  } catch (e) {
    return {};
  }
}

function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i < 0) return;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function tokenOf(req) {
  return cookies(req).sign_token || String(req.headers['x-sign-token'] || '');
}

function authedUser(req) {
  const token = tokenOf(req);
  if (!token) return null;
  const t = cfg.tokens.find((x) => x.token === token);
  if (!t || !t.uid) return null;
  return cfg.users.find((u) => u.id === t.uid) || null;
}

function authed(req) {
  return !!authedUser(req);
}

function passOk(user, pass) {
  if (!user || !user.pass) return false;
  const a = Buffer.from(hashPass(String(pass), user.salt), 'hex');
  const b = Buffer.from(String(user.pass), 'hex');
  return b.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

function pubUser(u) {
  return { id: u.id, name: u.name, nick: u.nick || u.name, createdAt: u.createdAt || 0 };
}

function findUserByName(name) {
  const n = String(name || '').trim().toLowerCase();
  if (!n) return null;
  return cfg.users.find((u) => String(u.name).toLowerCase() === n) || null;
}

function issueToken(user) {
  const token = crypto.randomBytes(24).toString('hex');
  cfg.tokens = cfg.tokens.filter((t) => t.uid);   // 老格式的丢掉，新 token 不过期
  cfg.tokens.push({ token, uid: user.id, at: now() });
  save();
  return token;
}

function authJson(res, user, extra) {
  const token = issueToken(user);
  const body = Buffer.from(JSON.stringify(Object.assign({ ok: true, token, user: pubUser(user) }, extra || {})));
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Set-Cookie': 'sign_token=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=315360000',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function baseOf(req) {
  const host = req.headers['x-forwarded-host'] || req.headers.host || '';
  const fwd = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const proto = fwd || (req.socket && req.socket.encrypted ? 'https' : 'http');
  return host ? proto + '://' + host : '';
}

function fmtSize(n) {
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
  return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
));

// ------------------------------------------------------------ python3 小工具

function run(cmd, args, timeoutMs = 60000) {
  return new Promise((resolve) => {
    let done = false;
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      if (!done) {
        try { child.kill('SIGKILL'); } catch (e) { /* 忽略 */ }
      }
    }, timeoutMs);

    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    child.on('error', (e) => {
      clearTimeout(timer);
      if (!done) { done = true; resolve({ code: -1, out, err: e.message }); }
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (!done) { done = true; resolve({ code, out, err }); }
    });
  });
}

const IPA_INFO_PY = `
import sys, zipfile, plistlib, json
try:
    z = zipfile.ZipFile(sys.argv[1])
    names = z.namelist()
    cand = [n for n in names if n.startswith('Payload/') and n.endswith('.app/Info.plist') and n.count('/') == 2]
    if not cand:
        print('{}')
        sys.exit(0)
    info = plistlib.loads(z.read(cand[0]))
    keys = ['CFBundleIdentifier', 'CFBundleShortVersionString', 'CFBundleVersion',
            'CFBundleDisplayName', 'CFBundleName', 'MinimumOSVersion']
    out = {}
    for k in keys:
        v = info.get(k)
        if v is not None:
            out[k] = v
    out['app'] = cand[0].split('/')[1]
    print(json.dumps(out, default=str))
except Exception as e:
    print('{}')
`;

const PROFILE_PY = `
import sys, plistlib, json
try:
    raw = open(sys.argv[1], 'rb').read()
    i = raw.find(b'<?xml')
    j = raw.rfind(b'</plist>')
    if i < 0 or j < 0:
        print('{}')
        sys.exit(0)
    d = plistlib.loads(raw[i:j + 8])
    ent = d.get('Entitlements') or {}
    out = {
        'name': d.get('Name') or '',
        'team': d.get('TeamName') or '',
        'appId': ent.get('application-identifier') or '',
        'teams': d.get('TeamIdentifier') or [],
        'devices': d.get('ProvisionedDevices') or [],
        'allDevices': bool(d.get('ProvisionsAllDevices')),
        'expire': '',
    }
    exp = d.get('ExpirationDate')
    if exp is not None:
        try:
            out['expire'] = exp.strftime('%Y-%m-%d')
        except Exception:
            out['expire'] = str(exp)
    print(json.dumps(out, default=str))
except Exception as e:
    print('{}')
`;

async function ipaInfo(file) {
  const r = await run('python3', ['-c', IPA_INFO_PY, file], 30000);
  try {
    return JSON.parse(r.out.trim() || '{}');
  } catch (e) {
    return {};
  }
}

async function profileInfo(file) {
  const r = await run('python3', ['-c', PROFILE_PY, file], 20000);
  try {
    return JSON.parse(r.out.trim() || '{}');
  } catch (e) {
    return {};
  }
}

// ------------------------------------------------------------ 签名

const jobs = new Map();

function zsignPresent() {
  try {
    fs.accessSync(ZSIGN, fs.constants.X_OK);
    return true;
  } catch (e) {
    // 有些文件系统不给 X_OK 判断，能读到就当它存在
    return fs.existsSync(ZSIGN);
  }
}

function findFile(id) {
  return cfg.files.find((f) => f.id === id) || null;
}

function startSign(file, opts) {
  opts = opts || {};
  const out = path.join(FILES, file.id + '.signed.ipa');
  const job = {
    id: uid(),
    fileId: file.id,
    status: 'signing',
    log: '',
    startedAt: now(),
    outPath: out,
  };
  jobs.set(job.id, job);
  file.jobId = job.id;
  file.status = 'signing';
  file.signOpts = {
    name: String(opts.name || ''),
    version: String(opts.version || ''),
    bundleId: String(opts.bundleId || ''),
    removeProfile: !!opts.removeProfile,
    icon: !!opts.iconPath,
  };
  save();

  const args = [
    '-k', path.join(CERTS, 'cert.p12'),
    '-p', cfg.p12Pass,
    '-m', path.join(CERTS, 'profile.mobileprovision'),
    '-o', out,
    '-z', '9',
  ];
  // 签名配置：改名、改版本、改标识符、换图标、签名后移除描述文件
  const iconPath = opts.iconPath && fs.existsSync(opts.iconPath) ? opts.iconPath : '';
  if (opts.name) args.push('-n', String(opts.name).slice(0, 60));
  if (opts.version) args.push('-r', String(opts.version).slice(0, 24));
  if (opts.bundleId) args.push('-b', String(opts.bundleId).slice(0, 155));
  if (iconPath) args.push('-I', iconPath);
  if (opts.removeProfile) args.push('-R');
  args.push(file.path);

  const child = spawn(ZSIGN, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  const append = (d) => {
    job.log = (job.log + d.toString()).slice(-8000);
  };
  child.stdout.on('data', append);
  child.stderr.on('data', append);

  child.on('error', (e) => {
    job.status = 'failed';
    job.log += '\n启动 zsign 失败：' + e.message;
    file.status = 'failed';
    save();
  });

  child.on('close', async (code) => {
    if (job.status === 'failed') return;
    if (code === 0 && fs.existsSync(out)) {
      const st = fs.statSync(out);
      job.status = 'done';
      job.size = st.size;
      file.status = 'done';
      file.signedPath = out;
      file.signedSize = st.size;
      file.signedAt = now();
      const info = await ipaInfo(out);
      file.info = info;
      save();
    } else {
      job.status = 'failed';
      file.status = 'failed';
      job.log += '\nzsign 退出码 ' + code;
      save();
    }
    // 图标只是签名时用一次，签完就删掉，省磁盘
    try { fs.unlinkSync(iconPathOf(file.id)); } catch (e) { /* 没有就算了 */ }
  });

  return job;
}

// ------------------------------------------------------------ 从软件源下载 ipa

function fetchToFile(urlStr, target, onProgress, depth) {
  depth = depth || 0;
  return new Promise((resolve, reject) => {
    if (depth > 5) return reject(new Error('重定向次数太多'));
    let u;
    try {
      u = new URL(urlStr);
    } catch (e) {
      return reject(new Error('下载地址不对'));
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return reject(new Error('只支持 http / https 地址'));
    }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.get(u, {
      timeout: 30000,
      headers: { 'User-Agent': 'PanguSign/1.0', Accept: '*/*' },
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        const next = new URL(res.headers.location, u).toString();
        return fetchToFile(next, target, onProgress, depth + 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        const code = res.statusCode;
        const msg = code === 403 ? '没有下载权限（解锁码不对或次数用完了）'
          : code === 404 ? '源站找不到这个文件'
          : '源站返回 ' + code;
        return reject(new Error(msg));
      }
      const total = Number(res.headers['content-length'] || 0);
      if (total > MAX_UP) {
        res.destroy();
        return reject(new Error('这个包超过服务器上限了'));
      }
      let got = 0;
      let failed = false;
      const ws = fs.createWriteStream(target);
      res.on('data', (c) => {
        got += c.length;
        if (got > MAX_UP && !failed) {
          failed = true;
          req.destroy();
          ws.destroy();
          reject(new Error('这个包超过服务器上限了'));
        } else if (onProgress) {
          onProgress(got, total);
        }
      });
      res.on('error', (e) => { if (!failed) { failed = true; reject(e); } });
      ws.on('error', (e) => { if (!failed) { failed = true; reject(e); } });
      ws.on('finish', () => { if (!failed) resolve({ size: got }); });
      res.pipe(ws);
    });
    req.on('timeout', () => req.destroy(new Error('下载超时')));
    req.on('error', (e) => reject(e));
  });
}

function addFile(record) {
  cfg.files.unshift(record);
  if (cfg.files.length > 30) {
    const dropped = cfg.files.slice(30);
    cfg.files = cfg.files.slice(0, 30);
    dropped.forEach((f) => {
      [f.path, f.signedPath, iconPathOf(f.id)].forEach((x) => {
        if (x) { try { fs.unlinkSync(x); } catch (e) { /* 忽略 */ } }
      });
    });
  }
  save();
}

function iconPathOf(id) {
  return path.join(FILES, id + '.icon.png');
}

// 签名配置：应用名称、版本号、标识符、图标、签名后移除描述文件
async function readSignOpts(req, file, preBody) {
  let body = preBody;
  if (!body) {
    try {
      body = await readJson(req);
    } catch (e) {
      body = {};
    }
  }
  const opts = {
    name: String(body.name || '').trim().slice(0, 60),
    version: String(body.version || '').trim().slice(0, 24),
    bundleId: String(body.bundleId || '').trim().slice(0, 155),
    removeProfile: !!body.removeProfile,
    iconPath: '',
  };
  if (opts.version && !/^[0-9][0-9.]{0,20}$/.test(opts.version)) opts.version = '';
  if (opts.bundleId && !/^[A-Za-z0-9._-]+$/.test(opts.bundleId)) opts.bundleId = '';
  const icon = String(body.icon || '');
  if (icon.length > 200 && icon.length < 9 * 1024 * 1024) {
    const buf = Buffer.from(icon, 'base64');
    if (buf.length > 100 && buf[0] === 0x89 && buf.slice(1, 4).toString('ascii') === 'PNG') {
      const p = iconPathOf(file.id);
      fs.writeFileSync(p, buf);
      opts.iconPath = p;
    }
  }
  return opts;
}

// ------------------------------------------------------------ manifest / 安装页

function manifestFor(req, file) {
  const base = PUBLIC_BASE;
  const info = file.info || {};
  const title = info.CFBundleDisplayName || info.CFBundleName || file.name.replace(/\.ipa$/i, '');
  const bundle = info.CFBundleIdentifier || 'com.unknown.app';
  const version = info.CFBundleShortVersionString || info.CFBundleVersion || '1.0';
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>${base}/dl/${file.id}.ipa</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>${esc(bundle)}</string>
        <key>bundle-version</key>
        <string>${esc(version)}</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>${esc(title)}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>`;
}

function installHtml(req, file) {
  const base = PUBLIC_BASE;
  const https = base.startsWith('https://');
  const manifest = base + '/manifest/' + file.id + '.plist';
  const itms = 'itms-services://?action=download-manifest&url=' + encodeURIComponent(manifest);
  const info = file.info || {};
  const title = info.CFBundleDisplayName || info.CFBundleName || file.name;
  const bundle = info.CFBundleIdentifier || '';
  const version = info.CFBundleShortVersionString || '';
  const devices = (cfg.profile && cfg.profile.devices) || [];
  const warns = [];
  if (!https) warns.push('这个地址是 http，iOS 不接受 http 的 OTA 安装。换成 https 再点安装，或者用下面的下载按钮把包存下来。');
  if (cfg.profile && !cfg.profile.allDevices && devices.length === 0) {
    warns.push('当前描述文件里没有登记设备，装到任何手机上都会失败。');
  }

  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>安装 ${esc(title)}</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;background:#0b0a09;color:#f2ede3;
    font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",system-ui,sans-serif;
    display:flex;align-items:center;justify-content:center;padding:24px 18px}
  .card{width:100%;max-width:420px;background:#151310;border:1px solid #2a2620;border-radius:18px;padding:24px 20px}
  .brand{font-size:20px;font-weight:700;letter-spacing:2px;
    background:linear-gradient(180deg,#e8c477,#a8823a);-webkit-background-clip:text;background-clip:text;color:transparent}
  h1{font-size:17px;margin:16px 0 6px;font-weight:600;word-break:break-all}
  .sub{color:#8c8478;font-size:12px;word-break:break-all}
  a.btn,button{display:block;width:100%;text-align:center;text-decoration:none;margin-top:16px;
    padding:15px;font-size:16px;font-weight:600;color:#191410;
    background:linear-gradient(180deg,#eccd8b,#c9a24d);border:0;border-radius:12px}
  a.ghost{background:#1c1915;color:#f2ede3;border:1px solid #2a2620;font-weight:500}
  .warn{margin-top:14px;padding:11px 13px;border-radius:10px;font-size:12px;line-height:1.6;
    color:#f0d9a8;background:rgba(200,160,70,.10);border:1px solid rgba(200,160,70,.28)}
</style></head>
<body><div class="card">
  <div class="brand">盘古签名</div>
  <h1>${esc(title)}</h1>
  <div class="sub">${esc(bundle)}${version ? ' · ' + esc(version) : ''} · ${esc(fmtSize(file.signedSize || file.size))}</div>
  ${warns.map((w) => `<div class="warn">${esc(w)}</div>`).join('')}
  <a class="btn" href="${esc(itms)}">安装到这台手机</a>
  <a class="btn ghost" href="${esc(base)}/dl/${file.id}.ipa">下载已签名的 IPA</a>
  <div class="sub" style="margin-top:16px">安装后如果提示“不受信任的开发者”，去 设置 → 通用 → VPN与设备管理 里信任这个证书。</div>
</div></body></html>`;
}

// ------------------------------------------------------------ 软件源（带解锁码）

const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function repo() {
  if (!cfg.repo || typeof cfg.repo !== 'object') cfg.repo = { name: REPO_NAME, apps: [], codes: [] };
  // 老版本存下来的默认名字，统一成官方源的名字
  if (!cfg.repo.name || cfg.repo.name === '盘古源') cfg.repo.name = REPO_NAME;
  if (!Array.isArray(cfg.repo.apps)) cfg.repo.apps = [];
  if (!Array.isArray(cfg.repo.codes)) cfg.repo.codes = [];
  return cfg.repo;
}

function newCode(n) {
  let s = '';
  for (let i = 0; i < n; i++) s += CODE_CHARS[crypto.randomInt(CODE_CHARS.length)];
  return s;
}

function groupCode(s) {
  return String(s).replace(/(.{4})(?=.)/g, '$1-');
}

function normCode(s) {
  return String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

// 设备标识：App 传上来的是 identifierForVendor 那种带横杠的串，只留安全字符
function normUdid(s) {
  return String(s || '').replace(/[^0-9A-Za-z-]/g, '').slice(0, 64);
}

function findCode(text) {
  const n = normCode(text);
  if (!n) return null;
  return repo().codes.find((c) => c.code === n) || null;
}

function codeUsable(c) {
  if (!c) return { ok: false, why: '解锁码不对' };
  if (c.enabled === false) return { ok: false, why: '这个解锁码被停用了' };
  if (c.expire && now() > c.expire) return { ok: false, why: '这个解锁码过期了' };
  if (c.maxDownloads > 0 && (c.downloads || 0) >= c.maxDownloads) {
    return { ok: false, why: '这个解锁码已经用完了' };
  }
  return { ok: true };
}

function repoAppFind(id) {
  if (!/^[0-9a-f]{8,32}$/.test(String(id || ''))) return null;
  return repo().apps.find((a) => a.id === id) || null;
}

function repoJsonPayload() {
  const r = repo();
  return {
    name: r.name || REPO_NAME,
    identifier: 'com.pangu.repo',
    subtitle: '盘古签名 · 私有源',
    apps: r.apps.map((a) => ({
      appId: a.id,
      name: a.name,
      bundleIdentifier: a.bundleId || '',
      version: a.version || '1.0',
      size: a.size || 0,
      iconURL: a.hasIcon ? PUBLIC_BASE + '/repo/icon/' + a.id + '.png' : '',
      downloadURL: PUBLIC_BASE + '/repo/dl/' + a.id + '.ipa',
      unlockRequired: !!a.requireCode,
      developerName: r.name || REPO_NAME,
      subtitle: a.subtitle || '',
    })),
  };
}

// 全能签那一份：要解锁的 App 的下载地址换成 nsk-sign://web?url=解锁页
function repoNskPayload() {
  const r = repo();
  const base = PUBLIC_BASE;
  return {
    name: r.name || REPO_NAME,
    identifier: 'com.pangu.repo.nsk',
    subtitle: '盘古签名 · 官方源',
    apps: r.apps.map((a) => {
      const direct = base + '/repo/dl/' + a.id + '.ipa';
      const link = a.requireCode
        ? 'nsk-sign://web?url=' + encodeURIComponent(base + '/u/' + a.id)
        : direct;
      const created = a.createdAt || Math.floor(Date.now() / 1000);
      return {
        name: a.name,
        bundleIdentifier: a.bundleId || '',
        version: a.version || '1.0',
        size: a.size || 0,
        iconURL: a.hasIcon ? base + '/repo/icon/' + a.id + '.png' : '',
        downloadURL: link,
        developerName: r.name || REPO_NAME,
        subtitle: a.requireCode ? '需解锁码' : (a.subtitle || ''),
        localizedDescription: a.subtitle || '',
        versions: [{
          version: a.version || '1.0',
          date: new Date(created * 1000).toISOString(),
          size: a.size || 0,
          downloadURL: link,
          localizedDescription: a.subtitle || '',
        }],
      };
    }),
  };
}

// 读包信息，顺手把 App 图标抠出来存成 png
const IPA_META_PY = `
import sys, zipfile, plistlib, json
src, icon_out = sys.argv[1], sys.argv[2]
out = {}
try:
    z = zipfile.ZipFile(src)
    names = z.namelist()
    app = None
    for n in names:
        if n.startswith('Payload/') and n.endswith('.app/Info.plist') and n.count('/') == 2:
            app = n[:-len('Info.plist')]
            break
    if not app:
        print('{}')
        sys.exit(0)
    info = plistlib.loads(z.read(app + 'Info.plist'))
    for k in ['CFBundleIdentifier', 'CFBundleShortVersionString', 'CFBundleVersion',
              'CFBundleDisplayName', 'CFBundleName', 'MinimumOSVersion']:
        v = info.get(k)
        if v is not None:
            out[k] = v
    out['app'] = app.split('/')[1]
    cands = [n for n in names if n.startswith(app + 'AppIcon') and n.lower().endswith('.png')]
    cands.sort(key=lambda n: z.getinfo(n).file_size, reverse=True)
    if cands and icon_out:
        open(icon_out, 'wb').write(z.read(cands[0]))
        out['icon'] = True
    print(json.dumps(out, default=str))
except Exception:
    print('{}')
`;

async function ipaMetaWithIcon(ipaPath, iconPath) {
  const r = await run('python3', ['-c', IPA_META_PY, ipaPath, iconPath], 60000);
  try {
    return JSON.parse(r.out.trim() || '{}');
  } catch (e) {
    return {};
  }
}

// ------------------------------------------------------------ 路由

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  try {
    if (p === '/' || p === '/index.html') {
      const html = fs.readFileSync(path.join(PUBLIC, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': html.length, 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    // ---- 图形验证码（注册用，和玄谈同一个算法）
    if (req.method === 'GET' && p === '/api/captcha') {
      const id = uid();
      const { code, png } = makeCaptcha();
      cfg.captchas[id] = { code, exp: now() + 3 * 60 * 1000 };
      Object.keys(cfg.captchas).forEach((k) => {
        if (!cfg.captchas[k] || cfg.captchas[k].exp < now()) delete cfg.captchas[k];
      });
      save();
      return sendJson(res, 200, { id, image: png.toString('base64') });
    }

    // ---- 登录（账号 + 密码）
    if (req.method === 'POST' && p === '/api/login') {
      const body = await readJson(req);
      const user = findUserByName(body.username || body.name || '');
      if (!user || !passOk(user, body.password)) {
        return sendJson(res, 400, { error: '账号或密码不对' });
      }
      return authJson(res, user);
    }

    // ---- 注册：条件和玄谈一样，3-20 位账号、密码至少 6 位、图形验证码
    if (req.method === 'POST' && p === '/api/register') {
      const body = await readJson(req);
      const uname = String(body.username || '').trim();
      const pass = String(body.password || '');
      const nick = String(body.nickname || '').trim() || uname;
      const cap = cfg.captchas[body.captchaId];
      if (!cap || cap.exp < now()) {
        if (body.captchaId) delete cfg.captchas[body.captchaId];
        save();
        return sendJson(res, 400, { error: '验证码过期了，点一下图片换一张' });
      }
      if (String(body.captcha || '').trim() !== cap.code) {
        return sendJson(res, 400, { error: '验证码不对' });
      }
      if (!/^[a-zA-Z0-9_]{3,20}$/.test(uname)) {
        return sendJson(res, 400, { error: '账号要 3-20 位，只能用字母、数字、下划线' });
      }
      if (pass.length < 6) return sendJson(res, 400, { error: '密码至少 6 位' });
      if (nick.length > 12) return sendJson(res, 400, { error: '昵称最多 12 个字' });
      if (findUserByName(uname)) return sendJson(res, 400, { error: '这个账号已经被注册了' });
      delete cfg.captchas[body.captchaId];
      const salt = crypto.randomBytes(16).toString('hex');
      const user = {
        id: uid(),
        name: uname,
        nick,
        salt,
        pass: hashPass(pass, salt),
        createdAt: now(),
      };
      cfg.users.push(user);
      save();
      return authJson(res, user);
    }

    // ---- 当前账号：App 一启动就问一句，能答上就是登录状态
    if (req.method === 'GET' && p === '/api/me') {
      const user = authedUser(req);
      if (!user) return sendJson(res, 401, { error: '请先登录' });
      return sendJson(res, 200, { ok: true, user: pubUser(user) });
    }

    if (req.method === 'POST' && p === '/api/logout') {
      const token = cookies(req).sign_token || '';
      cfg.tokens = cfg.tokens.filter((t) => t.token !== token);
      save();
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'sign_token=; Path=/; Max-Age=0' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    // ---- 安装链路必须公开：iOS 的 installd 自己去取 manifest 和 ipa，
    //      不会带上 App / Safari 的 cookie，带上登录态它就只能拿到 401。
    //      安全性靠 id 本身的随机性（16 位 hex），不靠 cookie。
    // 软件源的 JSON、图标、下载，都靠解锁码保护，不需要登录态
    const pubPath = p.startsWith('/manifest/') || p.startsWith('/dl/') || p.startsWith('/i/')
      || p === '/repo.json' || p === '/repo-nsk.json' || p === '/admin' || p === '/api/repo/unlock'
      || p.startsWith('/u/')
      || p.startsWith('/repo/icon/') || p.startsWith('/repo/dl/');

    // ---- 以下都要登录
    if (!pubPath && !authed(req)) {
      if (p.startsWith('/api/')) return sendJson(res, 401, { error: '请先登录' });
      return sendJson(res, 404, { error: '没有这个页面' });
    }

    // ---- 软件源后台的接口只属于官方账号 admin，普通账号调不了
    //      （/api/repo/unlock 除外：它靠解锁码本身把关，谁都能来换下载地址）
    if (p.startsWith('/api/repo/') && p !== '/api/repo/unlock') {
      const u = authedUser(req);
      if (!u || String(u.name).toLowerCase() !== ADMIN_NAME) {
        return sendJson(res, 403, { error: '只有官方账号 ' + ADMIN_NAME + ' 能管理软件源' });
      }
    }

    // ---- 软件源：管理页面（只有官方账号 admin 能进）
    if (req.method === 'GET' && p === '/admin') {
      const u = authedUser(req);
      if (!u) {
        res.writeHead(302, { Location: '/' });
        res.end();
        return;
      }
      if (String(u.name).toLowerCase() !== ADMIN_NAME) {
        const deny = Buffer.from('<!doctype html><meta charset="utf-8">'
          + '<meta name="viewport" content="width=device-width,initial-scale=1">'
          + '<title>没有权限</title>'
          + '<body style="margin:0;background:#0b0b0d;color:#e8c888;'
          + 'font:16px -apple-system,BlinkMacSystemFont,sans-serif;padding:56px 24px;text-align:center">'
          + '软件源后台只有官方账号 ' + ADMIN_NAME + ' 能进入'
          + '<div style="margin-top:18px;font-size:14px"><a href="/" style="color:#8a8a92">返回首页</a></div>'
          + '</body>');
        res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': deny.length, 'Cache-Control': 'no-store' });
        res.end(deny);
        return;
      }
      const html = fs.readFileSync(path.join(PUBLIC, 'repo.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': html.length, 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    // ---- 软件源：给 App 抓的 JSON
    if (req.method === 'GET' && p === '/repo.json') {
      const body = Buffer.from(JSON.stringify(repoJsonPayload()));
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    // ---- 软件源：全能签用的那一份
    //      全能签的按钮文字改不了，所以需要解锁的 App 直接把下载地址换成
    //      nsk-sign://web?url=…，在他 App 里点一下打开的就是我们的解锁页。
    if (req.method === 'GET' && p === '/repo-nsk.json') {
      const body = Buffer.from(JSON.stringify(repoNskPayload()));
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    // ---- 解锁页（全能签内打开，输完码给下载）
    if (req.method === 'GET' && p.startsWith('/u/')) {
      const html = fs.readFileSync(path.join(PUBLIC, 'unlock.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': html.length, 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    // ---- 软件源：图标
    if (req.method === 'GET' && p.startsWith('/repo/icon/')) {
      const id = p.slice('/repo/icon/'.length).replace(/\.png$/i, '');
      if (!/^[0-9a-f]{8,32}$/.test(id)) return sendJson(res, 404, { error: '没有图标' });
      const f = path.join(REPO_DIR, id + '.png');
      if (!fs.existsSync(f)) return sendJson(res, 404, { error: '没有图标' });
      const b = fs.readFileSync(f);
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': b.length, 'Cache-Control': 'max-age=600' });
      res.end(b);
      return;
    }

    // ---- 软件源：下载 ipa，需要解锁码的会校验并计数
    if (req.method === 'GET' && p.startsWith('/repo/dl/')) {
      const id = p.slice('/repo/dl/'.length).replace(/\.ipa$/i, '');
      const app = repoAppFind(id);
      if (!app) return sendJson(res, 404, { error: '没有这个应用' });
      if (app.requireCode) {
        const c = findCode(url.searchParams.get('code') || '');
        const chk = codeUsable(c);
        if (!chk.ok) return sendJson(res, 403, { error: chk.why });
        if (c.maxDownloads > 0) {
          c.downloads = (c.downloads || 0) + 1;
          save();
        }
      }
      if (!fs.existsSync(app.file)) return sendJson(res, 404, { error: '文件不见了，重新传一次' });
      app.downloads = (app.downloads || 0) + 1;
      save();
      const stat = fs.statSync(app.file);
      const outName = app.id + '.ipa';
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': stat.size,
        'Content-Disposition': "attachment; filename=\"" + outName + "\"",
        'Cache-Control': 'no-store',
      });
      fs.createReadStream(app.file).pipe(res);
      return;
    }

    // ---- 软件源：用解锁码换下载地址
    //      码第一次用就绑到这台设备，以后同一台直接放行；换手机必须换码。
    if (req.method === 'POST' && p === '/api/repo/unlock') {
      const body = await readJson(req);
      const app = repoAppFind(String(body.appId || ''));
      if (!app) return sendJson(res, 404, { error: '源里没有这个 App' });
      if (!app.requireCode) {
        return sendJson(res, 200, { ok: true, downloadURL: PUBLIC_BASE + '/repo/dl/' + app.id + '.ipa' });
      }
      const c = findCode(body.code);
      const chk = codeUsable(c);
      if (!chk.ok) return sendJson(res, 403, { error: chk.why });
      const udid = normUdid(body.udid);
      if (!udid) return sendJson(res, 400, { error: '没拿到这台手机的设备标识，重开一次 App 再试' });
      if (c.udid && c.udid !== udid) {
        return sendJson(res, 403, { error: '这个解锁码已经绑定在别的手机上了，找作者要一个新码' });
      }
      if (!c.udid) {
        c.udid = udid;
        c.boundAt = now();
        save();
      }
      return sendJson(res, 200, {
        ok: true,
        bound: true,
        downloadURL: PUBLIC_BASE + '/repo/dl/' + app.id + '.ipa?code=' + encodeURIComponent(c.code),
      });
    }

    if (req.method === 'GET' && p === '/api/state') {
      const zOk = zsignPresent();
      let zVersion = '';
      if (zOk) {
        const r = await run(ZSIGN, ['--version'], 5000);
        zVersion = ((r.out || '') + (r.err || '')).split('\n')[0].trim().slice(0, 80);
      }
      return sendJson(res, 200, {
        cert: {
          hasP12: cfg.hasP12,
          hasProfile: cfg.hasProfile,
          profile: cfg.profile || null,
        },
        zsign: { ok: zOk, path: ZSIGN, version: zVersion },
        base: PUBLIC_BASE,
        https: PUBLIC_BASE.startsWith('https://'),
        user: pubUser(authedUser(req) || { id: '', name: '', nick: '' }),
        files: cfg.files.map((f) => ({
          id: f.id,
          name: f.name,
          size: f.size,
          sizeText: fmtSize(f.size),
          signedSizeText: f.signedSize ? fmtSize(f.signedSize) : '',
          status: f.status || 'uploaded',
          progress: f.progress || 0,
          error: f.error || '',
          createdAt: f.createdAt,
          info: f.info || {},
          jobId: f.jobId || '',
          signOpts: f.signOpts || null,
        })),
      });
    }

    // ---- 软件源：后台状态
    if (req.method === 'GET' && p === '/api/repo/state') {
      const r = repo();
      return sendJson(res, 200, {
        ok: true,
        name: r.name || REPO_NAME,
        url: PUBLIC_BASE + '/repo.json',
        nskUrl: PUBLIC_BASE + '/repo-nsk.json',
        adminUrl: PUBLIC_BASE + '/admin',
        apps: r.apps.map((a) => ({
          id: a.id,
          name: a.name,
          bundleId: a.bundleId || '',
          version: a.version || '',
          subtitle: a.subtitle || '',
          size: a.size || 0,
          sizeText: fmtSize(a.size || 0),
          requireCode: !!a.requireCode,
          hasIcon: !!a.hasIcon,
          createdAt: a.createdAt || 0,
          downloads: a.downloads || 0,
          iconURL: a.hasIcon ? PUBLIC_BASE + '/repo/icon/' + a.id + '.png' : '',
        })),
        codes: r.codes.map((c) => ({
          code: c.code,
          text: groupCode(c.code),
          note: c.note || '',
          downloads: c.downloads || 0,
          maxDownloads: c.maxDownloads || 0,
          enabled: c.enabled !== false,
          createdAt: c.createdAt || 0,
          udid: c.udid || '',
          boundAt: c.boundAt || 0,
        })),
      });
    }

    // ---- 软件源：改源名字
    if (req.method === 'POST' && p === '/api/repo/name') {
      const body = await readJson(req);
      const name = String(body.name || '').trim().slice(0, 40);
      if (!name) return sendJson(res, 400, { error: '名字不能空' });
      repo().name = name;
      save();
      return sendJson(res, 200, { ok: true });
    }

    // ---- 软件源：上传 ipa
    if (req.method === 'POST' && p === '/api/repo/upload') {
      const fileName = String(url.searchParams.get('name') || 'app.ipa');
      if (!/\.ipa$/i.test(fileName)) return sendJson(res, 400, { error: '只收 .ipa 文件' });
      const raw = await readRaw(req, MAX_UP);
      if (!raw.length) return sendJson(res, 400, { error: '没有收到文件' });
      const id = uid();
      const target = path.join(REPO_DIR, id + '.ipa');
      fs.writeFileSync(target, raw);
      const iconFile = path.join(REPO_DIR, id + '.png');
      const meta = await ipaMetaWithIcon(target, iconFile);
      const rec = {
        id,
        name: String(url.searchParams.get('appName') || '').trim().slice(0, 60)
          || meta.CFBundleDisplayName || meta.CFBundleName || fileName.replace(/\.ipa$/i, ''),
        bundleId: String(url.searchParams.get('bundleId') || '').trim().slice(0, 155)
          || meta.CFBundleIdentifier || '',
        version: String(url.searchParams.get('version') || '').trim().slice(0, 24)
          || meta.CFBundleShortVersionString || '1.0',
        subtitle: String(url.searchParams.get('subtitle') || '').trim().slice(0, 60),
        size: raw.length,
        file: target,
        hasIcon: fs.existsSync(iconFile),
        requireCode: url.searchParams.get('requireCode') === '1',
        createdAt: now(),
        downloads: 0,
      };
      repo().apps.unshift(rec);
      save();
      return sendJson(res, 200, { ok: true, id, info: meta });
    }

    // ---- 软件源：改某个 App 的信息
    if (req.method === 'POST' && p.startsWith('/api/repo/app/')) {
      const id = p.slice('/api/repo/app/'.length);
      const app = repoAppFind(id);
      if (!app) return sendJson(res, 404, { error: '没有这个应用' });
      const body = await readJson(req);
      if (typeof body.name === 'string' && body.name.trim()) app.name = body.name.trim().slice(0, 60);
      if (typeof body.version === 'string') app.version = body.version.trim().slice(0, 24);
      if (typeof body.bundleId === 'string') app.bundleId = body.bundleId.trim().slice(0, 155);
      if (typeof body.subtitle === 'string') app.subtitle = body.subtitle.trim().slice(0, 60);
      if (typeof body.requireCode === 'boolean') app.requireCode = body.requireCode;
      save();
      return sendJson(res, 200, { ok: true });
    }

    // ---- 软件源：删 App
    if (req.method === 'DELETE' && p.startsWith('/api/repo/app/')) {
      const id = p.slice('/api/repo/app/'.length);
      const r = repo();
      const idx = r.apps.findIndex((a) => a.id === id);
      if (idx < 0) return sendJson(res, 404, { error: '没有这个应用' });
      const gone = r.apps[idx];
      [gone.file, path.join(REPO_DIR, gone.id + '.png')].forEach((f) => {
        if (f) { try { fs.unlinkSync(f); } catch (e) { /* 忽略 */ } }
      });
      r.apps.splice(idx, 1);
      save();
      return sendJson(res, 200, { ok: true });
    }

    // ---- 软件源：生成解锁码
    if (req.method === 'POST' && p === '/api/repo/codes') {
      const body = await readJson(req);
      const count = Math.max(1, Math.min(100, Number(body.count) || 1));
      const maxDownloads = Math.max(0, Math.min(999999, Number(body.maxDownloads) || 0));
      const note = String(body.note || '').trim().slice(0, 40);
      const made = [];
      for (let i = 0; i < count; i++) {
        let code = newCode(12);
        while (repo().codes.some((c) => c.code === code)) code = newCode(12);
        const rec = {
          code,
          note,
          downloads: 0,
          maxDownloads,
          enabled: true,
          createdAt: now(),
        };
        repo().codes.unshift(rec);
        made.push({ code, text: groupCode(code) });
      }
      save();
      return sendJson(res, 200, { ok: true, codes: made });
    }

    // ---- 软件源：停用 / 启用 / 解绑设备 / 删除解锁码
    if (req.method === 'POST' && p.startsWith('/api/repo/code/')) {
      const rest = p.slice('/api/repo/code/'.length);
      const code = normCode(rest.replace(/\/.*$/, ''));
      const c = repo().codes.find((x) => x.code === code);
      if (!c) return sendJson(res, 404, { error: '没有这个解锁码' });
      if (/\/unbind$/.test(rest)) {
        c.udid = '';
        c.boundAt = 0;
        save();
        return sendJson(res, 200, { ok: true });
      }
      const body = await readJson(req);
      if (typeof body.enabled === 'boolean') c.enabled = body.enabled;
      if (typeof body.maxDownloads === 'number') c.maxDownloads = Math.max(0, body.maxDownloads);
      save();
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'DELETE' && p.startsWith('/api/repo/code/')) {
      const code = normCode(p.slice('/api/repo/code/'.length));
      const r = repo();
      const idx = r.codes.findIndex((x) => x.code === code);
      if (idx < 0) return sendJson(res, 404, { error: '没有这个解锁码' });
      r.codes.splice(idx, 1);
      save();
      return sendJson(res, 200, { ok: true });
    }

    // ---- 上传证书
    if (req.method === 'POST' && p === '/api/cert') {
      const body = await readJson(req);
      if (body.p12 && body.profile) {
        const p12 = Buffer.from(String(body.p12), 'base64');
        const prof = Buffer.from(String(body.profile), 'base64');
        if (!p12.length || p12.length > 4 * 1024 * 1024) return sendJson(res, 400, { error: '证书文件不对' });
        if (!prof.length || prof.length > 4 * 1024 * 1024) return sendJson(res, 400, { error: '描述文件不对' });
        fs.writeFileSync(path.join(CERTS, 'cert.p12'), p12);
        fs.chmodSync(path.join(CERTS, 'cert.p12'), 0o600);
        fs.writeFileSync(path.join(CERTS, 'profile.mobileprovision'), prof);
        fs.chmodSync(path.join(CERTS, 'profile.mobileprovision'), 0o600);
        cfg.hasP12 = true;
        cfg.hasProfile = true;
        cfg.p12Pass = String(body.p12pass || '');
        const info = await profileInfo(path.join(CERTS, 'profile.mobileprovision'));
        cfg.profile = info;
        save();
        return sendJson(res, 200, { ok: true, profile: info });
      }
      if (body.clear) {
        cfg.hasP12 = false;
        cfg.hasProfile = false;
        cfg.p12Pass = '';
        cfg.profile = null;
        ['cert.p12', 'profile.mobileprovision'].forEach((n) => {
          try { fs.unlinkSync(path.join(CERTS, n)); } catch (e) { /* 没有就算了 */ }
        });
        save();
        return sendJson(res, 200, { ok: true });
      }
      return sendJson(res, 400, { error: '要同时传 p12 和描述文件' });
    }

    // ---- 上传 IPA：这个页面只签「盘古签名」本身，不接受其他 App
    if (req.method === 'POST' && p === '/api/upload') {
      return sendJson(res, 403, {
        error: '这个页面只用来给「盘古签名」本身签名安装，不接受上传其他 App。要签别的 App，请用盘古签名 App。',
      });
    }

    // ---- 一键签「盘古签名」本体：服务器上准备好 builtin/PanguSign.ipa
    if (req.method === 'POST' && p === '/api/signself') {
      if (!cfg.hasP12 || !cfg.hasProfile) return sendJson(res, 400, { error: '先把证书和描述文件传上来' });
      if (!zsignPresent()) return sendJson(res, 400, { error: '服务器上没找到 zsign，先跑一遍安装脚本' });

      const builtin = path.join(__dirname, 'builtin', 'PanguSign.ipa');
      if (!fs.existsSync(builtin)) return sendJson(res, 500, { error: '服务器上还没放盘古签名本体（builtin/PanguSign.ipa）' });

      const reuse = cfg.files.find((f) => f.builtin && f.status === 'done' && f.signedPath && fs.existsSync(f.signedPath));
      if (reuse) return sendJson(res, 200, { ok: true, id: reuse.id, reuse: true });

      const id = uid();
      const target = path.join(FILES, id + '.ipa');
      fs.copyFileSync(builtin, target);
      const record = {
        id,
        name: 'PanguSign.ipa',
        size: fs.statSync(target).size,
        path: target,
        status: 'uploaded',
        createdAt: now(),
        builtin: true,
      };
      addFile(record);
      const info = await ipaInfo(target);
      record.info = info;
      save();
      const opts = await readSignOpts(req, record);
      const job = startSign(record, opts);
      return sendJson(res, 200, { ok: true, id, jobId: job.id });
    }

    // ---- 签名
    if (req.method === 'POST' && p.startsWith('/api/sign/')) {
      const id = p.slice('/api/sign/'.length);
      const file = findFile(id);
      if (!file) return sendJson(res, 404, { error: '文件不存在' });
      if (!cfg.hasP12 || !cfg.hasProfile) return sendJson(res, 400, { error: '先把证书和描述文件传上来' });
      if (!zsignPresent()) return sendJson(res, 400, { error: '服务器上没找到 zsign，先跑一遍安装脚本' });
      const running = [...jobs.values()].find((j) => j.fileId === id && j.status === 'signing');
      if (running) return sendJson(res, 200, { ok: true, jobId: running.id });
      const opts = await readSignOpts(req, file);
      const job = startSign(file, opts);
      return sendJson(res, 200, { ok: true, jobId: job.id });
    }

    // ---- 从地址下包再签：同样关掉，只签盘古签名本身
    if (req.method === 'POST' && p === '/api/signurl') {
      return sendJson(res, 403, { error: '这个页面只用来给「盘古签名」本身签名安装，不接受其他 App 的地址。' });
    }

    if (req.method === 'GET' && p.startsWith('/api/jobs/')) {
      const id = p.slice('/api/jobs/'.length);
      const job = jobs.get(id);
      if (!job) return sendJson(res, 404, { error: '任务不存在' });
      return sendJson(res, 200, { id: job.id, status: job.status, log: job.log });
    }

    // ---- 删除：要再输一次登录密码
    if ((req.method === 'DELETE' && p.startsWith('/api/files/')) ||
        (req.method === 'POST' && p.startsWith('/api/delete/'))) {
      const id = req.method === 'DELETE'
        ? p.slice('/api/files/'.length)
        : p.slice('/api/delete/'.length);
      const body = await readJson(req);
      const user = authedUser(req);
      if (!user) return sendJson(res, 401, { error: '请先登录' });
      const pw = String(body.password || url.searchParams.get('password') || '');
      if (!passOk(user, pw)) return sendJson(res, 403, { error: '密码不对，删不了' });
      const idx = cfg.files.findIndex((f) => f.id === id);
      if (idx < 0) return sendJson(res, 404, { error: '文件不存在' });
      const f = cfg.files[idx];
      [f.path, f.signedPath, iconPathOf(f.id)].forEach((x) => {
        if (x) { try { fs.unlinkSync(x); } catch (e) { /* 忽略 */ } }
      });
      cfg.files.splice(idx, 1);
      save();
      return sendJson(res, 200, { ok: true });
    }

    // ---- 下载签好的包
    if (req.method === 'GET' && p.startsWith('/dl/')) {
      const raw = p.slice(4).replace(/\.ipa$/i, '');
      const file = findFile(raw);
      if (!file || !file.signedPath || !fs.existsSync(file.signedPath)) {
        return sendJson(res, 404, { error: '还没有签好的包' });
      }
      const stat = fs.statSync(file.signedPath);
      const outName = file.name.replace(/\.ipa$/i, '') + '-signed.ipa';
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': stat.size,
        'Content-Disposition': "attachment; filename=\"signed.ipa\"; filename*=UTF-8''" + encodeURIComponent(outName),
        'Cache-Control': 'no-store',
      });
      fs.createReadStream(file.signedPath).pipe(res);
      return;
    }

    if (req.method === 'GET' && p.startsWith('/manifest/')) {
      const id = p.slice('/manifest/'.length).replace(/\.plist$/i, '');
      const file = findFile(id);
      if (!file || !file.signedPath) return sendJson(res, 404, { error: '还没有签好的包' });
      const body = Buffer.from(manifestFor(req, file), 'utf8');
      res.writeHead(200, {
        'Content-Type': 'application/xml; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    if (req.method === 'GET' && p.startsWith('/i/')) {
      const id = p.slice(3).replace(/\/+$/, '');
      const file = findFile(id);
      if (!file || !file.signedPath) return sendJson(res, 404, { error: '还没有签好的包' });
      return sendHtml(res, 200, installHtml(req, file));
    }

    return sendJson(res, 404, { error: '没有这个接口' });
  } catch (e) {
    console.error('请求出错：', req.method, p, e.message);
    sendJson(res, 500, { error: e.message === 'too large' ? '文件太大了' : '服务器内部错误' });
  }
});

// ------------------------------------------------------------ 启动

load();

if (!cfg.users.length) {
  const pass = process.env.SIGN_PASS || crypto.randomBytes(6).toString('hex');
  const salt = crypto.randomBytes(16).toString('hex');
  cfg.users.push({
    id: uid(),
    name: 'admin',
    nick: '管理员',
    salt,
    pass: hashPass(pass, salt),
    createdAt: now(),
  });
  save();
  fs.writeFileSync(path.join(DATA, '首次密码.txt'), pass + '\n', { mode: 0o600 });
  console.log('已创建管理员账号 admin，密码：' + pass);
  console.log('（也写在 ' + path.join(DATA, '首次密码.txt') + '）');
}

server.listen(PORT, '0.0.0.0', () => {
  console.log('盘古签名已启动：http://0.0.0.0:' + PORT);
  console.log('数据目录：' + DATA);
  console.log('zsign：' + ZSIGN + (zsignPresent() ? '（已找到）' : '（没找到，装完再试）'));
});
