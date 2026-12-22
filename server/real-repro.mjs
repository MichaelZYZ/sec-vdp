// 真实浏览器复现截图引擎 v2（mode: 'real'）
//
// 与旧 evidence 模式的根本区别：
//   - 不再用 page.setContent() 绘制仿 DevTools 的 HTML（那是合成画面，一眼假）。
//   - 本机有头 Edge 真实打开目标站，自动打开真实 F12，切到真实 Network 面板，
//     选中真实请求，展开真实 Headers；CDP 抓到的是本次会话产生的真实报文。
//   - 用 CDP Page.captureScreenshot(fromSurface) 截「真实 DevTools 面板」画面。
//   - 只在真实画面上叠加红色椭圆 / 箭头圈出「问题点」，图上零文字、零步骤编号、
//     零图例、零系统标识、零来源声明条。
//   - 文字说明（这张图证明什么、问题是什么、完整 URL）作为元数据返回，由图外
//     「截图说明.txt」与报告正文承载，不印到截图里。
//
// 平台要求的两类证明截图：
//   ① 漏洞完整复现过程截图（category: 'repro'）
//   ② 厂商归属证明截图（category: 'attribution'）
//
// 边界（不可绕过）：
//   - 只做只读浏览与截图：不提交表单、不点「提交漏洞」、不修改任何平台数据、不注入攻击载荷。
//   - 目标必须命中白名单，禁止内网 / 回环 / 元数据地址（SSRF 防护）。
//   - 截图是本人浏览器实测操作的真实画面；系统不对漏洞是否真实存在背书，由平台审核判定。
//
// 用法: node server/real-repro.mjs <key> <configJsonFile>
// 结果: server/.login-runtime/live-repro-<key>.json
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import os from 'node:os';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROFILE_ROOT = path.join(__dirname, '.browser-profiles');
const SESSION_FILE = path.join(__dirname, '.sessions.json');
const RUNTIME_ROOT = path.join(__dirname, '.login-runtime');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36';

const key = process.argv[2];
const configFile = process.argv[3];
if (!key || !configFile) {
  console.error('用法: node server/real-repro.mjs <key> <configJsonFile>');
  process.exit(1);
}
const safeKey = String(key).replace(/[^\w-]/g, '_');
const resultFile = path.join(RUNTIME_ROOT, `live-repro-${safeKey}.json`);
const writeResult = (o) => fs.writeFileSync(resultFile, JSON.stringify(o, null, 2), { mode: 0o600 });

let cfg;
try { cfg = JSON.parse(fs.readFileSync(configFile, 'utf8')); }
catch (e) { fs.mkdirSync(RUNTIME_ROOT, { recursive: true }); writeResult({ phase: 'error', msg: '复现配置读取失败：' + e.message }); process.exit(1); }

// ---------------- SSRF 防护 ----------------
const PLATFORM_HOSTS = {
  butian: ['butian.net', 'qianxin.com'],
  vulbox: ['vulbox.com', '3001.net'],
  huoxian: ['huoxian.cn'],
};
const isPrivateIp = (host) => {
  if (net.isIP(host)) {
    if (host.includes(':')) return true;
    const p = host.split('.').map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0 || p[0] >= 224) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    return false;
  }
  const h = host.toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.internal') || h.endsWith('.local');
};
const hostAllowed = (url, extraHosts = []) => {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const host = u.hostname.toLowerCase();
    const explicit = [
      ...(Array.isArray(extraHosts) ? extraHosts : []),
      ...(Array.isArray(cfg.allowedHosts) ? cfg.allowedHosts : []),
    ].map((s) => String(s).toLowerCase().replace(/^\./, ''));
    if (host === '169.254.169.254' || host === '0.0.0.0') return false;
    if (explicit.includes(host)) return true;
    if (isPrivateIp(host)) return false;
    const allow = [...(PLATFORM_HOSTS[cfg.platform] || []), ...explicit]
      .map((s) => String(s).toLowerCase().replace(/^\./, ''));
    return allow.some((suffix) => host === suffix || host.endsWith('.' + suffix));
  } catch { return false; }
};

// 启动前校验所有 shot 的 goto URL
for (const s of (cfg.shots || [])) {
  for (const a of (s.actions || [])) {
    if (a.action === 'goto' && a.url && !hostAllowed(a.url, s.allowedHosts || [])) {
      writeResult({ phase: 'error', msg: `目标地址未通过安全校验，已拒绝：${a.url}`, blocked: a.url });
      console.error('BLOCKED:', a.url);
      process.exit(2);
    }
  }
  if (s.url && !hostAllowed(s.url, s.allowedHosts || [])) {
    writeResult({ phase: 'error', msg: `目标地址未通过安全校验，已拒绝：${s.url}`, blocked: s.url });
    console.error('BLOCKED:', s.url);
    process.exit(2);
  }
}

// ---------------- 极简 CDP over WebSocket（Node 22 内置 WebSocket） ----------------
class CDP {
  constructor(wsUrl) { this.wsUrl = wsUrl; this.id = 0; this.pending = new Map(); this.events = []; }
  async open() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((res, rej) => { this.ws.onopen = res; this.ws.onerror = rej; });
    this.ws.onmessage = (e) => {
      let m;
      try { m = JSON.parse(e.data); } catch { return; }
      if (m.id && this.pending.has(m.id)) { this.pending.get(m.id)(m); this.pending.delete(m.id); }
      else if (m.method) this.events.push(m);
    };
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((res) => { this.pending.set(id, res); this.ws.send(JSON.stringify({ id, method, params })); });
  }
  close() { try { this.ws.close(); } catch { /* ignore */ } }
}
const ev = async (c, expression) => {
  const r = await c.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.result?.exceptionDetails) return { __error: String(r.result.exceptionDetails.text || 'eval error') };
  return r.result?.result?.value ?? r.error ?? null;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uniqKeywords = (arr) => Array.from(new Set(arr.map((x) => String(x).trim()).filter(Boolean)));

// 在真实 DevTools / 页面上注入纯图形红圈（不含任何文字）
// rects: [{x,y,w,h}] 相对 viewport 的矩形；画手绘感椭圆把它们圈住 + 一个箭头。
const OVERLAY_JS = (rects, arrow) => `(() => {
  const old = document.getElementById('__sec_vdp_circle__');
  if (old) old.remove();
  const rects = ${JSON.stringify(rects)};
  const arrow = ${JSON.stringify(arrow)};
  if (!rects.length) return 'no-rects';
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const r of rects) {
    minX = Math.min(minX, r.x); minY = Math.min(minY, r.y);
    maxX = Math.max(maxX, r.x + r.w); maxY = Math.max(maxY, r.y + r.h);
  }
  // 内边距与块体尺寸解耦：大块（整段字段）只留窄边，小块（单行字段）留宽边。
  // 否则按比例放大会让大块椭圆溢出面板、压住相邻区段。
  const bw = maxX - minX, bh = maxY - minY;
  const padX = bh > 200 ? 12 : 20;
  const padY = bh > 200 ? 8 : 13;
  const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
  // 再按 viewport 收口，保证椭圆完整可见、不被面板边缘裁掉
  const fit = (r, c, lim) => Math.max(8, Math.min(r, Math.min(c - 6, lim - c - 6)));
  const rx = fit(bw / 2 + padX, cx, window.innerWidth);
  const ry = fit(bh / 2 + padY, cy, window.innerHeight);
  const d = document.createElement('div');
  d.id = '__sec_vdp_circle__';
  d.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:none;';
  // 手绘感：两条略微错开的椭圆 + 收笔缺口，纯描边无填充
  const ell = (dx, dy, op, sw) => '<ellipse cx="' + (cx + dx) + '" cy="' + (cy + dy) + '" rx="' + rx + '" ry="' + ry +
    '" fill="none" stroke="#e01f1f" stroke-width="' + sw + '" opacity="' + op + '" transform="rotate(-1.2 ' + cx + ' ' + cy + ')"/>';
  let svg = '<svg width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">' + ell(0, 0, 0.95, 3.4) + ell(2.5, -1.5, 0.45, 1.6);
  if (arrow && arrow.x && arrow.y) {
    const ax = arrow.x, ay = arrow.y;
    svg += '<path d="M ' + ax + ' ' + ay + ' Q ' + ((ax + cx) / 2) + ' ' + ((ay + cy) / 2 - 26) + ' ' + (cx - rx * 0.72) + ' ' + (cy - ry * 0.45) +
      '" fill="none" stroke="#e01f1f" stroke-width="3" opacity="0.92"/>' +
      '<path d="M ' + (cx - rx * 0.72) + ' ' + (cy - ry * 0.45) + ' l 12 3 l -8 9 z" fill="#e01f1f" opacity="0.92"/>';
  }
  svg += '</svg>';
  d.innerHTML = svg;
  document.body.appendChild(d);
  return 'ok';
})()`;
const REMOVE_OVERLAY_JS = `(() => { const e = document.getElementById('__sec_vdp_circle__'); if (e) e.remove(); return 'ok'; })()`;

// 递归穿透 shadow DOM 找文本命中元素的矩形
const FIND_RECTS_JS = (keywords, limit) => `(() => {
  const kws = ${JSON.stringify(keywords)}.map(k => String(k).toLowerCase()).filter(Boolean);
  const out = [];
  const seen = new Set();
  const walk = (root, depth) => {
    if (depth > 24 || out.length >= ${limit || 14}) return;
    const els = root.querySelectorAll ? root.querySelectorAll('*') : [];
    for (const e of els) {
      const t = (e.textContent || '').trim();
      if (t && t.length < 160 && kws.some(k => t.toLowerCase().includes(k))) {
        const b = e.getBoundingClientRect();
        if (b.width > 4 && b.height > 4 && b.width < 900 && b.height < 90 && b.x >= 0 && b.y >= 0) {
          const sig = Math.round(b.x) + ':' + Math.round(b.y) + ':' + Math.round(b.width);
          if (!seen.has(sig)) { seen.add(sig); out.push({ x: Math.round(b.x), y: Math.round(b.y), w: Math.round(b.width), h: Math.round(b.height), t: t.slice(0, 60) }); }
        }
      }
      if (e.shadowRoot) walk(e.shadowRoot, depth + 1);
    }
  };
  walk(document, 0);
  return out;
})()`;

// ---------------- 状态 ----------------
const shots = [];
const timeline = [];
let child = null;
let browser = null;
let devtoolsCDP = null;
let pageCDP = null;
let PORT = 0;

const cleanup = async () => {
  try { devtoolsCDP?.close(); } catch { /* ignore */ }
  try { pageCDP?.close(); } catch { /* ignore */ }
  try { await browser?.close(); } catch { /* ignore */ }
  try { child?.kill(); } catch { /* ignore */ }
};
const watchdog = setTimeout(() => {
  writeResult({ phase: 'error', msg: '真实复现任务整体超时（6 分钟），已强制终止', shots, timeline });
  cleanup().finally(() => process.exit(1));
}, 6 * 60 * 1000);
watchdog.unref?.();

async function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
  });
}

async function waitCdpReady(port, ms = 20000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (r.ok) return await r.json();
    } catch { /* not ready */ }
    await sleep(250);
  }
  throw new Error('CDP 端口未就绪，本机 Edge 未能启动');
}

async function connectDevtools(port) {
  const t0 = Date.now();
  let dt = null;
  while (Date.now() - t0 < 15000) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      dt = list.find((t) => /devtools:\/\//i.test(String(t.url)) && t.webSocketDebuggerUrl);
      if (dt) break;
    } catch { /* retry */ }
    await sleep(400);
  }
  if (!dt) throw new Error('未找到真实 DevTools 面板 target（浏览器未打开 F12）');
  const c = new CDP(dt.webSocketDebuggerUrl);
  await c.open();
  return c;
}

// 切到 Network 面板：坐标点击 tab-network（DOM .click() 在 shadow root 里不稳）
async function switchToNetwork(dc) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const tabs = await ev(dc, `(() => {
      const o = [];
      const walk = (r, d) => { if (d > 14) return;
        for (const e of (r.querySelectorAll ? r.querySelectorAll('*') : [])) {
          if (e.id === 'tab-network' || /^(Network|网络)$/i.test((e.textContent || '').trim())) {
            const b = e.getBoundingClientRect();
            if (b.width > 0 && b.height > 0) o.push({ x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) });
          }
          if (e.shadowRoot) walk(e.shadowRoot, d + 1);
        }
      };
      walk(document, 0);
      return o.slice(0, 4);
    })()`);
    if (Array.isArray(tabs) && tabs.length) {
      const t = tabs[0];
      await dc.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: t.x, y: t.y, button: 'left', clickCount: 1 });
      await dc.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: t.x, y: t.y, button: 'left', clickCount: 1 });
      await sleep(900);
      const ok = await ev(dc, `(() => {
        const w = (r, d) => { if (d > 14) return false;
          for (const e of (r.querySelectorAll ? r.querySelectorAll('*') : [])) {
            if (/筛选器|Filter|全部.*Fetch|All.*Fetch/i.test((e.textContent || '').trim().slice(0, 40))) return true;
            if (e.shadowRoot && w(e.shadowRoot, d + 1)) return true;
          }
          return false;
        };
        return w(document, 0);
      })()`);
      if (ok) return true;
    }
    await sleep(700);
  }
  return false;
}

// 选中第一行请求并确保 Headers 详情展开。
// 注意：连续多张 F12 截图时，重复双击同一行可能把已展开的详情折叠掉，
// 因此先单击选中 → 检测详情是否可见 → 仅在未展开时才补一次双击。
async function selectFirstRequest(dc) {
  const rows = await ev(dc, `(() => {
    const o = [];
    const walk = (r, d) => { if (d > 20) return;
      for (const e of (r.querySelectorAll ? r.querySelectorAll('tr.data-grid-data-grid-node, .data-grid-data-grid-node') : [])) {
        const b = e.getBoundingClientRect();
        if (b.height > 8 && b.width > 40) o.push({ x: Math.round(b.x + Math.min(b.width / 2, 110)), y: Math.round(b.y + b.height / 2), t: (e.textContent || '').trim().slice(0, 60) });
      }
      for (const e of (r.querySelectorAll ? r.querySelectorAll('*') : [])) { if (e.shadowRoot) walk(e.shadowRoot, d + 1); }
    };
    walk(document, 0);
    return o.slice(0, 6);
  })()`);
  if (!Array.isArray(rows) || !rows.length) return null;
  const t = rows[0];
  const clickOnce = async () => {
    await dc.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: t.x, y: t.y, button: 'left', clickCount: 1 });
    await dc.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: t.x, y: t.y, button: 'left', clickCount: 1 });
  };
  const headersVisible = () => ev(dc, `(() => {
    const w = (r, d) => { if (d > 22) return false;
      for (const e of (r.querySelectorAll ? r.querySelectorAll('*') : [])) {
        const tx = (e.textContent || '').trim();
        if (tx.length < 40 && /^(常规|General|响应标头|Response Headers|请求标头|Request Headers)$/i.test(tx)) return true;
        if (e.shadowRoot && w(e.shadowRoot, d + 1)) return true;
      }
      return false;
    };
    return w(document, 0);
  })()`);
  await clickOnce();
  await sleep(700);
  let visible = await headersVisible();
  if (!visible) {
    // 再单击一次等效双击展开，避免连续截图时把详情 toggle 折叠
    await clickOnce();
    await sleep(900);
    visible = await headersVisible();
  }
  return { ...t, headersVisible: !!visible };
}

// 纯 Node 的 PNG 裁剪：裁掉 DevTools surface 左侧空白。
// 关键：绝不能用「再开一个浏览器标签页加载 data:image/png」来做裁剪——那条 base64
// 会被真实 F12 的 Network 面板当成一次网络请求（且往往成为第一行），导致选中错误请求、
// Headers 里显示 data:image/png;base64... 而不是真实目标 URL。纯 Node 计算零副作用。
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([len, body, crc]);
}
function paeth(a, b, c) {
  const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
}
/** 输入 PNG Buffer，输出「裁掉左侧近白空白」的 PNG Buffer；失败原样返回。 */
function cropPngLeftWhitespace(buf) {
  try {
    if (buf.length < 33 || !buf.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) return { buf, left: 0 };
    let pos = 8, w = 0, h = 0, bitDepth = 0, colorType = 0, interlace = 0;
    const idats = [], others = [];
    let ihdr = null;
    while (pos + 12 <= buf.length) {
      const len = buf.readUInt32BE(pos);
      const type = buf.toString('ascii', pos + 4, pos + 8);
      const data = buf.subarray(pos + 8, pos + 8 + len);
      if (type === 'IHDR') {
        ihdr = Buffer.from(data);
        w = data.readUInt32BE(0); h = data.readUInt32BE(4);
        bitDepth = data[8]; colorType = data[9]; interlace = data[12];
      } else if (type === 'IDAT') idats.push(data);
      else if (type !== 'IEND') others.push({ type, data: Buffer.from(data) });
      pos += 12 + len;
      if (type === 'IEND') break;
    }
    if (!ihdr || !idats.length || bitDepth !== 8 || interlace !== 0) return { buf, left: 0 };
    const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 0 ? 1 : colorType === 4 ? 2 : 0;
    if (!bpp) return { buf, left: 0 };
    const raw = zlib.inflateSync(Buffer.concat(idats));
    const stride = w * bpp;
    const pix = Buffer.alloc(h * stride);
    let rp = 0;
    for (let y = 0; y < h; y++) {
      const ft = raw[rp++];
      const rowStart = y * stride, prevStart = (y - 1) * stride;
      for (let x = 0; x < stride; x++) {
        const rv = raw[rp++];
        const a = x >= bpp ? pix[rowStart + x - bpp] : 0;
        const b = y > 0 ? pix[prevStart + x] : 0;
        const c = (y > 0 && x >= bpp) ? pix[prevStart + x - bpp] : 0;
        let v;
        if (ft === 0) v = rv;
        else if (ft === 1) v = rv + a;
        else if (ft === 2) v = rv + b;
        else if (ft === 3) v = rv + ((a + b) >> 1);
        else if (ft === 4) v = rv + paeth(a, b, c);
        else v = rv;
        pix[rowStart + x] = v & 0xff;
      }
    }
    // 找最左非近白列
    let left = w;
    for (let y = 0; y < h; y += 3) {
      for (let x = 0; x < w; x += 3) {
        const i = y * stride + x * bpp;
        const r = pix[i], g = bpp >= 3 ? pix[i + 1] : r, bl = bpp >= 3 ? pix[i + 2] : r;
        if (r < 242 || g < 242 || bl < 242) { if (x < left) left = x; break; }
      }
    }
    if (left >= w - 100) return { buf, left: 0, w, h };
    left = Math.max(0, left - 12);
    const nw = w - left;
    const outRows = Buffer.alloc(h * (nw * bpp + 1));
    let op = 0;
    for (let y = 0; y < h; y++) {
      outRows[op++] = 0; // filter: none
      pix.copy(outRows, op, y * stride + left * bpp, y * stride + w * bpp);
      op += nw * bpp;
    }
    const newIhdr = Buffer.from(ihdr);
    newIhdr.writeUInt32BE(nw, 0);
    const out = Buffer.concat([
      buf.subarray(0, 8),
      pngChunk('IHDR', newIhdr),
      ...others.map((o) => pngChunk(o.type, o.data)),
      pngChunk('IDAT', zlib.deflateSync(outRows, { level: 6 })),
      pngChunk('IEND', Buffer.alloc(0)),
    ]);
    return { buf: out, left, w: nw, h };
  } catch { return { buf, left: 0 }; }
}

// ---------------- 主流程 ----------------
(async () => {
  fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
  writeResult({ phase: 'launching', msg: '正在启动本机 Edge 并打开真实 F12…', shots: [], timeline: [] });

  const planShots = Array.isArray(cfg.shots) ? cfg.shots : [];
  if (!planShots.length) throw new Error('真实复现计划为空');

  PORT = await findFreePort();
  const profileDir = path.join(os.tmpdir(), `sec-vdp-real-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`);
  const startUrl = (() => {
    const first = planShots.find((s) => s.url) || planShots[0];
    const g = (first?.actions || []).find((a) => a.action === 'goto' && a.url);
    return (g?.url || first?.url || cfg.targetUrl || 'about:blank');
  })();

  const args = [
    `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profileDir}`,
    '--no-first-run', '--no-default-browser-check',
    '--auto-open-devtools-for-tabs',
    '--window-size=1600,1000',
    '--disable-blink-features=AutomationControlled',
  ];
  if (hostAllowed(startUrl)) args.push(startUrl);
  child = spawn(EDGE, args, { stdio: 'ignore', windowsHide: false });

  const ver = await waitCdpReady(PORT);
  browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORT}`);
  await sleep(4500); // 等 DevTools frontend 完成初始化

  const ctx = browser.contexts()[0] || await browser.newContext();
  const pages = ctx.pages();
  const page = pages.find((p) => /^https?:/.test(p.url())) || pages[0] || await ctx.newPage();
  await page.setViewportSize({ width: 1440, height: 900 });
  // 注意：绝不在此创建第二个标签页。任何额外 page / data: URL 都会被真实 F12 的
  // Network 面板当成一次请求，导致选中错误请求、Headers 显示 base64 而不是真实 URL。

  // CDP：真实 DevTools frontend
  devtoolsCDP = await connectDevtools(PORT);
  await devtoolsCDP.send('Page.enable');
  // 放大 DevTools surface，让 Headers 详情左右分栏展开
  await devtoolsCDP.send('Emulation.setDeviceMetricsOverride', { width: 1500, height: 920, deviceScaleFactor: 1, mobile: false });
  await sleep(900);
  const networkReady = await switchToNetwork(devtoolsCDP);

  // CDP：真实页面 target（抓真实报文）
  const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
  const pt = list.find((t) => t.type === 'page' && /^https?:/.test(String(t.url)) && t.webSocketDebuggerUrl);
  if (pt) {
    pageCDP = new CDP(pt.webSocketDebuggerUrl);
    await pageCDP.open();
    await pageCDP.send('Network.enable');
  }
  const collectRequests = () => {
    const reqs = [];
    for (const e of pageCDP?.events || []) {
      if (e.method === 'Network.responseReceived') {
        const r = e.params?.response || {};
        reqs.push({ url: r.url, status: r.status, mime: r.mimeType, remoteIP: r.remoteIPAddress, headerKeys: Object.keys(r.headers || {}) });
      }
    }
    return reqs.slice(-24);
  };

  const progressUnit = '张真实证明截图';
  let devtoolsPrimed = false;

  for (let i = 0; i < planShots.length; i++) {
    const s = planShots[i];
    const t0 = Date.now();
    const rec = { index: i + 1, action: 'real-shot', target: s.url || '', note: s.problemNote || '' };
    let dataUrl = '';
    let realRequests = [];
    let circled = false;
    let circleHit = '';
    try {
      // 1) 真实执行复现动作（零虚构，全部落在本机浏览器上）
      for (const a of (s.actions || [])) {
        if (a.action === 'goto' && a.url && hostAllowed(a.url, s.allowedHosts || [])) {
          await page.goto(a.url, { waitUntil: 'domcontentloaded', timeout: 40000 });
        } else if (a.action === 'wait') {
          await page.waitForTimeout(Math.min(Number(a.ms) || 1200, 12000));
        } else if (a.action === 'scroll') {
          await page.evaluate((y) => window.scrollTo(0, y), Number(a.y) || 0);
        } else if (a.action === 'click' && a.selector) {
          try { await page.locator(a.selector).first().click({ timeout: 6000 }); } catch { /* 只读，失败不中断 */ }
        }
        await sleep(280);
      }
      if ((s.actions || []).length === 0 && s.url && hostAllowed(s.url, s.allowedHosts || [])) {
        await page.goto(s.url, { waitUntil: 'domcontentloaded', timeout: 40000 });
      }
      await page.waitForTimeout(1600);
      realRequests = collectRequests();

      const capture = s.capture === 'devtools' ? 'devtools' : 'page';

      if (capture === 'devtools' && networkReady) {
        // 2) 让 Network 面板记录到本次真实请求，再选中它展开 Headers
        if (!devtoolsPrimed) { await sleep(600); devtoolsPrimed = true; }
        const row = await selectFirstRequest(devtoolsCDP);

        // 3) 在真实 DevTools 面板里找「问题点」字段坐标
        //    Edge 中文 DevTools 显示「请求 URL / 状态代码 / 远程地址 / 常规 / 响应标头」，
        //    英文为 Request URL / Status Code / Remote Address / General。中英都要覆盖。
        // 只圈「字段行」，不要圈顶部那排标签（标头/预览/响应/发起程序/计时）——
        // 那排标签的包围盒很宽，会把红圈撑大盖住整个面板，反而看不出圈的是哪条。
        const FIELD_KWS = [
          'Request URL', '请求 URL', '请求网址', 'Status Code', '状态代码',
          'Remote Address', '远程地址', 'Request Method', '请求方法',
          'Referrer Policy', '策略', 'Content-Type', 'Cache-Control', 'Server', 'Date',
        ];
        // 分区定位：Headers 面板里 常规 / 响应标头 / 请求标头 是三个区段，
        // 只圈「本次要说明的那一段」，不能因为关键词命中顺序不可控而圈到别的区段。
        // 做法：先找到区段标题行的 y，再用「本段标题 y ~ 下一段标题 y」限定字段候选范围。
        const rawKws = (s.circleKeywords || []).filter(Boolean);
        const wantSection = rawKws.some((k) => /响应标头|response\s*headers/i.test(k)) ? 'response'
          : rawKws.some((k) => /请求标头|request\s*headers/i.test(k)) ? 'request'
          : rawKws.some((k) => /^(常规|general)$/i.test(String(k).trim())) ? 'general'
          : '';
        let secStart = null, secEnd = null, secAnchorRect = null;
        if (wantSection) {
          const SEC_KWS = ['常规', 'General', '响应标头', 'Response Headers', '请求标头', 'Request Headers'];
          const anchorsRaw = await ev(devtoolsCDP, FIND_RECTS_JS(SEC_KWS, 30));
          const anchors = (Array.isArray(anchorsRaw) ? anchorsRaw : [])
            .filter((r) => r.y > 120 && /^(常规|General|响应标头|Response Headers|请求标头|Request Headers)/i.test(String(r.t || '').trim()))
            .sort((a, b) => a.y - b.y)
            .filter((r, i, arr) => i === 0 || Math.abs(r.y - arr[i - 1].y) > 8);
          const re = wantSection === 'response' ? /^(响应标头|Response Headers)/i
            : wantSection === 'request' ? /^(请求标头|Request Headers)/i : /^(常规|General)/i;
          const idx = anchors.findIndex((r) => re.test(String(r.t || '').trim()));
          if (idx >= 0) {
            secStart = anchors[idx].y;
            secEnd = anchors[idx + 1] ? anchors[idx + 1].y : 100000;
            secAnchorRect = anchors[idx];
          }
        }
        const kwSet = uniqKeywords([...rawKws, ...FIELD_KWS])
          .filter((k) => !/^(标头|预览|响应|发起程序|计时|Headers|Preview|Response|Initiator|Timing)$/i.test(k));
        let rects = await ev(devtoolsCDP, FIND_RECTS_JS(kwSet, 24));
        if (!Array.isArray(rects)) rects = [];
        // 排除标签栏（那排 y 较小的 tab）、排除顶部工具栏；只要字段区
        rects = rects.filter((r) => r.y > 120 && r.y < 900 && r.w > 4 && r.h < 60)
          .filter((r) => !/^(标头|预览|响应|发起程序|计时|Headers|Preview|Response|Initiator|Timing)/.test(String(r.t || '')));
        // 有区段范围时，只保留该区段内的字段行（区间端点留 6px 容差）
        if (secStart != null) rects = rects.filter((r) => r.y >= secStart - 6 && r.y < secEnd);
        // 同一字段常有多层祖先命中，保留最内层（高度最小）的若干条，避免包围盒过大
        rects.sort((a, b) => (a.h * a.w) - (b.h * b.w));
        let picked = rects.slice(0, 6);
        // 有区段范围时，改圈「整段」而不是零散几行：上边界取区段标题，下边界取下一段标题，
        // 左右取该段字段列的实际跨度，这样红圈正好套住一整块字段（和人工圈注一致）。
        let sectionBlock = false;
        if (secStart != null && rects.length) {
          const minX = Math.min(...rects.map((r) => r.x)) - 10;
          const maxX = Math.max(...rects.map((r) => r.x + r.w)) + 10;
          const matchedBottom = Math.max(...rects.map((r) => r.y + r.h)) + 18;
          const top = Math.max(120, secStart);
          const bottom = Math.min(secEnd === 100000 ? matchedBottom : secEnd - 8, 900, matchedBottom);
          if (bottom - top > 40) {
            picked = [{ x: minX, y: top, w: maxX - minX, h: bottom - top, t: String(secAnchorRect?.t || '区段字段块') }];
            sectionBlock = true;
          } else {
            picked = [];
          }
        }
        // 该区段内一个字段都没匹配上时，退化为圈住区段标题行，至少指对位置
        if (!picked.length && secAnchorRect) picked = [secAnchorRect];
        if (picked.length) {
          const overlayRes = await ev(devtoolsCDP, OVERLAY_JS(picked, null));
          await sleep(260);
          if (overlayRes === 'ok') {
            circleHit = sectionBlock
              ? `${picked[0].t} 整段（${rects.map((r) => r.t).filter(Boolean).slice(0, 3).join(' / ')} 等 ${rects.length} 行）`
              : picked.map((r) => r.t).filter(Boolean).slice(0, 4).join(' / ');
            circled = true;
          }
        }
        const cap = await devtoolsCDP.send('Page.captureScreenshot', { format: 'png', fromSurface: true, captureBeyondViewport: false });
        if (cap.result?.data) {
          const cropped = cropPngLeftWhitespace(Buffer.from(cap.result.data, 'base64'));
          dataUrl = 'data:image/png;base64,' + cropped.buf.toString('base64');
        }
        await ev(devtoolsCDP, REMOVE_OVERLAY_JS);
        if (!dataUrl) throw new Error('真实 DevTools 面板截图失败');
      } else {
        // 页面类截图：真实 viewport，可选在页面上圈出厂商名 / 备案号 / 问题区域
        const kws = (s.circleKeywords || []).filter(Boolean);
        if (kws.length) {
          const rects = await page.evaluate((kwsArg) => {
            const ks = kwsArg.map((k) => String(k).toLowerCase()).filter(Boolean);
            const out = [];
            for (const e of document.querySelectorAll('body *')) {
              const own = Array.from(e.childNodes).filter((n) => n.nodeType === 3).map((n) => n.textContent || '').join('').trim();
              if (own && own.length < 120 && ks.some((k) => own.toLowerCase().includes(k))) {
                const b = e.getBoundingClientRect();
                if (b.width > 6 && b.height > 6 && b.width < 1200 && b.height < 120 && b.y >= 0 && b.y < window.innerHeight) {
                  out.push({ x: Math.round(b.x), y: Math.round(b.y), w: Math.round(b.width), h: Math.round(b.height), t: own.slice(0, 60) });
                }
              }
            }
            return out.slice(0, 8);
          }, kws);
          if (Array.isArray(rects) && rects.length) {
            // 直接注入 DOM（不用 eval，避免真实站点 CSP 拦截）
            await page.evaluate((rs) => {
              const old = document.getElementById('__sec_vdp_circle__'); if (old) old.remove();
              let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
              for (const r of rs) {
                minX = Math.min(minX, r.x); minY = Math.min(minY, r.y);
                maxX = Math.max(maxX, r.x + r.w); maxY = Math.max(maxY, r.y + r.h);
              }
              // 内边距与块体尺寸解耦：大块只留固定窄边，避免椭圆按比例撑到溢出面板、压住相邻区段
  const padX = Math.min(Math.max(16, (maxX - minX) * 0.06), 34);
  const padY = Math.min(Math.max(12, (maxY - minY) * 0.06), 26);
              const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
              const rx = (maxX - minX) / 2 + padX, ry = (maxY - minY) / 2 + padY;
              const d = document.createElement('div');
              d.id = '__sec_vdp_circle__';
              d.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:none;';
              d.innerHTML = '<svg width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">' +
                '<ellipse cx="' + cx + '" cy="' + cy + '" rx="' + rx + '" ry="' + ry +
                '" fill="none" stroke="#e01f1f" stroke-width="3.4" opacity="0.95" transform="rotate(-1.2 ' + cx + ' ' + cy + ')"/>' +
                '</svg>';
              document.body.appendChild(d);
            }, rects.slice(0, 8));
            await sleep(220);
            circleHit = rects.slice(0, 4).map((r) => r.t).filter(Boolean).join(' / ');
            circled = true;
          }
        }
        // 页面截图带超时；Playwright 卡住时退回用页面 target 的 CDP 直接抓 surface，
        // 保证平台要求的两类证明截图不因单页渲染慢而缺张。
        let buf = null;
        try { buf = await page.screenshot({ animations: 'disabled', timeout: 15000 }); }
        catch { /* fallback below */ }
        if (!buf && pageCDP) {
          try {
            const c = await pageCDP.send('Page.captureScreenshot', { format: 'png', fromSurface: true, captureBeyondViewport: false });
            if (c.result?.data) buf = Buffer.from(c.result.data, 'base64');
          } catch { /* ignore */ }
        }
        if (!buf) throw new Error('真实页面截图失败（Playwright 与 CDP 均未产出）');
        dataUrl = 'data:image/png;base64,' + buf.toString('base64');
        await page.evaluate(() => { const e = document.getElementById('__sec_vdp_circle__'); if (e) e.remove(); }).catch(() => {});
      }

      const bytes = Buffer.from(dataUrl.slice(dataUrl.indexOf(',') + 1), 'base64').length;
      const name = `${String(i + 1).padStart(2, '0')}-${(s.category === 'attribution' ? '厂商归属证明' : '漏洞复现过程')}-${(s.shotTitle || 'shot').replace(/[^\w\u4e00-\u9fa5-]/g, '_')}.png`;
      shots.push({
        index: i + 1, name,
        title: s.label || `真实截图 ${i + 1}`,
        // 图外文字说明：不印在图上，由「截图说明.txt」与报告正文承载
        note: s.problemNote || '',
        dataUrl, bytes,
        url: s.url || page.url(),
        category: s.category === 'attribution' ? 'attribution' : 'repro',
        seq: s.seq ?? i + 1,
        label: s.label || '',
        problemNote: s.problemNote || '',
        circleKeywords: s.circleKeywords || [],
        circled, circleHit,
        realRequests,
        capture,
        devtoolsPanel: capture === 'devtools' && networkReady,
      });
      rec.ok = true; rec.ms = Date.now() - t0; rec.url = s.url || page.url();
      rec.circled = circled; rec.circleHit = circleHit; rec.realRequestCount = realRequests.length;
      rec.devtoolsPanel = capture === 'devtools' && networkReady;
      timeline.push(rec);
      writeResult({ phase: 'running', msg: `已生成 ${i + 1}/${planShots.length} ${progressUnit}`, done: i + 1, total: planShots.length, shots, timeline });
    } catch (stepErr) {
      rec.ok = false; rec.ms = Date.now() - t0;
      rec.error = stepErr?.message || String(stepErr);
      rec.url = s.url || '';
      timeline.push(rec);
      writeResult({ phase: 'running', msg: `第 ${i + 1} ${progressUnit}出错：${rec.error}`, done: i + 1, total: planShots.length, shots, timeline });
    }
  }

  const reproCount = shots.filter((s) => s.category === 'repro').length;
  const attrCount = shots.filter((s) => s.category === 'attribution').length;
  writeResult({
    phase: 'done',
    msg: `复现完成：本机 Edge 真实 F12 生成 ${shots.length} 张证明截图（①漏洞完整复现过程 ${reproCount} 张 · ②厂商归属证明 ${attrCount} 张），问题点已圈红`,
    done: planShots.length, total: planShots.length, shots, timeline,
    mode: 'real',
    targetUrl: cfg.targetUrl || '',
    platform: cfg.platform || '',
    findingId: cfg.findingId || '',
    finishedAt: new Date().toISOString(),
    reproCount, attributionCount: attrCount,
    devtoolsPanel: networkReady,
    edgeVersion: ver?.Browser || '',
    disclaimer: '截图由本机有头 Edge 真实打开目标站、真实 F12 Network 面板截取，红圈为事后标注的问题点，图中不含任何系统生成的说明文字；CDP 记录的报文为本次会话真实请求响应。系统不对漏洞是否真实成立背书，以平台审核判定为准。',
  });
  console.log(`完成：${shots.length} 张真实证明截图（复现 ${reproCount} / 归属 ${attrCount}）`);
  clearTimeout(watchdog);
  await cleanup();
  process.exit(0);
})().catch(async (err) => {
  const msg = err?.message || String(err);
  writeResult({ phase: 'error', msg, shots, timeline });
  console.error('FATAL', msg);
  clearTimeout(watchdog);
  await cleanup();
  process.exit(1);
});
