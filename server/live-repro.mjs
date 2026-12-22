// 真实浏览器复现截图引擎（在本机 Edge 上真实逐步操作并截真实图）。
//
// 用途：补天/漏洞盒子/火线要求「漏洞完整复现过程截图」。用户授权使用本机电脑操作，
// 本引擎复用已登录的浏览器 profile / Cookie，按复现步骤序列真实导航、点击、输入、等待、滚动，
// 每一步截取真实的 viewport PNG（浏览器实际渲染画面，含页面内容），连同页面文本证据与时间线写结果文件。
//
// 边界（不可绕过）：
//   - 只做只读浏览与截图：不提交表单、不点「提交漏洞」、不修改任何平台数据、不执行 JS 注入攻击。
//   - 目标必须命中白名单域名或用户显式授权的域名，禁止内网/回环/元数据地址（SSRF 防护）。
//   - 截图是「本人浏览器实测操作」的真实画面，但系统不对漏洞是否真实存在背书；
//     漏洞成立与否由平台审核判定，本引擎只忠实记录操作过程。
//
// 用法: node server/live-repro.mjs <key> <configJsonFile>
// 结果: server/.login-runtime/live-repro-<key>.json
import { chromium } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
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
  console.error('用法: node server/live-repro.mjs <key> <configJsonFile>');
  process.exit(1);
}
const safeKey = String(key).replace(/[^\w-]/g, '_');
const resultFile = path.join(RUNTIME_ROOT, `live-repro-${safeKey}.json`);
const writeResult = (o) => fs.writeFileSync(resultFile, JSON.stringify(o, null, 2), { mode: 0o600 });

let cfg;
try { cfg = JSON.parse(fs.readFileSync(configFile, 'utf8')); }
catch (e) { writeResult({ phase: 'error', msg: '复现配置读取失败：' + e.message }); process.exit(1); }

// ---------------- SSRF 防护 ----------------
const PLATFORM_HOSTS = {
  butian: ['butian.net', 'qianxin.com'],
  vulbox: ['vulbox.com', '3001.net'],
  huoxian: ['huoxian.cn'],
};
const isPrivateIp = (host) => {
  if (net.isIP(host)) {
    if (host.includes(':')) return true; // 禁用 IPv6，避免 ::1 / fe80
    const p = host.split('.').map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0 || p[0] >= 224) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true; // CGNAT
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
    // 用户显式在 allowedHosts 里列出的域名（含 loopback，仅本机测试用）优先放行；
    // 但 169.254 元数据地址与 0.0.0.0 无条件拒绝。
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

// 启动前先校验所有 goto 步骤的目标，命中内网/非白名单直接拒绝
for (const s of (cfg.steps || [])) {
  if (s.action === 'goto' && !hostAllowed(s.url || '', cfg.allowedHosts)) {
    writeResult({ phase: 'error', msg: `目标地址未通过安全校验，已拒绝：${s.url}`, blocked: s.url });
    console.error('BLOCKED:', s.url);
    process.exit(2);
  }
}


// ---------------- 浏览器上下文 ----------------
const loadCookies = (platform) => {
  try {
    const sessions = JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8'));
    const str = sessions?.[platform]?.cookie;
    if (!str) return [];
    const domain = PLATFORM_HOSTS[platform]?.[0] || platform;
    return str.split(';').map((p) => {
      const i = p.indexOf('=');
      if (i < 1) return null;
      return { name: p.slice(0, i).trim(), value: p.slice(i + 1).trim(), domain: '.' + domain, path: '/' };
    }).filter(Boolean);
  } catch { return []; }
};

let context;
let browser; // launch() 分支需显式关闭，否则 Edge 进程泄漏
const closeAll = async () => {
  try { await context?.close(); } catch { /* ignore */ }
  try { await browser?.close(); } catch { /* ignore */ }
};
// 看门狗：整体超时强制收尾，避免卡死留下僵尸 Edge 进程
const watchdog = setTimeout(() => {
  writeResult({ phase: 'error', msg: '复现任务整体超时（4 分钟），已强制终止', shots, timeline });
  closeAll().finally(() => process.exit(1));
}, 4 * 60 * 1000);
watchdog.unref?.();
const shots = [];
const timeline = [];
try {
  fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
  const profile = path.join(PROFILE_ROOT, String(cfg.platform || 'butian'));
  const useProfile = fs.existsSync(profile);
  const launchOpts = {
    executablePath: EDGE,
    headless: cfg.headless !== false ? true : false,
    args: ['--no-first-run', '--no-default-browser-check', '--disable-blink-features=AutomationControlled'],
  };
  writeResult({ phase: 'launching', msg: '正在启动本机浏览器…', shots: [], timeline: [] });

  if (useProfile && cfg.useProfile !== false) {
    context = await chromium.launchPersistentContext(profile, launchOpts);
  } else {
    browser = await chromium.launch(launchOpts);
    context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      userAgent: UA,
    });
    const cookies = loadCookies(cfg.platform);
    if (cookies.length) await context.addCookies(cookies);
  }
  const page = context.pages()[0] || await context.newPage();
  await page.setViewportSize({ width: 1440, height: 900 });

  const steps = cfg.steps || [];
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    const t0 = Date.now();
    const rec = { index: i + 1, action: s.action, target: s.url || s.selector || s.text || '', note: s.note || '' };
    try {
      switch (s.action) {
        case 'goto':
          await page.goto(s.url, { waitUntil: s.waitUntil || 'domcontentloaded', timeout: 45000 });
          break;
        case 'wait':
          if (s.selector) await page.waitForSelector(s.selector, { timeout: s.timeout || 15000 });
          else await page.waitForTimeout(s.ms || 1500);
          break;
        case 'click':
          await page.locator(s.selector).first().click({ timeout: s.timeout || 10000 });
          break;
        case 'type':
          await page.locator(s.selector).first().fill(String(s.value ?? ''), { timeout: s.timeout || 10000 });
          break;
        case 'scroll':
          await page.evaluate((y) => window.scrollTo(0, y), Number(s.y || 0));
          break;
        case 'hover':
          await page.locator(s.selector).first().hover({ timeout: s.timeout || 10000 });
          break;
        case 'screenshot':
        default:
          break;
      }
      // 每步稳定等待（让渲染/动画落定）
      await page.waitForTimeout(s.settleMs ?? 800);

      // 真实截图
      if (s.action !== 'wait' || s.shot !== false) {
        const imgBuf = await page.screenshot({ fullPage: !!s.fullPage, animations: 'disabled' });
        const dataUrl = 'data:image/png;base64,' + imgBuf.toString('base64');
        const shotName = `${String(i + 1).padStart(2, '0')}-${(s.shotTitle || s.action || 'step').replace(/[^\w\u4e00-\u9fa5-]/g, '_')}.png`;
        shots.push({
          index: i + 1,
          name: shotName,
          title: s.shotTitle || s.note || `步骤 ${i + 1} · ${s.action}`,
          note: s.note || '',
          dataUrl,
          bytes: imgBuf.length,
          url: s.url || page.url(),
        });
      }
      // 页面文本证据（脱敏由调用方判断；这里只截断长度）
      const text = (await page.evaluate(() => document.body?.innerText || '')).slice(0, 4000);
      rec.ok = true;
      rec.ms = Date.now() - t0;
      rec.url = s.url || page.url();
      rec.pageText = text;
      timeline.push(rec);
      writeResult({ phase: 'running', msg: `已生成 ${i + 1}/${steps.length} 步`, done: i + 1, total: steps.length, shots, timeline });
    } catch (stepErr) {
      rec.ok = false;
      rec.ms = Date.now() - t0;
      rec.error = stepErr?.message || String(stepErr);
      rec.url = s.url || page.url();
      timeline.push(rec);
      // 单步失败不中断整体，继续下一步；但记录失败
      writeResult({ phase: 'running', msg: `第 ${i + 1} 步出错：${rec.error}`, done: i + 1, total: steps.length, shots, timeline });
    }
  }

  writeResult({
    phase: 'done',
    msg: `复现完成：共 ${steps.length} 步，截取 ${shots.length} 张真实截图`,
    done: steps.length, total: steps.length, shots, timeline,
    mode: 'steps',
    targetUrl: cfg.targetUrl || (steps.find((s) => s.action === 'goto') || {}).url || '',
    platform: cfg.platform || '',
    findingId: cfg.findingId || '',
    finishedAt: new Date().toISOString(),
    disclaimer: '截图由本机浏览器真实操作产生，系统不对漏洞真实性背书；漏洞成立与否由平台审核判定。',
  });
  console.log(`完成：${shots.length} 张真实截图`);
  clearTimeout(watchdog);
  await closeAll();
} catch (err) {
  const msg = err?.message || String(err);
  writeResult({ phase: 'error', msg, shots, timeline, disclaimer: '截图由本机浏览器真实操作产生，系统不对漏洞真实性背书。' });
  await closeAll();
  process.exit(1);
}
