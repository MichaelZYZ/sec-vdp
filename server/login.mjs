// 受控浏览器登录器：打开官方登录页，用户本人登录，脚本只读取会话 Cookie 存服务端。
// 绝不接收/存储/转发账号密码；账号密码只输入到官方页面。
// 由 Web 界面通过 /api/platform/launch-login 启动；DONE_FILE 出现即保存。
import { chromium } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SESSION_FILE = path.join(__dirname, '.sessions.json');
const PROFILE_ROOT = path.join(__dirname, '.browser-profiles');
const RUNTIME_ROOT = path.join(__dirname, '.login-runtime');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';

const LOGIN_URLS = {
  huoxian: 'https://www.huoxian.cn/',
  vulbox: 'https://www.vulbox.com/',
  butian: 'https://www.butian.net/Account/Login',
};
const AUTH_COOKIE_HINTS = {
  huoxian: /token|session|user|layman|company/i,
  vulbox: /token|session|user|auth/i,
  butian: /session|token|user|login|auth/i,
};
const COOKIE_DOMAIN = {
  huoxian: /(?:^|\.)huoxian\.cn$/,
  vulbox: /(?:^|\.)(?:vulbox\.com|3001\.net)$/,
  butian: /(?:^|\.)(?:butian\.net|qianxin\.com)$/,
};

const platform = process.argv[2];
const doneFile = process.argv[3];
if (!LOGIN_URLS[platform] || !doneFile) {
  console.error('用法: node server/login.mjs <platform> <doneFile>');
  process.exit(1);
}

const loadSessions = () => { try { return JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8')); } catch { return {}; } };
const saveSessions = (o) => fs.writeFileSync(SESSION_FILE, JSON.stringify(o, null, 2), { mode: 0o600 });

fs.mkdirSync(path.join(PROFILE_ROOT, platform), { recursive: true });
fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
const statusFile = path.join(RUNTIME_ROOT, `${platform}.json`);
const writeStatus = (o) => fs.writeFileSync(statusFile, JSON.stringify(o), { mode: 0o600 });
writeStatus({ phase: 'opening', msg: '正在打开官方登录页面…', at: new Date().toISOString() });

let context;
const finish = async (ok, msg) => {
  writeStatus({ phase: ok ? 'done' : 'error', msg, at: new Date().toISOString() });
  try { await context?.close(); } catch { /* ignore */ }
  process.exit(ok ? 0 : 1);
};

try {
  context = await chromium.launchPersistentContext(path.join(PROFILE_ROOT, platform), {
    executablePath: EDGE,
    headless: false,
    args: [
      '--no-first-run', '--no-default-browser-check', '--disable-blink-features=AutomationControlled',
      '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--disable-features=IsolateOrigins,site-per-process',
    ],
  });
  const page = context.pages()[0] || await context.newPage();
  await page.goto(LOGIN_URLS[platform], { waitUntil: 'domcontentloaded', timeout: 60000 });
  writeStatus({ phase: 'waiting', msg: '请在弹出的浏览器窗口中登录，完成后回到页面点「我已登录」。', at: new Date().toISOString() });

  // 等待 DONE_FILE 或超时（8 分钟）
  const deadline = Date.now() + 8 * 60 * 1000;
  let confirmed = false;
  while (Date.now() < deadline) {
    if (fs.existsSync(doneFile)) { fs.unlinkSync(doneFile); confirmed = true; break; }
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (!confirmed) { await finish(false, '登录等待超时（8 分钟），未保存任何内容'); }

  const cookies = await context.cookies();
  const useful = cookies.filter((c) => COOKIE_DOMAIN[platform].test((c.domain || '').replace(/^\./, '')));
  const cookieHeader = useful.map((c) => `${c.name}=${c.value}`).join('; ');
  if (!cookieHeader) { await finish(false, '未读取到该平台会话 Cookie，请确认已在官方页面登录成功'); }

  const sessions = loadSessions();
  sessions[platform] = { cookie: cookieHeader, updatedAt: new Date().toISOString() };
  saveSessions(sessions);
  await finish(true, `已保存 ${useful.length} 个会话 Cookie 到服务端（不回传前端）`);
} catch (err) {
  await finish(false, err?.message || String(err));
}
