// 交互式受控登录器（用户在本机终端/双击 bat 运行）。
// 打开官方登录页 → 用户本人登录 → 按回车 → 读取会话 Cookie 存服务端。
// 账号密码只输入到官方页面，本工具不接触、不保存、不转发。
import { chromium } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SESSION_FILE = path.join(__dirname, '.sessions.json');
const PROFILE_ROOT = path.join(__dirname, '.browser-profiles');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';

const LOGIN_URLS = {
  huoxian: 'https://www.huoxian.cn/',
  vulbox: 'https://www.vulbox.com/',
  butian: 'https://www.butian.net/Account/Login',
};
const COOKIE_DOMAIN = {
  huoxian: /(?:^|\.)huoxian\.cn$/,
  vulbox: /(?:^|\.)(?:vulbox\.com|3001\.net)$/,
  butian: /(?:^|\.)(?:butian\.net|qianxin\.com)$/,
};

const platform = process.argv[2];
if (!LOGIN_URLS[platform]) {
  console.error('用法: node server/login-multi.mjs <huoxian|vulbox|butian>');
  process.exit(1);
}

const loadSessions = () => { try { return JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8')); } catch { return {}; } };
const saveSessions = (o) => fs.writeFileSync(SESSION_FILE, JSON.stringify(o, null, 2), { mode: 0o600 });

fs.mkdirSync(path.join(PROFILE_ROOT, platform), { recursive: true });

let context;
try {
  context = await chromium.launchPersistentContext(path.join(PROFILE_ROOT, platform), {
    executablePath: EDGE,
    headless: false,
    args: ['--no-first-run', '--no-default-browser-check', '--disable-blink-features=AutomationControlled'],
  });
  const page = context.pages()[0] || await context.newPage();
  console.log('正在打开官方页面：', LOGIN_URLS[platform]);
  await page.goto(LOGIN_URLS[platform], { waitUntil: 'domcontentloaded', timeout: 60000 });
  console.log('\n请在弹出的浏览器窗口中完成登录（含验证码/扫码）。');

  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  await new Promise((resolve) => rl.question('\n登录完成后按回车保存会话 Cookie… ', () => { rl.close(); resolve(); }));

  const cookies = await context.cookies();
  const useful = cookies.filter((c) => COOKIE_DOMAIN[platform].test((c.domain || '').replace(/^\./, '')));
  const cookieHeader = useful.map((c) => `${c.name}=${c.value}`).join('; ');
  if (!cookieHeader) {
    console.error('未读取到该平台 Cookie，可能尚未登录。未保存任何内容。');
    await context.close();
    process.exit(1);
  }
  const sessions = loadSessions();
  sessions[platform] = { cookie: cookieHeader, updatedAt: new Date().toISOString() };
  saveSessions(sessions);
  console.log(`\n[完成] 已保存 ${platform} 的 ${useful.length} 个会话 Cookie 到服务端（不回传前端）。`);
  await context.close();
} catch (err) {
  console.error('\n失败：', err?.message || String(err));
  try { await context?.close(); } catch { /* ignore */ }
  process.exit(1);
}
