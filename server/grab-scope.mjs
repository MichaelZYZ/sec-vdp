// 渲染后抓取项目测试范围：复用已登录的浏览器 profile，打开详情页，等 SPA 渲染完，
// 读取【渲染后的正文】提取域名/IP，而不是抓空壳 HTML 源码；并对"没抓到范围"给出准确诊断。
// 账号密码不经过本工具；只读取页面显示内容，不绕过登录、协议或风控。
// 用法: node server/grab-scope.mjs <platform> <detailUrl> <taskKey>
// 结果写入 server/.login-runtime/scope-<taskKey>.json
import { chromium } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractTargets, diagnose } from './scope-diagnose.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROFILE_ROOT = path.join(__dirname, '.browser-profiles');
const RUNTIME_ROOT = path.join(__dirname, '.login-runtime');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';

const platform = process.argv[2];
const detailUrl = process.argv[3];
const taskKey = process.argv[4] || 'default';
if (!platform || !detailUrl) {
  console.error('用法: node server/grab-scope.mjs <platform> <detailUrl> [taskKey]');
  process.exit(1);
}

fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
const resultFile = path.join(RUNTIME_ROOT, `scope-${taskKey.replace(/[^\w-]/g, '_')}.json`);
const writeResult = (o) => fs.writeFileSync(resultFile, JSON.stringify(o, null, 2), { mode: 0o600 });
writeResult({ phase: 'opening', msg: '正在打开项目详情页…', candidates: [] });

let context;
try {
  const profile = path.join(PROFILE_ROOT, platform);
  if (!fs.existsSync(profile)) { throw new Error('尚未登录该平台，请先用「一键登录器」登录'); }
  context = await chromium.launchPersistentContext(profile, {
    executablePath: EDGE,
    headless: false,
    args: ['--no-first-run', '--no-default-browser-check', '--disable-blink-features=AutomationControlled'],
  });
  const page = context.pages()[0] || await context.newPage();
  writeResult({ phase: 'loading', msg: '页面加载中，等待数据渲染…', candidates: [] });
  await page.goto(detailUrl, { waitUntil: 'domcontentloaded', timeout: 60000 });
  // SPA 数据异步加载，等待网络空闲或超时
  await page.waitForLoadState('networkidle', { timeout: 30000 }).catch(() => {});
  await page.waitForTimeout(2500);

  // 火线等平台把测试范围放在「项目资产」页签，默认停在「项目介绍」，主动切过去再读
  let tabClicked = false;
  try {
    const tab = page.getByText('项目资产', { exact: true }).first();
    if (await tab.count() > 0) {
      await tab.click({ timeout: 3000 });
      await page.waitForTimeout(1800);
      tabClicked = true;
    }
  } catch { /* 没有该页签就跳过 */ }

  // 读取渲染后的正文文本与页面链接（测试范围常以链接形式给出）
  const bodyText = await page.evaluate(() => document.body?.innerText || '');
  const links = await page.evaluate(() => Array.from(document.querySelectorAll('a[href]')).map((a) => a.href).join('\n'));
  const combined = `${bodyText}\n${links}`;
  const candidates = extractTargets(combined);
  const diagnosis = diagnose(bodyText, candidates, { tabClicked });
  writeResult({
    phase: 'done',
    msg: diagnosis.reason,
    diagnosis,
    candidates,
    snippet: bodyText.slice(0, 6000),
    bytes: bodyText.length,
    tabClicked,
  });
  console.log(`抓取完成：${diagnosis.kind} / ${diagnosis.reason} / 候选 ${candidates.length}`);
  await context.close();
} catch (err) {
  const msg = err?.message || String(err);
  writeResult({
    phase: 'error',
    msg,
    diagnosis: { kind: 'error', reason: '浏览器抓取未能完成', advice: msg },
    candidates: [],
  });
  try { await context?.close(); } catch { /* ignore */ }
  process.exit(1);
}
