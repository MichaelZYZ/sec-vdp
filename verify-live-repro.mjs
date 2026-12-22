import { chromium } from 'playwright-core';
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const b = await chromium.launch({ executablePath: EDGE, headless: true });
const ctx = await b.newContext({ viewport: { width: 1500, height: 1000 } });
const p = await ctx.newPage();
const errors = [];
p.on('pageerror', e => errors.push('pageerror: ' + e.message));
p.on('console', m => { if (m.type() === 'error' && !/favicon|Failed to load resource/.test(m.text())) errors.push('console: ' + m.text()); });
const rec = (n, ok, d = '') => console.log((ok ? 'PASS' : 'FAIL') + ' | ' + n + (d ? ' | ' + d : ''));
try {
  await p.goto('http://127.0.0.1:4173/#/repro', { waitUntil: 'networkidle' });
  await p.waitForTimeout(1200);
  const body = await p.locator('body').innerText();
  rec('工作台打开', /复现与截图|真实浏览器复现/.test(body));
  rec('真实浏览器复现Tab默认显示', /真实浏览器复现：本机 Edge 真实打开目标/.test(body));
  rec('目标URL输入框存在', await p.getByPlaceholder(/目标网址/).count() > 0);
  const rows = await p.locator('.ant-table-tbody tr.ant-table-row').count();
  rec('默认复现步骤>=2', rows >= 2, 'rows=' + rows);

  await p.getByPlaceholder(/目标网址/).fill('http://127.0.0.1:4173/');
  await p.getByPlaceholder(/allowedHosts/).fill('127.0.0.1');
  await p.getByRole('button', { name: /启动真实浏览器复现/ }).click();
  rec('已点击启动复现', true);

  let done = false, detail = '';
  for (let i = 0; i < 35; i++) {
    await p.waitForTimeout(1000);
    const t = await p.locator('body').innerText();
    if (/真实截图结果/.test(t) && /复现完成/.test(t)) {
      const imgs = await p.locator('.ant-image img').count();
      if (imgs > 0 && await p.getByRole('button', { name: /打包下载全部真实截图/ }).count() > 0) {
        done = true; detail = 'imgs=' + imgs; break;
      }
    }
  }
  rec('真实截图渲染完成且可打包', done, detail);
  const t2 = await p.locator('body').innerText();
  rec('时间线显示步骤成功', /步骤时间线/.test(t2) && /成功/.test(t2));
  rec('零运行时错误', errors.length === 0, errors.slice(0, 3).join(' || '));
} catch (e) {
  console.log('FAIL | 脚本异常 | ' + e.message);
}
await b.close();
