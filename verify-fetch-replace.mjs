// 验证：每次拉取用平台最新列表覆盖该平台旧任务，其他平台任务不受影响。
import { chromium } from 'playwright-core';

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = 'http://127.0.0.1:4173';
const browser = await chromium.launch({ executablePath: EDGE, headless: true });
const page = await browser.newPage({ viewport: { width: 1500, height: 1000 } });
let pass = 0, fail = 0;
const rec = (name, ok, detail = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'} | ${name}${detail ? ' | ' + detail : ''}`); };

try {
  await page.goto(BASE + '/#/tasks', { waitUntil: 'networkidle' });
  await page.waitForTimeout(700);
  await page.evaluate(() => {
    const key = 'sec-vdp-db-v7';
    const db = JSON.parse(localStorage.getItem(key) || '{}');
    const now = new Date().toISOString();
    const hx = {
      id: 'PLAT-HX-TEST', name: '火线 SRC', code: 'huoxian', endpoint: 'POST /fireapi/fireapp/projectList/',
      authType: 'APIKey', credentialRef: '匿名只读列表', enabled: true, autoFetch: false, fetchIntervalMin: 60,
      status: '已连接', live: true, docs: 'https://www.huoxian.cn/',
      fieldMap: { title: 'name', target: 'defaultDomain', reward: 'reward_level', deadline: 'endtime', severity: 'reward_level' },
    };
    const other = {
      id: 'PLAT-OTHER-TEST', name: '其他平台', code: 'custom:other', endpoint: '', authType: 'Bearer',
      credentialRef: '', enabled: false, autoFetch: false, fetchIntervalMin: 60, status: '未配置',
      fieldMap: { title: '', target: '', reward: '', deadline: '', severity: '' },
    };
    const baseTask = {
      target: '', targetType: 'web', severity: '中危', reward: 0, deadline: '', scope: [], status: '待选择',
      receivedAt: now, findingIds: [], authorized: false,
    };
    db.platforms = [hx, other];
    db.externalTasks = [
      { ...baseTask, id: 'TASK-OLD-HX', platformId: hx.id, externalId: 'HX-OLD-999999', title: '应该被清理的旧火线单', note: '旧任务' },
      { ...baseTask, id: 'TASK-OTHER-KEEP', platformId: other.id, externalId: 'OTHER-KEEP', title: '其他平台旧任务应保留' },
    ];
    localStorage.setItem(key, JSON.stringify(db));
  });
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForTimeout(700);

  const card = page.locator('.kpi').filter({ hasText: '火线 SRC' });
  rec('火线平台卡片存在', await card.count() > 0);
  await card.getByRole('button', { name: /拉取并自动取范围/ }).click();

  let after = null;
  for (let i = 0; i < 60; i++) {
    await page.waitForTimeout(1000);
    after = await page.evaluate(() => {
      const db = JSON.parse(localStorage.getItem('sec-vdp-db-v7') || '{}');
      return db.externalTasks || [];
    });
    if (!after.some((t) => t.id === 'TASK-OLD-HX') && after.some((t) => t.externalId === 'HX-489')) break;
  }
  rec('旧火线任务已被清理', !!after && !after.some((t) => t.id === 'TASK-OLD-HX'));
  rec('已写入平台最新火线任务', !!after && after.some((t) => t.externalId === 'HX-489'));
  rec('其他平台任务保留', !!after && after.some((t) => t.id === 'TASK-OTHER-KEEP'));
  rec('火线任务使用新协议说明', !!after && after.filter((t) => t.platformId === 'PLAT-HX-TEST').every((t) => !/需签协议=是/.test(t.note || '')));
} catch (e) {
  rec('脚本执行', false, e.message);
} finally {
  await browser.close();
}
console.log(`\n==== ${pass} PASS / ${fail} FAIL ====`);
process.exitCode = fail ? 1 : 0;
