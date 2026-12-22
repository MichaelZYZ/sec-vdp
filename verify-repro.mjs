// 复现与截图工作台端到端验证（Playwright Core + Edge headless）。
// 验证：1) 工作台可打开  2) 复现计划/时间线生成  3) 单步截图渲染  4) 一键截图包 ZIP 内含 PNG 与说明文件。
import { chromium } from 'playwright-core';
import fs from 'fs';
import path from 'path';
import os from 'os';

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = 'http://127.0.0.1:4173/#/repro';
const results = [];
const rec = (name, ok, detail = '') => { results.push({ name, ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} | ${name} | ${detail}`); };

const browser = await chromium.launch({ executablePath: EDGE, headless: true });
const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1440, height: 1000 } });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(String(e)));
page.on('console', (m) => {
  if (m.type() !== 'error') return;
  const t = m.text();
  // favicon / 站内静态资源 404 与本功能无关，过滤
  if (/favicon|404 \(Not Found\)/i.test(t)) return;
  errors.push('console: ' + t);
});

try {
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // 环境拉不到真实平台数据（系统按用户要求不预置假数据）。注入一条仅用于测试的
  // 带证据链夹具到隔离浏览器 context，验证工作台功能本身；不写入产品代码。
  await page.evaluate(() => {
    const now = new Date().toISOString();
    const steps = [
      { seq: 1, type: 'context', label: '检测上下文（作业 / 策略 / 资产 / 授权 / 时间）', payload: '证据链编号：EXT-TEST / JOB-0001\n采集时间：' + now + '\n目标资产：example.com\n授权工单：AUTH-TEST', hash: 'aaaaaaaa' },
      { seq: 2, type: 'request', label: '原始请求 / 采集命令', payload: 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: SEC-VDP-Controlled/1.0', hash: 'bbbbbbbb' },
      { seq: 3, type: 'response', label: '原始响应 / 采集输出', payload: 'HTTP/1.1 200 OK\nContent-Type: text/html\n（响应头中不存在 X-Content-Type-Options）', hash: 'cccccccc' },
      { seq: 4, type: 'hit', label: '命中点与期望值比对', payload: '命中位置：example.com/ 响应头集合\n期望：X-Content-Type-Options: nosniff\n实测：缺失', hash: 'dddddddd' },
      { seq: 5, type: 'criterion', label: '判定依据（公开标准）', payload: 'CWE-693 Protection Mechanism Failure\nCVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N → 4.3', hash: 'eeeeeeee' },
      { seq: 6, type: 'repro', label: '复现步骤', payload: '1. 在授权范围内对 example.com 发起根路径 GET 请求\n2. 检查响应头集合\n3. 与 OWASP Secure Headers 基线比对\n4. 复测确认', hash: 'ffffffff' },
    ];
    const proof = {
      chainId: 'PROOF-1234abcd', chainHash: '1234abcd', origin: 'controlled-simulation',
      originNote: '本证据链由 SEC-VDP 受控模拟引擎在授权测试范围内生成，非对公网真实目标的探测结果。',
      capturedAt: now, jobId: 'JOB-0001', policyId: 'POL-001',
      asset: { id: 'EXT-EXAMPLE', address: 'example.com', name: 'example.com' },
      authOrderId: 'AUTH-TEST', scope: ['example.com'],
      request: steps[1].payload, response: steps[2].payload, hitPoint: steps[3].payload,
      repro: ['步骤一', '步骤二', '步骤三', '步骤四'], steps,
    };
    const basis = {
      ruleId: 'SEC-WEB-001', ruleName: '响应头安全配置缺失检测',
      cwe: { id: 'CWE-693', name: 'Protection Mechanism Failure', url: 'https://cwe.mitre.org/data/definitions/693.html' },
      cvss: { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N', score: 4.3, formula: 'x', metrics: {} },
      standards: [{ name: 'OWASP', clause: 'A05', url: 'https://owasp.org' }],
      criterion: { expected: '含 nosniff', observed: '缺失', logic: '基线比对' },
      references: [{ name: 'CWE', url: 'https://cwe.mitre.org' }],
    };
    const finding = {
      id: 'F-TEST01', fingerprint: 'fp-test', assetId: 'EXT-EXAMPLE', vulnId: 'V-TEST',
      title: '响应头缺失安全配置', vulnType: '组件与配置', cwe: 'CWE-693', cvss: 4.3,
      location: '/', param: 'X-Content-Type-Options', confidence: 1, sources: ['web-engine'],
      evidence: [], riskScore: 4.3, riskLevel: '中危', scoreFactors: { cvss: 4.3, exposure: 1, importance: .5, threat: .4, reachability: .6 },
      status: '已确认', assignee: '测试', dueAt: now, createdAt: now, history: [],
      remediation: '添加安全响应头', externalStatus: '未提交', basis, proof,
    };
    const platform = {
      id: 'PLAT-TEST', name: '补天 SRC', code: 'butian', endpoint: '', authType: 'Bearer',
      credentialRef: '', enabled: true, autoFetch: false, fetchIntervalMin: 60, status: '未配置',
      fieldMap: { title: 'title', target: 'target', reward: 'reward', deadline: 'deadline', severity: 'severity' },
    };
    const task = {
      id: 'TASK-TEST', platformId: 'PLAT-TEST', externalId: 'BT-TEST', title: '申通 SRC',
      target: 'example.com', targetType: 'web', severity: '中危', reward: 0, deadline: now,
      scope: ['example.com'], status: '已出报告', receivedAt: now, findingIds: ['F-TEST01'], authorized: true,
    };
    const seed = JSON.parse(localStorage.getItem('sec-vdp-db-v7') || '{}');
    seed.findings = [finding];
    seed.externalTasks = [task];
    seed.platforms = [platform];
    seed.assets = [{ id: 'EXT-EXAMPLE', name: 'example.com', address: 'example.com', type: 'web', org: '测试', owner: '测试', importance: '一般', exposure: '互联网', sensitivity: '', lifecycle: '在用', sources: [], components: [], firstSeen: now, lastSeen: now, tags: [] }];
    localStorage.setItem('sec-vdp-db-v7', JSON.stringify(seed));
  });
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // 1) 工作台可打开
  const title = await page.locator('.topbar-title').textContent().catch(() => '');
  rec('工作台页面打开', /复现与截图/.test(title || ''), `标题=${title}`);

  // 默认标签已改为「真实浏览器复现」，本脚本验证的是「证据链重放卡片」标签，先切过去
  await page.getByRole('tab', { name: /证据链重放卡片/ }).click();
  await page.waitForTimeout(600);

  // 2) 漏洞下拉有选项（工作台 toolbar 内的 Select，不是顶栏角色选择器）
  const select = page.locator('.toolbar .ant-select').first();
  await select.click();
  await page.waitForTimeout(400);
  const opts = await page.locator('.ant-select-dropdown:visible .ant-select-item-option').allTextContents();
  rec('漏洞候选下拉非空', opts.length > 0, `${opts.length} 项：${opts.slice(0, 2).join(' | ')}`);
  if (opts.length) await page.locator('.ant-select-dropdown:visible .ant-select-item-option').first().click();
  await page.waitForTimeout(600);

  // 3) 复现计划：证据链行 + 步骤时间线
  const chainRow = await page.getByText(/链哈希 [0-9a-f]{8}/).count();
  rec('复现计划显示证据链哈希', chainRow > 0, `命中 ${chainRow}`);
  const timelineItems = await page.locator('.ant-timeline-item').count();
  rec('复现步骤时间线生成', timelineItems >= 6, `${timelineItems} 个环节`);

  // 4) 生成当前步骤截图
  await page.getByRole('button', { name: /生成当前步骤截图/ }).click();
  await page.waitForTimeout(700);
  const imgCount = await page.locator('.ant-image img').count();
  const imgSrc = imgCount ? await page.locator('.ant-image img').first().getAttribute('src') : '';
  rec('单步复现卡片渲染为PNG', !!imgSrc && imgSrc.startsWith('data:image/png'), `img=${imgSrc?.slice(0, 30)}…`);

  // 5) 一键生成全部截图包 ZIP
  const dlPromise = page.waitForEvent('download', { timeout: 20000 });
  await page.getByRole('button', { name: /一键生成全部截图并下载/ }).click();
  const dl = await dlPromise;
  const tmp = path.join(os.tmpdir(), 'sec-vdp-repro-' + Date.now() + '.zip');
  await dl.saveAs(tmp);
  const buf = fs.readFileSync(tmp);
  rec('截图包ZIP已下载', buf.length > 1000, `文件名=${dl.suggestedFilename()} 大小=${buf.length}B`);

  // ZIP 内是否含 PNG（PNG magic 字节）与说明文件（UTF-8 解码）
  let pngCount = 0;
  for (let i = 0; i < buf.length - 3; i++) {
    if (buf[i] === 0x89 && buf[i+1] === 0x50 && buf[i+2] === 0x4e && buf[i+3] === 0x47) pngCount++;
  }
  rec('ZIP含PNG复现截图', pngCount >= 6, `PNG 数量=${pngCount}`);
  const utf = buf.toString('utf8');
  const hasManifest = utf.includes('截图清单') && utf.includes('复现步骤');
  rec('ZIP含清单与复现步骤', hasManifest, `清单=${hasManifest}`);
  const hasAttribution = utf.includes('beian.miit.gov.cn') || utf.includes('gsxt.gov.cn');
  rec('ZIP含归属取证官方入口', hasAttribution, `入口=${hasAttribution}`);
  fs.unlinkSync(tmp);

  rec('无运行时错误', errors.length === 0, errors.slice(0, 3).join(' || '));
} catch (e) {
  rec('脚本执行', false, e instanceof Error ? e.message : String(e));
} finally {
  await browser.close();
}

const failed = results.filter((r) => !r.ok);
console.log(`\n==== ${results.length - failed.length}/${results.length} PASS ====`);
process.exit(failed.length ? 1 : 0);
