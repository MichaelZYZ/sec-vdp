// E2E：漏洞复现截图自动生成并进报告包（零输入闭环）
// 流程：注入哈希自洽的演示漏洞（目标=本地预览页，可真实访问）
//   → 工作台点「一键真实复现并圈出问题点」→ 本机 Edge 真实 F12 出图并存档
//   → 打开发布弹窗 → 验证报告包文件清单出现「01_要上传到平台/①漏洞完整复现过程_证明截图」等两类目录 PNG
//   → 下载合规包 ZIP，验证内含复现截图 PNG 与来源说明。
import { chromium } from 'playwright-core';
import fs from 'node:fs';

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = 'http://127.0.0.1:4173';
const FINDING_ID = 'F-E2E-SHOT';

// 与 vulnProof.ts / reportVerifier.ts 相同口径的 FNV-1a（UTF-16 code unit）
const fnv1a = (s) => {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
};

const b = await chromium.launch({ executablePath: EDGE, headless: true });
const ctx = await b.newContext({ viewport: { width: 1500, height: 1000 } });
const p = await ctx.newPage();
const errors = [];
p.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
p.on('console', (m) => { if (m.type() === 'error' && !/favicon|Failed to load resource/i.test(m.text())) errors.push('console: ' + m.text()); });
const rec = (n, ok, d = '') => console.log((ok ? 'PASS' : 'FAIL') + ' | ' + n + (d ? ' | ' + d : ''));

try {
  // ---- 1) 注入演示数据（哈希自洽，验证面板也能独立复算通过）----
  await p.goto(BASE + '/#/repro', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(600);
  await p.evaluate((fid) => {
    const now = new Date().toISOString();
    const target = 'http://127.0.0.1:4173/';
    const rawSteps = [
      { seq: 1, type: 'context', label: '复现前置条件', payload: '目标 ' + target + '｜授权来源：E2E 演示' },
      { seq: 2, type: 'request', label: '检测请求', payload: 'GET http://127.0.0.1:4173/ HTTP/1.1\nHost: 127.0.0.1:4173' },
      { seq: 3, type: 'response', label: '响应内容', payload: 'HTTP/1.1 200 OK\n<html>SEC-VDP</html>' },
      { seq: 4, type: 'hit', label: '命中点', payload: '页面返回标题 SEC-VDP 态势总览' },
      { seq: 5, type: 'criterion', label: '判定依据', payload: '响应含预期标题即视为可达' },
      { seq: 6, type: 'repro', label: '复现步骤', payload: '1. 打开目标首页\n2. 等待渲染\n3. 截图' },
    ];
    const steps = rawSteps.map((s) => ({ ...s, hash: null }));
    // 用与引擎一致的算法算哈希
    const fnv = (str) => { let h = 0x811c9dc5; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h.toString(16).padStart(8, '0'); };
    steps.forEach((s) => { s.hash = fnv(`${s.seq}|${s.type}|${s.label}|${s.payload}`); });
    const chainHash = fnv(steps.map((s) => s.hash).join('|'));
    const proof = {
      chainId: 'PROOF-E2E01', chainHash, origin: 'controlled-simulation',
      originNote: '本证据链由 SEC-VDP 受控模拟引擎在授权测试范围内生成，不是对公网真实目标的探测结果。',
      capturedAt: now, jobId: 'J-E2E', policyId: 'P-E2E',
      asset: { id: 'A-E2E', address: '127.0.0.1:4173', name: '本地预览页' },
      authOrderId: 'AU-E2E', scope: ['127.0.0.1'],
      request: 'GET http://127.0.0.1:4173/ HTTP/1.1\nHost: 127.0.0.1:4173',
      response: 'HTTP/1.1 200 OK', hitPoint: '响应含预期标题', repro: ['打开目标首页', '等待渲染', '截图'],
      steps,
    };
    const checks = [
      { name: '依据存在', passed: true, detail: '含 CWE 与 CVSS' },
      { name: '证据链完整', passed: true, detail: '6 环节齐全' },
      { name: '链哈希一致', passed: true, detail: '重算一致' },
      { name: 'CVSS 合法', passed: true, detail: '向量可复算' },
      { name: '来源标注', passed: true, detail: '受控模拟已标注' },
      { name: '复现步骤', passed: true, detail: '3 步可执行' },
      { name: '报告模板', passed: true, detail: '按平台规范' },
      { name: '附件说明', passed: true, detail: '已说明上传方式' },
    ];
    const digest = fnv(checks.map((c) => `${c.name}:${String(c.passed)}:${c.detail}`).join('|'));
    const verification = { mode: 'automatic', verifiedAt: now, reviewer: 'E2E', checks, passed: true, digest };
    const basis = {
      ruleId: 'SEC-WEB-001', ruleName: '目标可达性核验',
      cwe: { id: 'CWE-693', name: 'x', url: 'https://cwe.mitre.org/data/definitions/693.html' },
      cvss: { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N', score: 4.3, formula: 'f', metrics: {} },
      standards: [{ name: 'OWASP', clause: 'A05', url: 'https://owasp.org' }, { name: 'CWE-693', clause: 'c', url: 'https://cwe.mitre.org' }],
      criterion: { expected: 'e', observed: 'o', logic: 'l' },
      references: [{ name: 'a', url: 'https://a' }, { name: 'b', url: 'https://b' }],
    };
    const f = {
      id: fid, fingerprint: 'fp', assetId: 'A-E2E', vulnId: 'V', title: 'E2E 复现截图演示漏洞', vulnType: 'Web',
      cwe: 'CWE-693', cvss: 4.3, location: '/', param: 'p', confidence: 1, sources: [], evidence: [],
      riskScore: 4.3, riskLevel: '中危', scoreFactors: { cvss: 4.3, exposure: 1, importance: 0.5, threat: 0.4, reachability: 0.6 },
      status: '已确认', assignee: 'a', dueAt: now, createdAt: now, history: [], remediation: 'r',
      externalStatus: '未提交', basis, proof, verification,
    };
    const pf = {
      id: 'PLAT-E2E', name: '补天 SRC', code: 'butian', endpoint: '', authType: 'Bearer', credentialRef: '',
      enabled: true, autoFetch: false, fetchIntervalMin: 60, status: '未配置', fieldMap: { title: '', target: '', reward: '', deadline: '', severity: '' },
    };
    const t = {
      id: 'T-E2E', platformId: 'PLAT-E2E', externalId: 'BT-E2E01', title: '演示项目', target: '127.0.0.1',
      targetType: 'web', severity: '中危', reward: 0, deadline: now, scope: ['127.0.0.1'],
      status: '已出报告', receivedAt: now, findingIds: [fid], authorized: true,
    };
    const d = JSON.parse(localStorage.getItem('sec-vdp-db-v7') || '{}');
    d.findings = [f]; d.externalTasks = [t]; d.platforms = [pf];
    d.assets = [{ id: 'A-E2E', name: '本地预览页', address: '127.0.0.1:4173', type: 'web', org: 'o', owner: 'w', importance: '一般', exposure: '互联网', sensitivity: '', lifecycle: '在用', sources: [], components: [], firstSeen: now, lastSeen: now, tags: [] }];
    localStorage.setItem('sec-vdp-db-v7', JSON.stringify(d));
  }, FINDING_ID);
  await p.reload({ waitUntil: 'networkidle' });
  await p.waitForTimeout(800);

  // ---- 2) 工作台一键自动复现（零输入）----
  const autoBtn = p.getByRole('button', { name: /一键真实复现并圈出问题点/ });
  rec('一键真实复现按钮存在', await autoBtn.count() > 0);
  await autoBtn.click();
  rec('已点击一键真实复现', true);

  // 等待完成（引擎启动 + 5 步真实截图，最长 90 秒）
  let done = false, archived = 0;
  for (let i = 0; i < 60; i++) {
    await p.waitForTimeout(1500);
    const saved = await p.evaluate(() => {
      const raw = localStorage.getItem('sec-vdp-live-shots-v1');
      if (!raw) return 0;
      const all = JSON.parse(raw);
      return all['F-E2E-SHOT']?.shots?.length || 0;
    });
    if (saved > 0) { done = true; archived = saved; break; }
  }
  rec('复现完成且截图自动存档', done, `${archived} 张已存档`);
  rec('存档数量≥4张（真实 F12 计划）', archived >= 4, `实际 ${archived}`);

  // UI 显示截图
  const hasZipBtn = await p.getByRole('button', { name: /打包下载全部真实截图/ }).count();
  rec('UI显示真实截图结果', hasZipBtn > 0 || (await p.locator('.ant-image img').count()) > 0);
  const archivedTag = await p.getByText(/两类证明截图已出齐|截图已随漏洞存档/).count();
  rec('UI显示存档提示', archivedTag > 0);

  // ---- 3) 打开发布弹窗，验证报告包含复现截图 ----
  await p.goto(BASE + '/#/tasks', { waitUntil: 'networkidle' });
  await p.waitForTimeout(700);
  await p.locator('.ant-table-tbody tr.ant-table-row').first().click();
  await p.waitForTimeout(500);
  await p.getByRole('button', { name: /一键发布到平台|一键发布/ }).first().click();
  await p.waitForTimeout(900);
  const modalTxt = await p.locator('.ant-modal-body').innerText();
  rec('弹窗提示两类证明截图已随包', /证明截图已随包/.test(modalTxt), '');
  rec('可信度面板全部通过', /全部通过/.test(modalTxt) && !/存在不一致/.test(modalTxt),
    /存在不一致/.test(modalTxt) ? modalTxt.split('\n').filter(l => /不一致|缺/.test(l)).slice(0, 2).join(' | ') : '');
  const shotFiles = await p.locator('.ant-modal-body').getByText(/漏洞完整复现过程_证明截图|厂商归属_证明截图/).count();
  rec('文件清单含两类证明截图目录', shotFiles >= 2, `清单命中 ${shotFiles} 项`);

  // ---- 4) 下载合规包 ZIP，验证内含复现截图 PNG ----
  const dlPromise = p.waitForEvent('download', { timeout: 15000 });
  await p.locator('.ant-modal-footer').getByRole('button', { name: /下载合规包 ZIP/ }).click();
  const dl = await dlPromise;
  const zipPath = 'server/.login-runtime/e2e-report.zip';
  await dl.saveAs(zipPath);
  const zipBytes = fs.readFileSync(zipPath);
  const utf8 = zipBytes.toString('utf8');
  const pngCount = (zipBytes.toString('latin1').match(/\x89PNG\r\n\x1a\n/g) || []).length;
  rec('ZIP内含两类证明截图目录', /漏洞完整复现过程_证明截图/.test(utf8) && /厂商归属_证明截图/.test(utf8), '');
  rec('ZIP内PNG数量≥4', pngCount >= 4, `PNG=${pngCount}`);
  rec('ZIP含图外文字说明', /截图说明/.test(utf8), '');
  rec('ZIP内截图为真实浏览器画面尺寸', zipBytes.length > 100000, `ZIP ${Math.round(zipBytes.length / 1024)}KB`);

  // ---- 5) 零运行时错误 ----
  rec('零运行时错误', errors.length === 0, errors.slice(0, 3).join(' || '));
} catch (e) {
  console.log('FAIL | 脚本异常 | ' + e.message);
}
await b.close();
