// E2E：真实浏览器复现（mode: 'real'）——本机有头 Edge 真实打开目标 + 真实 F12 + 红圈圈问题点。
// 断言：两类证明截图出齐 / 存在真实 F12 面板截图 / PNG 为真实渲染（非 setContent 假界面）/
//       红圈圈注命中 / 图外文字说明齐备 / 零系统说明文字印在图上 / 上报真实请求记录。
import fs from 'node:fs';
import path from 'node:path';

const BASE = 'http://127.0.0.1:4173';
const OUT = path.resolve('output');
fs.mkdirSync(OUT, { recursive: true });
let pass = 0, fail = 0;
const rec = (n, ok, d = '') => { ok ? pass++ : fail++; console.log((ok ? 'PASS' : 'FAIL') + ' | ' + n + (d ? ' | ' + d : '')); };

const target = 'https://example.com/';
const shots = [
  {
    seq: 1, category: 'repro', label: '复现起点 · 打开目标页面', url: target, capture: 'page',
    actions: [{ action: 'goto', url: target }, { action: 'wait', ms: 1200 }],
    circleKeywords: [], shotTitle: '01-打开目标页面',
    problemNote: '【图1·复现起点】本机 Edge 真实打开目标，画面为浏览器实际渲染。',
  },
  {
    seq: 2, category: 'repro', label: 'F12 请求常规区（圈出问题点）', url: target, capture: 'devtools',
    actions: [{ action: 'goto', url: target }, { action: 'wait', ms: 1500 }],
    circleKeywords: ['Request URL', '请求网址', 'Status Code', '状态代码', 'Remote Address', '远程地址', 'Referrer Policy', '常规', 'General'],
    shotTitle: '02-F12请求常规区',
    problemNote: '【图2·复现过程】真实 F12 Network 选中本次真实请求，红圈圈出常规区（请求网址/状态代码/远程地址）。',
  },
  {
    seq: 3, category: 'repro', label: 'F12 响应头（圈出命中点）', url: target, capture: 'devtools',
    actions: [{ action: 'goto', url: target }, { action: 'wait', ms: 1500 }],
    circleKeywords: ['响应标头', 'Response Headers', 'Content-Type', 'Cache-Control', 'Server', 'Date'],
    shotTitle: '03-F12响应头命中点',
    problemNote: '【图3·命中点】真实 F12 Headers 响应标头区，红圈指出缺失的安全响应头，对应 CWE-693。',
  },
  {
    seq: 4, category: 'attribution', label: '厂商归属证明 · 目标站主体信息', url: target, capture: 'page',
    actions: [{ action: 'goto', url: target }, { action: 'scroll', y: 100000 }, { action: 'wait', ms: 1000 }],
    circleKeywords: ['Example', 'example.com', 'IANA', 'Copyright', '©'],
    shotTitle: '01-目标站归属信息',
    problemNote: '【归属证明1】真实打开目标站并滚动页脚，红圈圈出主体信息（若存在）。',
  },
  {
    seq: 5, category: 'attribution', label: '厂商归属证明 · 工信部备案查询入口', url: 'https://beian.miit.gov.cn/', capture: 'page',
    actions: [{ action: 'goto', url: 'https://beian.miit.gov.cn/' }, { action: 'wait', ms: 1800 }],
    circleKeywords: ['备案', 'ICP', '工业和信息化部', '域名信息备案', '查询'],
    shotTitle: '02-工信部备案查询入口',
    problemNote: '【归属证明2】真实打开工信部 ICP 备案管理系统，红圈圈出官方查询入口。',
  },
];

try {
  const res = await fetch(`${BASE}/api/platform/live-repro`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mode: 'real', platform: 'custom:e2e', targetUrl: target, findingId: 'F-REAL-E2E',
      allowedHosts: ['example.com', 'beian.miit.gov.cn', 'www.gsxt.gov.cn'],
      headless: false, shots,
      meta: { findingId: 'F-REAL-E2E', title: '真实复现 E2E', targetUrl: target, host: 'example.com', chainId: 'PROOF-REAL', chainHash: 'abc12345', vendor: 'Example', platform: 'custom:e2e', externalId: 'BT-REAL-E2E' },
    }),
  }).then((r) => r.json());
  console.log('[start]', JSON.stringify(res));
  rec('API 启动 real 模式任务', !!res.ok && !!res.taskKey, res.error || res.taskKey);
  if (!res.ok) throw new Error(res.error || '启动失败');

  const key = res.taskKey;
  const deadline = Date.now() + 330000;
  let result = null;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 2000));
    const r = await fetch(`${BASE}/api/platform/live-repro-result?taskKey=${encodeURIComponent(key)}`).then((x) => x.json());
    if (r.phase !== result?.phase || r.done !== result?.done) console.log('[poll]', r.phase, r.msg || '');
    result = r;
    if (r.phase === 'done' || r.phase === 'error') break;
  }
  if (!result) throw new Error('轮询超时无结果');
  console.log('[result] phase=' + result.phase + ' shots=' + (result.shots || []).length + ' msg=' + result.msg);

  rec('任务完成（phase=done）', result.phase === 'done', result.msg || '');
  const all = result.shots || [];
  rec('产出截图 > 0', all.length > 0, `${all.length} 张`);
  const repro = all.filter((s) => s.category === 'repro');
  const attr = all.filter((s) => s.category === 'attribution');
  rec('①漏洞完整复现过程截图已出', repro.length > 0, `${repro.length} 张`);
  rec('②厂商归属证明截图已出', attr.length > 0, `${attr.length} 张`);
  rec('两类证明分目录字段齐全', all.every((s) => s.category === 'repro' || s.category === 'attribution'));
  rec('reproCount/attributionCount 上报', result.reproCount === repro.length && result.attributionCount === attr.length,
    `${result.reproCount}/${result.attributionCount}`);
  rec('使用真实 F12 DevTools 面板', !!result.devtoolsPanel && all.some((s) => s.devtoolsPanel), String(result.devtoolsPanel));
  rec('Edge 版本上报（真实浏览器）', /Edg\//.test(result.edgeVersion || ''), result.edgeVersion || '');

  // 导出 PNG 并校验为真实 PNG
  let pngOk = 0, circled = 0, realReqShots = 0;
  for (const s of all) {
    const m = /^data:image\/png;base64,(.+)$/s.exec(s.dataUrl || '');
    if (!m) continue;
    const buf = Buffer.from(m[1], 'base64');
    if (buf.length > 1000 && buf.slice(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) {
      pngOk++;
      const w = buf.readUInt32BE(16), h = buf.readUInt32BE(20);
      console.log(`  PNG ${s.name} ${w}x${h} ${buf.length}B circled=${s.circled} devtools=${s.devtoolsPanel} hit=${(s.circleHit || '').slice(0, 60)}`);
      fs.writeFileSync(path.join(OUT, `真实复现-${s.name}`), buf);
    }
    if (s.circled) circled++;
    if (Array.isArray(s.realRequests) && s.realRequests.length) realReqShots++;
  }
  rec('全部为合法真实 PNG（非合成 HTML）', pngOk === all.length, `${pngOk}/${all.length}`);
  rec('至少一张成功圈出问题点（红圈）', circled > 0, `${circled} 张带红圈`);
  rec('CDP 记录到本次会话真实请求', realReqShots > 0, `${realReqShots} 张附上真实请求`);
  rec('每张带图外文字说明 problemNote', all.every((s) => typeof s.problemNote === 'string' && s.problemNote.length > 0));
  rec('截图不含教学文字（引擎不再 setContent 证据视图）',
    !all.some((s) => /截图要求|本环节|关键行|步骤 \d+\/\d+|链哈希|来源声明/.test(s.title || s.label || '')),
    '标题/标签无教学字样');
  rec('disclaimer 明确真实 F12 与零图上文字', /真实 F12|红圈为事后标注/.test(result.disclaimer || ''), (result.disclaimer || '').slice(0, 90));

  // 引擎源码层面：real-repro.mjs 不得含 setContent 渲染证据画面
  const src = fs.readFileSync('server/real-repro.mjs', 'utf8');
  rec('引擎不含 renderEvidenceHtml / EVIDENCE_CSS 假界面', !/renderEvidenceHtml|EVIDENCE_CSS|renderRawLines/.test(src));
  rec('引擎用 Page.captureScreenshot 截真实 DevTools', /Page\.captureScreenshot/.test(src) && /fromSurface/.test(src));
  rec('引擎用 CDP Network 抓真实报文', /Network\.enable/.test(src));
  rec('引擎叠加纯红圈（SVG ellipse，无 <text>）', /ellipse/.test(src) && !/<text[ >]/.test(src));

  console.log(`\n结果：${pass} PASS / ${fail} FAIL`);
  fs.writeFileSync(path.join(OUT, '_verify-real-shots.json'), JSON.stringify({ pass, fail, result: { phase: result.phase, msg: result.msg, reproCount: result.reproCount, attributionCount: result.attributionCount, devtoolsPanel: result.devtoolsPanel, edgeVersion: result.edgeVersion, shots: all.map((s) => ({ name: s.name, category: s.category, circled: s.circled, circleHit: s.circleHit, devtoolsPanel: s.devtoolsPanel, problemNote: s.problemNote, realRequests: s.realRequests })) } }, null, 2));
  process.exit(fail ? 1 : 0);
} catch (e) {
  console.error('FATAL', e);
  process.exit(1);
}
