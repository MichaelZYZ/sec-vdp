// 验证报告包 ZIP 按「上传/粘贴/核验」三层目录分层，且证据附件 zip 可被识别。
import { chromium } from 'playwright-core';
import fs from 'fs';
import path from 'path';
import os from 'os';

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const results = [];
const rec = (name, ok, detail = '') => { results.push({ name, ok }); console.log(`${ok ? 'PASS' : 'FAIL'} | ${name} | ${detail}`); };

const browser = await chromium.launch({ executablePath: EDGE, headless: true });
const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1440, height: 1000 } });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(String(e)));
page.on('console', (m) => { if (m.type() === 'error' && !/favicon|404 \(Not Found\)/i.test(m.text())) errors.push(m.text()); });

// 用 Playwright 从 esm 动态构造 bundle 不方便，这里走 UI：注入夹具→任务广场→发布弹窗。
try {
  await page.goto('http://127.0.0.1:4173/#/tasks', { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);
  await page.evaluate(() => {
    const now = new Date().toISOString();
    const steps = [
      { seq:1,type:'context',label:'上下文',payload:'授权测试范围',hash:'aaaaaaaa' },
      { seq:2,type:'request',label:'请求',payload:'GET / HTTP/1.1\nHost: example.com',hash:'bbbbbbbb' },
      { seq:3,type:'response',label:'响应',payload:'HTTP/1.1 200 OK',hash:'cccccccc' },
      { seq:4,type:'hit',label:'命中',payload:'缺失 nosniff',hash:'dddddddd' },
      { seq:5,type:'criterion',label:'依据',payload:'CWE-693',hash:'eeeeeeee' },
      { seq:6,type:'repro',label:'复现',payload:'1. 请求 2. 检查',hash:'ffffffff' },
    ];
    const proof = { chainId:'PROOF-1234abcd',chainHash:'1234abcd',origin:'controlled-simulation',
      originNote:'本证据链由 SEC-VDP 受控模拟引擎在授权测试范围内生成，非对公网真实目标的探测结果。',
      capturedAt:now,jobId:'JOB-0001',policyId:'POL-001',asset:{id:'EXT-EXAMPLE',address:'example.com',name:'example.com'},
      authOrderId:'AUTH-TEST',scope:['example.com'],request:steps[1].payload,response:steps[2].payload,
      hitPoint:steps[3].payload,repro:['步骤一','步骤二'],steps };
    const basis = { ruleId:'SEC-WEB-001',ruleName:'响应头检测',cwe:{id:'CWE-693',name:'Protection Mechanism Failure',url:'https://cwe.mitre.org'},
      cvss:{vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',score:4.3,formula:'x',metrics:{}},
      standards:[{name:'OWASP',clause:'A05',url:'https://owasp.org'}],criterion:{expected:'含nosniff',observed:'缺失',logic:'比对'},
      references:[{name:'CWE',url:'https://cwe.mitre.org'}] };
    const finding = { id:'F-TEST01',fingerprint:'fp',assetId:'EXT-EXAMPLE',vulnId:'V-T',title:'响应头缺失安全配置',
      vulnType:'组件与配置',cwe:'CWE-693',cvss:4.3,location:'/',param:'X-Content-Type-Options',confidence:1,
      sources:['web-engine'],evidence:[],riskScore:4.3,riskLevel:'中危',scoreFactors:{cvss:4.3,exposure:1,importance:.5,threat:.4,reachability:.6},
      status:'已确认',assignee:'测试',dueAt:now,createdAt:now,history:[],remediation:'添加响应头',externalStatus:'未提交',basis,proof };
    const platform = { id:'PLAT-TEST',name:'补天 SRC',code:'butian',endpoint:'',authType:'Bearer',credentialRef:'',
      enabled:true,autoFetch:false,fetchIntervalMin:60,status:'未配置',fieldMap:{title:'title',target:'target',reward:'reward',deadline:'deadline',severity:'severity'} };
    const task = { id:'TASK-TEST',platformId:'PLAT-TEST',externalId:'BT-TEST',title:'申通 SRC',target:'example.com',
      targetType:'web',severity:'中危',reward:0,deadline:now,scope:['example.com'],status:'已出报告',receivedAt:now,
      findingIds:['F-TEST01'],authorized:true };
    const seed = JSON.parse(localStorage.getItem('sec-vdp-db-v7') || '{}');
    seed.findings=[finding]; seed.externalTasks=[task]; seed.platforms=[platform];
    seed.assets=[{id:'EXT-EXAMPLE',name:'example.com',address:'example.com',type:'web',org:'t',owner:'t',importance:'一般',
      exposure:'互联网',sensitivity:'',lifecycle:'在用',sources:[],components:[],firstSeen:now,lastSeen:now,tags:[]}];
    localStorage.setItem('sec-vdp-db-v7', JSON.stringify(seed));
  });
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForTimeout(500);

  // 任务在表格里，先点行打开详情 Drawer，再点「一键发布到平台」
  const row = page.locator('.ant-table-tbody tr.ant-table-row').first();
  let opened = false;
  if (await row.count()) {
    await row.click();
    await page.waitForTimeout(500);
    const pub = page.getByRole('button', { name: /一键发布到平台|一键发布/ }).first();
    if (await pub.count()) { await pub.click(); await page.waitForTimeout(800); opened = true; }
  }
  rec('发布弹窗可打开', opened, opened ? '' : `表格行数=${await row.count()}`);
  if (!opened) throw new Error('无法打开发布弹窗');

  // 检查「不是所有文件都能上传」提示
  const warn = await page.getByText(/不是所有文件都能上传到平台/).count();
  rec('弹窗有分层说明 Alert', warn > 0, `命中 ${warn}`);

  // 检查三个去向 Tag
  const g1 = await page.getByText(/要上传到平台/).count();
  const g2 = await page.getByText(/复制到表单/).count();
  const g3 = await page.getByText(/本地核验/).count();
  rec('文件清单按三类去向分组', g1 > 0 && g2 > 0 && g3 > 0, `上传${g1}/粘贴${g2}/核验${g3}`);

  // 下载合规包 ZIP
  const dlPromise = page.waitForEvent('download', { timeout: 20000 });
  await page.getByRole('button', { name: /下载合规包 ZIP/ }).click();
  const dl = await dlPromise;
  const tmp = path.join(os.tmpdir(), 'sec-vdp-struct-' + Date.now() + '.zip');
  await dl.saveAs(tmp);
  const buf = fs.readFileSync(tmp);
  const utf = buf.toString('utf8');
  rec('合规包ZIP已下载', buf.length > 1000, `${buf.length}B`);

  // 三层目录名出现在 ZIP（UTF-8 文件名）
  rec('ZIP含01上传目录', utf.includes('01_要上传到平台'), '');
  rec('ZIP含02粘贴目录', utf.includes('02_复制到表单'), '');
  rec('ZIP含03核验目录', utf.includes('03_本地核验_勿上传'), '');
  rec('ZIP含先读我文件', utf.includes('提交说明_先读我'), '');

  // 证据附件 zip：ZIP 内嵌 ZIP（其本地头签名 PK\x03\x04 内嵌），且文件名含证据附件
  rec('ZIP含证据附件zip', utf.includes('证据附件.zip'), '');
  // 内嵌 zip 自身也有 EOCD；数 PK\x05\x06 签名应 >= 2（外层+内嵌）
  let eocd = 0;
  for (let i = 0; i < buf.length - 3; i++) {
    if (buf[i] === 0x50 && buf[i+1] === 0x4b && buf[i+2] === 0x05 && buf[i+3] === 0x06) eocd++;
  }
  rec('证据附件zip为真实内嵌ZIP', eocd >= 2, `EOCD 签名数=${eocd}`);

  rec('无运行时错误', errors.length === 0, errors.slice(0,2).join(' | '));
  fs.unlinkSync(tmp);
} catch (e) {
  rec('脚本执行', false, e instanceof Error ? e.message : String(e));
} finally {
  await browser.close();
}
const failed = results.filter((r) => !r.ok);
console.log(`\n==== ${results.length - failed.length}/${results.length} PASS ====`);
process.exit(failed.length ? 1 : 0);
