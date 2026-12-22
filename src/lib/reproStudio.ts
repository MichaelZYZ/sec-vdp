// 复现与截图工作台内核。
//
// 用户要的是「把报告里『按步骤截图』那段占位文字，变成真正能用的复现功能 + 截图产出」。
// 本模块做两件事：
//   1. 复现功能：把每条漏洞已有的证据链（6 环节 + 复现步骤 + 判定依据）重放成结构化的复现计划，
//      每一步明确「证据链记录了什么」与「真实复现时该截什么图」。
//   2. 截图工具：用 Canvas 把每一步渲染成 PNG 复现卡片（带品牌带、链哈希、来源水印），
//      连同「归属证明取证指引图 + 截图清单 + 完整复现步骤」打包成 ZIP，开箱即用。
//
// 合规底线（不可绕过）：
//   这些 PNG 是「依据证据链重放的复现过程可视化卡片」，每章都印有水印与来源声明，
//   明确标注「非公网真实目标截图」。平台要求的真实复现截图 / 归属证明截图属于外部实物材料，
//   本系统不生成、不伪造；卡片里的「真实复现截图指引」告诉用户每一步实际该截什么、怎么截。
//   归属证明只给「取证指引 + 官方查询入口」，绝不伪造备案 / 官网 / 搜索结果截图。

import type { DB, ExternalTask, Finding, ProofStep } from '../types';
import { resolveVendorIndustry, type VendorIndustryProfile } from '../data/vendorRegistry';
import type { ZipEntry } from './zip';

export interface ReproStepPlan {
  seq: number;
  label: string;
  type: ProofStep['type'] | 'attribution';
  /** 证据链记录的原文（可核对） */
  body: string;
  /** 真实复现时该截什么图（本系统不代截） */
  shotGuide: string;
  /** 截图卡片标题 */
  shotTitle: string;
}

export interface ReproPlan {
  findingId: string;
  title: string;
  platformCode: string;
  externalId: string;
  chainId: string;
  chainHash: string;
  address: string;
  vendor: string;
  capturedAt: string;
  originNote: string;
  steps: ReproStepPlan[];
  stem: string;
}

export interface ReproScreenshot {
  name: string;
  title: string;
  dataUrl: string;
  bytes: Uint8Array;
}

/** 系统自己整理的「每个环节该截什么图」的硬性要求。引擎逐环节按此产出合规证据画面。 */
export const SHOT_GUIDES: Record<string, string> = {
  context: '截图要求：截取浏览器地址栏 + 目标首页，地址栏须可见完整域名；若为命令行采集，截取终端窗口并包含主机名与命令。',
  request: '截图要求：在 Burp Suite / 浏览器开发者工具中截取该请求的原始报文（含 Host、路径与参数），关键行高亮；Cookie / Token 等凭据须脱敏。',
  response: '截图要求：截取对应的原始响应报文，标出关键字段或与基线的差异行；凭据、个人信息、内网地址须脱敏。',
  hit: '截图要求：截取能同时看到「期望值」与「实测值」的对比界面，圈出命中点；一图一命中，避免多问题混在一张图。',
  criterion: '截图要求：截取公开标准原文页面（CWE / OWASP / CIS / FIRST CVSS），高亮相关条款，地址栏可见来源网址与标准编号。',
  repro: '截图要求：按下方每一步操作逐步截取，每步一张、按复现顺序编号，每张含完整 URL 地址栏；确保审核照做能复现。',
  attribution: '截图要求：截取工信部备案 / 官网关于页 / 企业信用公示 / 搜索结果中能证明该域名或主体归属厂商的页面，含地址栏与主体名称。',
};

/** 由证据链生成复现计划；老缓存无证据链时给出降级说明，不伪造内容 */
export function buildReproPlan(f: Finding, task: ExternalTask, db: DB): ReproPlan {
  const platform = db.platforms.find((p) => p.id === task.platformId);
  const proof = f.proof;
  const chainId = proof?.chainId ?? '证据链未生成';
  const chainHash = proof?.chainHash ?? '—';
  const asset = db.assets.find((a) => a.id === f.assetId);
  const address = (asset?.address || task.target || f.location || '待确认目标').replace(/^\*\./, '');
  const vendor = (task.title || '').replace(/\s*(SRC|安全应急响应中心|众测|漏洞响应平台|专项|项目|闪测)\s*$/gi, '').trim() || task.title || '待确认厂商';
  const steps: ReproStepPlan[] = [];

  if (proof) {
    for (const s of proof.steps) {
      steps.push({
        seq: s.seq,
        label: s.label,
        type: s.type,
        body: s.payload,
        shotGuide: SHOT_GUIDES[s.type] ?? '截图要求：截取可证明该步骤的界面，含完整地址栏与关键信息。',
        shotTitle: `${s.seq}-${s.type}`,
      });
    }
  } else {
    steps.push({
      seq: 1, label: '复现前置条件', type: 'context',
      body: `目标：${address}\n厂商：${vendor}\n授权来源：${task.externalId} ${task.title}\n说明：该漏洞记录生成于证据链体系启用前，无结构化证据链可重放。`,
      shotGuide: SHOT_GUIDES.context, shotTitle: '1-context',
    });
  }

  // 归属证明取证指引（单独一张，只给指引与官方入口，不生成假截图）
  steps.push({
    seq: steps.length + 1,
    label: '厂商归属证明（取证指引，非截图本身）',
    type: 'attribution',
    body: '',
    shotGuide: SHOT_GUIDES.attribution,
    shotTitle: `${steps.length + 1}-attribution-guide`,
  });

  const stem = `${platform?.code ?? 'ext'}-${task.externalId}-${f.id}-repro`.replace(/[\\/:*?"<>|]/g, '-');
  return {
    findingId: f.id, title: f.title, platformCode: platform?.code ?? '', externalId: task.externalId,
    chainId, chainHash, address, vendor,
    capturedAt: proof?.capturedAt ?? new Date().toISOString(),
    originNote: proof?.originNote ?? '该记录无结构化证据链，本卡片不作为漏洞证据。',
    steps, stem,
  };
}

// ---------------------------------------------------------------- 自动复现步骤推导（零输入）
// 从一条 Finding 的证据链 / 资产 / 任务信息，推导出可直接交给真实浏览器引擎执行的步骤，
// 让用户不必手填目标 URL 与复现步骤。推导只依赖已有数据，不臆造目标。

export interface AutoDerivedRepro {
  targetUrl: string;
  allowedHosts: string[];
  steps: {
    action: 'goto' | 'wait' | 'screenshot' | 'scroll';
    url?: string; ms?: number; y?: number;
    shotTitle: string; note: string; settleMs: number;
  }[];
  /** 推导依据说明 */
  basis: string;
  /** 目标是否可疑（占位 / 通配 / 缺失） */
  suspicious: boolean;
}

/** 把地址规范化为可访问的 URL（补协议、去通配符前缀） */
function toUrl(raw: string): string {
  let s = String(raw ?? '').trim().replace(/^\*\./, '');
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  return s;
}

function hostOf(url: string): string {
  try { return new URL(url).hostname; } catch { return ''; }
}

/**
 * 从证据链自动推导真实浏览器复现步骤。
 * 优先级：proof.request 中的完整 URL > proof.asset.address > task.target > f.location。
 * 推出 goto 首页、goto 漏洞 URL（若不同）、等待渲染、滚动截全图四步，每步自动截图。
 */
export function deriveAutoRepro(f: Finding, task: ExternalTask, db: DB): AutoDerivedRepro {
  const proof = f.proof;
  const asset = db.assets.find((a) => a.id === f.assetId);

  // 1) 从 request 首行提取 URL（如 "GET http://host/path?x=1 HTTP/1.1" 或 "GET /path HTTP/1.1"）
  let urlFromRequest = '';
  const req = String(proof?.request ?? '');
  const hostHeader = (req.match(/^Host:\s*(.+)$/im) || [])[1]?.trim() || '';
  const firstLine = req.split('\n')[0] || '';
  const m = firstLine.match(/^[A-Z]+\s+(\S+)\s+HTTP/i);
  if (m) {
    const p = m[1];
    if (/^https?:\/\//i.test(p)) urlFromRequest = p;
    else if (hostHeader) urlFromRequest = `https://${hostHeader}${p.startsWith('/') ? p : '/' + p}`;
  }

  // 2) 目标候选，按可信度排序
  const candidates = [
    urlFromRequest,
    proof?.asset?.address,
    asset?.address,
    task.target,
    f.location,
  ].filter((x) => x && !/待确认|手工|manual/i.test(x));

  let targetUrl = '';
  for (const c of candidates) {
    const u = toUrl(c ?? '');
    if (u && !u.includes('待确认')) { targetUrl = u; break; }
  }

  const host = hostOf(targetUrl);
  const suspicious = !targetUrl || /待确认|example\.(com|org)|localhost|127\.0\.0\.1/i.test(targetUrl);
  const allowedHosts = host ? [host] : [];

  const steps: AutoDerivedRepro['steps'] = [];
  if (targetUrl) {
    steps.push({ action: 'goto', url: targetUrl, shotTitle: '01-目标首页含地址栏', note: '打开目标首页，截图含浏览器地址栏与完整域名', settleMs: 1200 });
    steps.push({ action: 'wait', ms: 1200, shotTitle: '02-页面渲染完成', note: '等待页面渲染与脚本执行完成', settleMs: 800 });
    steps.push({ action: 'screenshot', shotTitle: '03-复现现场首屏', note: '记录漏洞复现的页面首屏实际画面', settleMs: 600 });
    steps.push({ action: 'scroll', y: 900, shotTitle: '04-页面主体内容', note: '滚动到页面主体，记录关键区域', settleMs: 800 });
    steps.push({ action: 'screenshot', shotTitle: '05-关键区域画面', note: '记录滚动后的关键区域实际画面', settleMs: 600 });
  }

  const basis = [
    urlFromRequest ? `证据链 request 提取到 ${urlFromRequest}` : '',
    proof?.asset?.address ? `证据链资产 ${proof.asset.address}` : '',
    asset?.address ? `资产库 ${asset.address}` : '',
    task.target ? `任务目标 ${task.target}` : '',
  ].filter(Boolean).join('；') || '未找到可用的目标地址';

  return { targetUrl, allowedHosts, steps, basis, suspicious };
}

// ---------------------------------------------------------------- Canvas 渲染

const FONT_SANS = '"Microsoft YaHei", "PingFang SC", "Helvetica Neue", Arial, sans-serif';
const FONT_MONO = 'Consolas, "Courier New", monospace';

function hexToRgba(hex: string, alpha: number): string {
  const h = hex.replace('#', '');
  const n = parseInt(h.length === 3 ? h.split('').map((c) => c + c).join('') : h, 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number): void {
  const rr = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rr, y);
  ctx.lineTo(x + w - rr, y); ctx.quadraticCurveTo(x + w, y, x + w, y + rr);
  ctx.lineTo(x + w, y + h - rr); ctx.quadraticCurveTo(x + w, y + h, x + w - rr, y + h);
  ctx.lineTo(x + rr, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - rr);
  ctx.lineTo(x, y + rr); ctx.quadraticCurveTo(x, y, x + rr, y);
  ctx.closePath();
}

function wrapText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number, maxLines: number): string[] {
  const out: string[] = [];
  for (const raw of String(text ?? '').split('\n')) {
    if (!raw) { out.push(''); continue; }
    let cur = '';
    for (const ch of raw) {
      const test = cur + ch;
      if (ctx.measureText(test).width > maxWidth && cur) { out.push(cur); cur = ch; }
      else cur = test;
    }
    out.push(cur);
  }
  if (out.length > maxLines) {
    const kept = out.slice(0, maxLines);
    const last = kept[maxLines - 1];
    kept[maxLines - 1] = last.slice(0, Math.max(0, last.length - 1)) + '…';
    kept.push('（内容已折叠，完整原文见随包 evidence.txt / poc.http）');
  }
  return out;
}

interface RenderOpts {
  plan: ReproPlan;
  step: ReproStepPlan;
  vendorProfile?: VendorIndustryProfile | null;
}

/** 渲染单张复现卡片，返回 PNG（dataUrl 供预览，bytes 供打包） */
export function renderReproCard(opts: RenderOpts): ReproScreenshot {
  const { plan, step } = opts;
  // 归属卡片的工商字段由 plan 自带上下文解析；调用方也可显式传入覆盖。
  const vendorProfile = opts.vendorProfile ?? resolveVendorIndustry(
    plan.platformCode, plan.externalId, plan.title,
  )?.profile ?? null;
  const W = 1180;
  const PAD = 44;
  const BAND = 86;
  const LINE = 21;
  const bodyFont = 13;
  const tmp = document.createElement('canvas');
  const tctx = tmp.getContext('2d')!;

  // 归属证明卡片：正文放取证要素与官方入口
  let bodyText = step.body || '';
  if (step.type === 'attribution') {
    const p = vendorProfile;
    bodyText = [
      `厂商（任务）：${plan.vendor}`,
      p ? `工商登记全称：${p.legalName}` : '工商登记全称：未收录（本系统不猜测）',
      p ? `统一社会信用代码：${p.unifiedCode}` : '',
      p ? `所属行业：${p.industry}｜行业分类：${p.industryCategory.join('、')}` : '',
      p ? `注册地：${p.region.join(' / ')}` : '',
      '',
      '官方查询入口（本卡片仅给入口，不生成查询结果的截图）：',
      '① 工信部 ICP / 域名备案：https://beian.miit.gov.cn',
      '② 国家企业信用信息公示系统：https://www.gsxt.gov.cn',
      '③ 爱企查：https://aiqicha.baidu.com ｜ 企查查：https://www.qcc.com',
      '④ 厂商官网「关于我们 / 公司简介」页面',
      p && p.sources.length ? `\n本系统工商信息来源：\n${p.sources.map((s) => `- ${s.title}：${s.url}`).join('\n')}` : '',
    ].filter((x) => x !== '').join('\n');
  }

  tctx.font = `${bodyFont}px ${FONT_MONO}`;
  const bodyLines = wrapText(tctx, bodyText, W - PAD * 2 - 32, 26);
  tctx.font = `${bodyFont + 1}px ${FONT_SANS}`;
  const guideLines = wrapText(tctx, step.shotGuide, W - PAD * 2 - 32, 6);

  const bodyBoxY = BAND + 80;
  const bodyBoxH = bodyLines.length * LINE + 30;
  const guideBoxY = bodyBoxY + bodyBoxH + 16;
  const guideBoxH = guideLines.length * LINE + 30;
  const footY = guideBoxY + guideBoxH + 18;
  const H = footY + 78;

  const canvas = document.createElement('canvas');
  canvas.width = W; canvas.height = H;
  const ctx = canvas.getContext('2d')!;

  // 背景
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, W, H);
  // 顶部品牌带
  ctx.fillStyle = '#1f3a5f';
  ctx.fillRect(0, 0, W, BAND);
  ctx.fillStyle = '#ffffff';
  ctx.font = `bold 25px ${FONT_SANS}`;
  ctx.fillText('SEC-VDP · 复现过程重放卡片', PAD, 40);
  ctx.font = `14px ${FONT_SANS}`;
  ctx.fillStyle = '#c8d6e5';
  ctx.fillText(`证据链 ${plan.chainId} · 链哈希 ${plan.chainHash}`, PAD, 66);
  ctx.textAlign = 'right';
  ctx.fillStyle = '#8fa8c8';
  ctx.font = `13px ${FONT_MONO}`;
  ctx.fillText('REPRO / NON-LIVE', W - PAD, 40);
  ctx.fillText(new Date().toISOString().slice(0, 19).replace('T', ' '), W - PAD, 66);
  ctx.textAlign = 'left';

  // 标题区
  ctx.fillStyle = '#12263f';
  ctx.font = `bold 21px ${FONT_SANS}`;
  ctx.fillText(`步骤 ${step.seq} · ${step.label}`, PAD, BAND + 34);
  ctx.font = `13px ${FONT_SANS}`;
  ctx.fillStyle = '#6b7c93';
  ctx.fillText(`漏洞 ${plan.findingId}｜${plan.title}｜目标 ${plan.address}｜厂商 ${plan.vendor}`, PAD, BAND + 60);

  // 证据内容框
  ctx.fillStyle = '#f5f7fa';
  ctx.strokeStyle = '#d9e2ec';
  ctx.lineWidth = 1;
  roundRect(ctx, PAD, bodyBoxY, W - PAD * 2, bodyBoxH, 8); ctx.fill(); ctx.stroke();
  ctx.fillStyle = '#8a97a8';
  ctx.font = `12px ${FONT_SANS}`;
  ctx.fillText(step.type === 'attribution' ? '归属证明取证要素与官方入口（本卡片不生成查询结果截图）' : '证据链记录内容（可核对，等于随包 evidence.txt 对应环节）', PAD + 16, bodyBoxY + 22);
  ctx.fillStyle = '#1b2b41';
  ctx.font = `${bodyFont}px ${FONT_MONO}`;
  bodyLines.forEach((ln, i) => ctx.fillText(ln, PAD + 16, bodyBoxY + 44 + i * LINE));

  // 截图指引框（醒目）
  ctx.fillStyle = '#fff8e6';
  ctx.strokeStyle = '#f0c36d';
  roundRect(ctx, PAD, guideBoxY, W - PAD * 2, guideBoxH, 8); ctx.fill(); ctx.stroke();
  ctx.fillStyle = '#9a6b00';
  ctx.font = `bold 12px ${FONT_SANS}`;
  ctx.fillText('真实复现截图指引（请用本人实测截图替换本重放卡片后上传平台）', PAD + 16, guideBoxY + 22);
  ctx.fillStyle = '#6b4e00';
  ctx.font = `${bodyFont + 1}px ${FONT_SANS}`;
  guideLines.forEach((ln, i) => ctx.fillText(ln, PAD + 16, guideBoxY + 44 + i * LINE));

  // 底部来源声明
  ctx.fillStyle = '#f0f3f7';
  ctx.fillRect(0, footY, W, H - footY);
  ctx.fillStyle = '#5b6b80';
  ctx.font = `12px ${FONT_SANS}`;
  ctx.fillText('来源声明：本卡片由 SEC-VDP 依据证据链重放生成，非公网真实目标截图，不作为漏洞真实性的证据。', PAD, footY + 26);
  ctx.font = `11px ${FONT_MONO}`;
  ctx.fillStyle = '#8492a5';
  ctx.fillText(`采集时间 ${plan.capturedAt.slice(0, 19).replace('T', ' ')}｜任务 ${plan.externalId}｜平台 ${plan.platformCode || 'ext'}｜${plan.originNote.slice(0, 90)}`, PAD, footY + 48);

  // 斜向水印（覆盖全图，提示非真实截图）
  ctx.save();
  ctx.translate(W / 2, H / 2);
  ctx.rotate(-Math.PI / 6);
  ctx.fillStyle = hexToRgba('#1f3a5f', 0.055);
  ctx.font = `bold 30px ${FONT_SANS}`;
  const mark = `SEC-VDP 复现重放 · 非公网真实目标截图 · ${plan.chainHash}`;
  for (let y = -H; y < H; y += 120) {
    for (let x = -W; x < W; x += 520) ctx.fillText(mark, x, y);
  }
  ctx.restore();

  const dataUrl = canvas.toDataURL('image/png');
  return {
    name: `${plan.stem}-${step.shotTitle}.png`,
    title: `步骤 ${step.seq} · ${step.label}`,
    dataUrl,
    bytes: dataUrlToBytes(dataUrl),
  };
}

function dataUrlToBytes(dataUrl: string): Uint8Array {
  const base64 = dataUrl.slice(dataUrl.indexOf(',') + 1);
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// ---------------------------------------------------------------- 文本产物

/** 截图清单：逐张说明对应步骤、真实截图要求、来源声明 */
export function screenshotManifest(plan: ReproPlan): string {
  const lines: string[] = [
    `# 复现截图清单（${plan.title}）`,
    '',
    `> 证据链 ${plan.chainId}｜链哈希 ${plan.chainHash}｜任务 ${plan.externalId}｜目标 ${plan.address}`,
    '> 本包内的 PNG 是「依据证据链重放的复现过程可视化卡片」，带来源水印，非公网真实目标截图，不作为漏洞真实性证据。',
    '> 平台要求的真实截图请按每张卡片的「真实复现截图指引」用本人实测材料截取，并用编辑器「图片」按钮本地上传（勿复制粘贴）。',
    '',
  ];
  for (const s of plan.steps) {
    lines.push(`## ${s.seq}. ${s.label}`, '', `- 截图卡片文件：${plan.stem}-${s.shotTitle}.png`, `- 真实复现截图指引：${s.shotGuide}`, '');
    if (s.type === 'attribution') {
      lines.push(
        '- 官方查询入口（自行进入查询后截图，本系统不代查、不伪造）：',
        '  - 工信部 ICP / 域名备案：https://beian.miit.gov.cn',
        '  - 国家企业信用信息公示系统：https://www.gsxt.gov.cn',
        '  - 爱企查：https://aiqicha.baidu.com ｜ 企查查：https://www.qcc.com',
        '  - 厂商官网「关于我们 / 公司简介」页面',
        '',
      );
    }
  }
  lines.push('---', '', `来源声明：${plan.originNote}`);
  return lines.join('\n');
}

/** 完整复现步骤（可整体粘贴到平台「详细细节 / 复现步骤」框） */
export function reproStepsMarkdown(plan: ReproPlan): string {
  const lines = [`# 复现步骤（${plan.title}）`, '', `目标：${plan.address}｜厂商：${plan.vendor}｜证据链：${plan.chainId}`, ''];
  for (const s of plan.steps) {
    if (s.type === 'attribution') continue;
    lines.push(`## ${s.seq}. ${s.label}`, '', '证据链记录：', '```', s.body, '```', '', `截图：${s.shotGuide}`, '');
  }
  lines.push('---', '', `> ${plan.originNote}`);
  return lines.join('\n');
}

/** 生成整套截图产物（PNG + 清单 + 步骤 + 取证说明），返回预览与 ZIP 条目 */
export function buildReproScreens(plan: ReproPlan, platformCode?: string, externalId?: string, title?: string): {
  screenshots: ReproScreenshot[];
  entries: ZipEntry[];
} {
  const vendorProfile = resolveVendorIndustry(
    platformCode ?? plan.platformCode,
    externalId ?? plan.externalId,
    title ?? plan.title,
  )?.profile ?? null;

  const screenshots = plan.steps.map((step) => renderReproCard({ plan, step, vendorProfile }));
  const manifest = screenshotManifest(plan);
  const reproSteps = reproStepsMarkdown(plan);
  const readme = [
    '# 复现与截图使用说明',
    '',
    '1. 本包 PNG 为依据证据链重放的复现过程卡片（带水印、链哈希、来源声明），非公网真实目标截图。',
    '2. 每张卡片含「真实复现截图指引」：请按指引用本人实测截图替换后，在平台提交页用编辑器「图片」按钮本地上传。',
    '3. 厂商归属证明截图（备案 / 官网关于页 / 搜索结果）属外部实物材料，本系统不生成、不伪造；取证指引见归属卡片与官方入口。',
    '4. reproduct-steps.md 可整体粘贴到平台「详细细节 / 复现步骤」框；截图清单.md 逐张对应步骤。',
    '',
    `来源声明：${plan.originNote}`,
  ].join('\n');

  // 按去向分层：PNG 用平台编辑器「图片」按钮上传；md 是本地留档 / 复制粘贴，不上传。
  const DIR_IMAGE = '01_图片按钮上传的PNG';
  const DIR_DOC = '02_本地留档_不上传';
  const entries: ZipEntry[] = [
    { name: `${DIR_DOC}/${plan.stem}-★先读我.md`, content: [
      '# 复现截图包 · 先读我',
      '',
      '本包 PNG 为依据证据链重放的复现过程可视化卡片（带水印 / 链哈希），非公网真实目标截图，不作为漏洞真实性证据。',
      '',
      `① ${DIR_IMAGE}/ —— 每张 PNG 对应报告「详细细节」的一个步骤。请在平台编辑器用「图片」按钮本地上传；`,
      '   但它们只是「复现步骤配图参考」。平台要求的真实复现截图 / 归属证明截图，请用工作台按指引用本人实测材料截取后上传，卡片不冒充真实证据。',
      `② ${DIR_DOC}/ —— 截图清单、复现步骤、使用说明：供你对照与复制粘贴，平台无对应上传框，不要上传。`,
      '',
      '厂商归属证明截图（备案 / 官网关于页 / 搜索结果）属外部实物材料，本系统不生成、不伪造，仅提供官方查询入口。',
      '',
      `来源声明：${plan.originNote}`,
    ].join('\n'), mime: 'text/markdown;charset=utf-8' },
    ...screenshots.map((s) => ({ name: `${DIR_IMAGE}/${s.name}`, content: '', bytes: s.bytes, mime: 'image/png' })),
    { name: `${DIR_DOC}/${plan.stem}-截图清单.md`, content: manifest, mime: 'text/markdown;charset=utf-8' },
    { name: `${DIR_DOC}/${plan.stem}-复现步骤.md`, content: reproSteps, mime: 'text/markdown;charset=utf-8' },
    { name: `${DIR_DOC}/${plan.stem}-使用说明.md`, content: readme, mime: 'text/markdown;charset=utf-8' },
  ];
  return { screenshots, entries };
}
