// 真实浏览器复现计划（mode: 'real'）。
//
// 与旧 evidence 视图的根本区别：这里不再描述「该画一张什么样的证据卡片」，
// 而是描述「本机浏览器要真实做什么操作、真实 F12 里要圈住哪个问题点、以及
// 图外用文字说明这张图证明了什么」。所有画面来自真实浏览器渲染，图上零文字。
//
// 平台要求的两类证明截图（缺一可能被驳回）：
//   ① 漏洞完整复现过程截图   category: 'repro'
//   ② 厂商归属证明截图       category: 'attribution'

import type { DB, ExternalTask, Finding } from '../types';
import { deriveAutoRepro } from './reproStudio';

export type RealShotCategory = 'repro' | 'attribution';
export type RealCapture = 'page' | 'devtools';

export interface RealAction {
  action: 'goto' | 'wait' | 'click' | 'scroll' | 'type';
  url?: string;
  ms?: number;
  y?: number;
  selector?: string;
  value?: string;
}

export interface RealShotPlan {
  seq: number;
  category: RealShotCategory;
  label: string;
  url: string;
  actions: RealAction[];
  capture: RealCapture;
  /** 真实画面里要圈出的问题点关键词（在真实 DevTools / 页面 DOM 中定位） */
  circleKeywords: string[];
  /** 图外文字说明：这张图证明了什么、问题是什么（绝不印在图上） */
  problemNote: string;
  shotTitle: string;
}

export interface RealReproPlan {
  findingId: string;
  title: string;
  targetUrl: string;
  host: string;
  allowedHosts: string[];
  vendor: string;
  chainId: string;
  chainHash: string;
  originNote: string;
  capturedAt: string;
  basis: string;
  suspicious: boolean;
  platform: string;
  externalId: string;
  shots: RealShotPlan[];
}

function pickMissingHeader(responseText: string): string {
  // 从证据链 response 环节的「不存在 / 缺失」描述里提取头名，作为红圈目标与图外说明
  const m = String(responseText || '').match(/(?:不存在|缺少|缺失|未设置|未包含|not present|MISSING)[：:\s]*`?([A-Za-z][A-Za-z0-9-]{3,})`?/i);
  if (m) return m[1];
  const m2 = String(responseText || '').match(/`#?([A-Z][A-Za-z]+-[A-Za-z-]+)`/);
  return m2 ? m2[1] : '';
}

function uniq(arr: string[]): string[] {
  return Array.from(new Set(arr.filter(Boolean)));
}

/**
 * 从一条 Finding 的证据链 / 资产 / 任务信息，推导出可直接交给真实浏览器引擎执行的
 * 两类证明截图计划。零输入：目标 URL、白名单、复现动作、红圈目标、图外说明全部来自已有数据。
 */
export function deriveRealPlan(f: Finding, task: ExternalTask, db: DB, platformCode = ''): RealReproPlan {
  const auto = deriveAutoRepro(f, task, db);
  const proof = f.proof;
  const basisObj = f.basis;
  const targetUrl = auto.targetUrl;
  const host = auto.allowedHosts[0] || '';
  const vendor = (task.title || '').replace(/\s*(SRC|安全应急响应中心|众测|漏洞响应平台|专项|项目|闪测)\s*$/gi, '').trim() || task.title || '待确认厂商';

  // 归属证明要真实打开官方查询入口，显式加入白名单（公开官方站、只读浏览）
  const OFFICIAL_HOSTS = ['beian.miit.gov.cn', 'www.gsxt.gov.cn'];
  const allowedHosts = uniq([...auto.allowedHosts, ...OFFICIAL_HOSTS]);

  const chainId = proof?.chainId ?? '证据链未生成';
  const chainHash = proof?.chainHash ?? '—';
  const missingHeader = pickMissingHeader(proof?.response || proof?.steps?.find((s) => s.type === 'response')?.payload || '');
  const cweId = basisObj?.cwe?.id || '';
  const cvssScore = basisObj?.cvss?.score;
  const ruleId = basisObj?.ruleId || '';
  const hitPoint = proof?.hitPoint || proof?.steps?.find((s) => s.type === 'hit')?.payload || '';
  const reproSteps: string[] = proof?.repro?.length
    ? proof.repro
    : String(proof?.steps?.find((s) => s.type === 'repro')?.payload || '')
        .split('\n').map((l) => l.replace(/^\s*\d+[.、)]\s*/, '').trim()).filter(Boolean);

  const problemLine = uniq([
    missingHeader ? `响应头缺少 ${missingHeader}` : '',
    cweId ? `对应 ${cweId}` : '',
    ruleId ? `检测规则 ${ruleId}` : '',
    cvssScore !== undefined ? `CVSS v3.1 ${cvssScore}` : '',
  ]).join('；') || '见证据链判定依据';

  const shots: RealShotPlan[] = [];
  const push = (s: Omit<RealShotPlan, 'seq'>) => { shots.push({ ...s, seq: shots.length + 1 }); };

  const gotoUrl = targetUrl || 'https://example.com/';

  // ===== ① 漏洞完整复现过程截图 =====
  // 1. 复现起点：本机浏览器真实打开目标（页面真实渲染，图上零文字）
  push({
    category: 'repro', label: '复现起点 · 打开目标页面', url: gotoUrl,
    actions: [{ action: 'goto', url: gotoUrl }, { action: 'wait', ms: 1400 }],
    capture: 'page', circleKeywords: [],
    shotTitle: '01-打开目标页面',
    problemNote: [
      `【图 1 · 复现起点】本机 Edge 真实打开 ${gotoUrl}，画面为浏览器实际渲染，未做任何拼接或绘制。`,
      `证据链 context 环节：目标 ${host || '见任务'}，任务 ${task.externalId} ${task.title}。`,
      `推导依据：${auto.basis}。`,
    ].join('\n'),
  });

  // 2. 真实 F12 Network：圈出「常规」区（请求网址 / 状态代码 / 远程地址 / Referrer Policy）
  //    与平台示例截图圈注位置一致，证明请求确实由本机发往目标并收到响应。
  push({
    category: 'repro', label: '漏洞复现 · F12 请求与响应（圈出问题点）', url: gotoUrl,
    actions: [{ action: 'goto', url: gotoUrl }, { action: 'wait', ms: 1600 }],
    capture: 'devtools',
    circleKeywords: ['Request URL', '请求网址', 'Status Code', '状态代码', 'Remote Address', '远程地址', 'Referrer Policy', '常规', 'General'],
    shotTitle: '02-F12请求常规区',
    problemNote: [
      `【图 2 · 漏洞复现过程】本机 Edge 真实 F12 → Network 面板，选中本次会话真实产生的请求，展开「标头」。`,
      `红圈处（常规区）为问题点：请求网址 ${gotoUrl}、状态代码、远程地址、Referrer Policy 均由本次真实请求产生，证明请求确实发往目标并收到响应。`,
      `对应证据链 request 环节：${(proof?.request || '').split('\n')[0] || '原始请求报文见随包 poc.http'}。`,
      `说明：报文为本次本机浏览器实测记录，不是模拟数据；图上除红圈外无任何系统添加的文字。`,
    ].join('\n'),
  });

  // 3. 真实 F12 Response Headers：圈出响应头集合，指出缺失的安全头
  push({
    category: 'repro', label: '漏洞复现 · 响应头缺失（圈出命中点）', url: gotoUrl,
    actions: [{ action: 'goto', url: gotoUrl }, { action: 'wait', ms: 1600 }],
    capture: 'devtools',
    circleKeywords: uniq(['响应标头', 'Response Headers', 'Content-Type', 'Cache-Control', 'Server', 'Date', missingHeader]),
    shotTitle: '03-F12响应头命中点',
    problemNote: [
      `【图 3 · 漏洞复现过程 / 命中点】真实 F12 Headers 的「响应标头」区，红圈处为本次真实响应的头集合。`,
      `问题：${problemLine}。${hitPoint ? `命中位置：${hitPoint.replace(/\s+/g, ' ').slice(0, 160)}。` : ''}`,
      `判定依据：${basisObj?.criterion?.logic || '与公开基线逐项比对，缺失项记 1 个命中'}。`,
      `复现方式：审核在本机浏览器打开同一 URL → F12 → Network → 选中该请求 → 标头，即可看到同一响应头集合。`,
    ].join('\n'),
  });

  // 4~N. 按证据链 repro 步骤真实操作并逐步截图（对应「漏洞完整复现过程」）
  const maxSteps = Math.min(reproSteps.length || 2, 3);
  for (let i = 0; i < maxSteps; i++) {
    const txt = reproSteps[i] || '按证据链执行复现';
    push({
      category: 'repro', label: `复现步骤 ${i + 1}/${maxSteps}`, url: gotoUrl,
      actions: i === 0
        ? [{ action: 'goto', url: gotoUrl }, { action: 'wait', ms: 1200 }]
        : [{ action: 'scroll', y: 520 * i }, { action: 'wait', ms: 900 }],
      capture: 'page', circleKeywords: [],
      shotTitle: `0${4 + i}-复现步骤${i + 1}`,
      problemNote: [
        `【图 ${4 + i} · 复现步骤 ${i + 1}/${maxSteps}】本机浏览器真实执行后的画面。`,
        `证据链复现要求原文：${txt}`,
        `审核照做可复现；${i === 0 ? '本图为重新打开目标后的首屏' : '本图为滚动到页面主体后的实际渲染'}。`,
      ].join('\n'),
    });
  }

  // ===== ② 厂商归属证明截图 =====
  // A. 真实打开目标站，圈出页脚版权 / 备案号 / 厂商名（同域，白名单天然满足）
  push({
    category: 'attribution', label: '厂商归属证明 · 目标站主体信息', url: gotoUrl,
    actions: [{ action: 'goto', url: gotoUrl }, { action: 'scroll', y: 100000 }, { action: 'wait', ms: 1200 }],
    capture: 'page',
    circleKeywords: uniq([vendor, host, 'ICP备', '备案', '©', '版权所有', 'Copyright', '有限公司', '科技有限公司']),
    shotTitle: '01-目标站归属信息',
    problemNote: [
      `【归属证明 1 · 目标站主体信息】本机浏览器真实打开 ${gotoUrl} 并滚动到页脚。`,
      `红圈处（若页面存在）为可证明域名归属的主体名称 / ICP 备案号 / 版权信息；厂商（任务）：${vendor}。`,
      `本图不代查、不伪造备案结果；若站点页脚未展示主体信息，请以归属证明 2 的官方查询为准。`,
    ].join('\n'),
  });

  // B. 真实打开工信部 ICP 备案查询官方入口，圈出官方身份与查询入口
  const beianUrl = 'https://beian.miit.gov.cn/';
  push({
    category: 'attribution', label: '厂商归属证明 · 工信部备案查询入口', url: beianUrl,
    actions: [{ action: 'goto', url: beianUrl }, { action: 'wait', ms: 1800 }],
    capture: 'page',
    circleKeywords: uniq(['备案', 'ICP', '工业和信息化部', '域名信息备案', '查询', host]),
    shotTitle: '02-工信部备案查询入口',
    problemNote: [
      `【归属证明 2 · 官方查询入口】本机浏览器真实打开工信部 ICP/IP 地址/域名信息备案管理系统 ${beianUrl}。`,
      `红圈处为官方备案查询入口 / 站点身份，用于核验 ${host || '目标域名'} 的备案主体与 ${vendor} 的归属关系。`,
      `系统不代替查询、不生成或伪造备案结果截图；备案主体以官方查询实际返回为准。`,
      `其它官方入口：国家企业信用信息公示系统 https://www.gsxt.gov.cn ｜ 厂商官网「关于我们」。`,
      `工商字段（全称 / 统一社会信用代码 / 行业 / 注册地）见报告包 03_本地核验_勿上传 内的工商资料，不需另行查询。`,
    ].join('\n'),
  });

  return {
    findingId: f.id, title: f.title, targetUrl, host, allowedHosts, vendor,
    chainId, chainHash,
    originNote: proof?.originNote ?? '该记录无结构化证据链，真实截图仅记录本机浏览器操作，不作为漏洞成立证据。',
    capturedAt: proof?.capturedAt ?? new Date().toISOString(),
    basis: auto.basis, suspicious: auto.suspicious,
    platform: platformCode, externalId: task.externalId,
    shots,
  };
}

/** 图外文字说明汇总（写进随包「截图说明.txt」，绝不印到截图上） */
export function realShotsCaption(plan: RealReproPlan): string {
  const repro = plan.shots.filter((s) => s.category === 'repro');
  const attr = plan.shots.filter((s) => s.category === 'attribution');
  const lines: string[] = [
    `# 证明截图说明（${plan.title}）`,
    '',
    '> 本文件是图外文字说明。所有 PNG 均为本机 Edge 真实浏览器 / 真实 F12 面板截图，',
    '> 图上只有红色圈注与箭头，没有步骤编号、图例、系统标识或任何说明文字。',
    '> 平台要求：①漏洞完整复现过程截图 ②厂商归属证明截图，请用编辑器「图片」按钮逐张本地上传（勿复制粘贴）。',
    '',
    `证据链：${plan.chainId}｜链哈希：${plan.chainHash}｜目标：${plan.targetUrl}｜厂商：${plan.vendor}｜任务：${plan.externalId}`,
    '',
    `## ① 漏洞完整复现过程截图（${repro.length} 张）`,
    '',
  ];
  for (const s of repro) {
    lines.push(`### ${s.seq}. ${s.label}`, '', `文件：${String(s.seq).padStart(2, '0')}-漏洞复现过程-${s.shotTitle}.png`, '', s.problemNote, '');
  }
  lines.push(`## ② 厂商归属证明截图（${attr.length} 张）`, '');
  for (const s of attr) {
    lines.push(`### ${s.seq}. ${s.label}`, '', `文件：${String(s.seq).padStart(2, '0')}-厂商归属证明-${s.shotTitle}.png`, '', s.problemNote, '');
  }
  lines.push(
    '---', '',
    '来源声明：截图由本机有头 Edge 真实打开目标站、真实 F12 Network 面板截取；CDP 记录的报文为本次会话真实请求响应。',
    '红圈为事后标注的问题点，未修改浏览器界面中的任何字段值。',
    '系统不对漏洞是否真实成立背书，以平台审核判定为准。', '',
    `来源与边界：${plan.originNote}`,
  );
  return lines.join('\n');
}
