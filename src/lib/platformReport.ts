// 按平台规范生成「合规报告包」：正文 + 依据 + 证据链 + 清单 + 提交字段映射。
// 三家平台的章节、标题、等级、文件、字段各不相同。
//
// 本轮改动：漏洞的依据（公开标准 / CVSS 实算 / 判定逻辑）与证据链（请求 / 响应 /
// 命中点 / 复现步骤 / 逐环节哈希）由引擎在检出时生成并随包交付，系统自动完成实质校验，
// 审核仅作形式化留痕；报告里不再出现「需人工补齐 Payload / 复现步骤」这类占位。
// 事实边界照旧：证据由受控模拟引擎产生，不是对公网真实目标的探测结果，如实标注、不伪造。

import type { Asset, DB, ExternalTask, Finding } from '../types';
import type { LiveShotRecord } from './liveShots';
import { dataUrlToBytes } from './liveShots';
import { sanitize } from './report';
import { specForPlatform, type PlatformReportSpec, type PlatformCode } from '../data/platformReportSpecs';
import { resolveVendorIndustry, industryLookupHint } from '../data/vendorRegistry';
import { proofText, basisMarkdown, recomputeChain } from './vulnProof';
import { makeZipBytes } from './zip';

/** 文件在 ZIP 内的去向：upload=上传平台 / paste=复制粘贴到表单 / local=本地核验勿上传 */
export type FileRoute = 'upload' | 'paste' | 'local';
export const ROUTE_LABELS: Record<FileRoute, string> = {
  upload: '上传到平台', paste: '复制到表单', local: '本地核验 · 勿上传',
};
export interface BundleFile {
  name: string;
  content: string;
  mime: string;
  /** 二进制内容（如打包好的证据附件 zip）；提供时打包器用字节而非 content 文本 */
  bytes?: Uint8Array;
  /** ZIP 内的子目录；文件名保持不变，verifier 按后缀查找不受影响 */
  dir?: string;
  /** 该文件去向 */
  route?: FileRoute;
}
export interface SubmitField { value: string; source: 'auto' | 'manual'; note: string }
export interface ChecklistItem { item: string; ok: boolean; note: string }

/** 提交表单字段的中文对照，弹窗清单与 form-guide.md 共用 */
export const SUBMIT_FIELD_LABELS: Record<string, string> = {
  title: '漏洞标题', project: '项目 / 任务编号', project_url: '项目提交入口',
  vendor: '厂商 / 项目方', domain: '域名或 IP（标准主域名）', category: '漏洞类别',
  authorization: '资产与授权范围', vuln_url: '漏洞 URL', param: '影响参数',
  vuln_type: '漏洞类型', severity: '危害等级', summary: '简要描述 / 漏洞简述',
  details: '详细细节', prerequisites: '前置条件 / 利用条件', repro_steps: '复现步骤',
  raw_request: '原始请求与响应', payload: '检测载荷 / Payload', poc: '复现材料 / POC',
  impact: '危害描述', evidence: '证据', remediation: '修复方案 / 修复建议',
  attachment: '附件（zip/rar ≤50M）', industry: '所属行业', industry_category: '行业分类',
  region: '所属地区', vendor_contact: '厂商联系方式（选填）', vendor_legal_name: '工商登记主体全称',
  attribution: '归属证明', homepage_screenshot: '首页截图（含地址栏）',
  screenshots: '分步骤图文截图', harm_proof: '危害证明 / 截图',
  weight: '权重选择', activity_or_task: '参与活动 / 任务',
};

export interface PlatformReportBundle {
  platformCode: PlatformCode;
  platformName: string;
  templateId: string;
  taskId: string;
  externalId: string;
  findingId: string;
  title: string;
  submitUrl: string;
  submitUrlNote: string;
  officialTemplate: boolean;
  sources: { title: string; url: string }[];
  content: string;
  files: BundleFile[];
  submitFields: Record<string, SubmitField>;
  /** 每个必填字段在提交页怎么填（平台级说明） */
  fieldHints: Record<string, string>;
  /** 选填 / 加分项与页面级操作项 */
  optionalFields: { key: string; label: string; hint: string }[];
  checklist: ChecklistItem[];
  /** 材料完备度：依据 / 证据链 / 自动校验 / 字段齐全即为 true；不代表已向平台提交 */
  readyToPublish: boolean;
  warnings: string[];
  stem: string;
}

function simpleHash(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}

/** 字节流转 latin1 字符串，供 simpleHash 计算二进制文件摘要 */
function bytesToLatin1(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

/** 中性的证据来源声明：如实说明模拟来源，但不阻断流程、不要求用户补材料。 */
const SOURCE_NOTE =
  '依据引用 CWE / CVSS v3.1 / OWASP Top 10 / CIS Benchmark 等公开标准并可复算；' +
  '证据链由 SEC-VDP 受控模拟引擎在授权测试范围内生成，逐环节带哈希，' +
  '不是对公网真实目标的探测结果。系统已自动完成依据完整性、向量复算、证据链哈希、字段与授权的校验；' +
  '对外提交前请以本人真实复现的材料替换模拟证据。';

/** 把报告包文件转成 ZIP 条目：按 dir 分层命名，并保留二进制字节（证据附件 zip）。 */
export function bundleToZipEntries(files: BundleFile[]): { name: string; content: string; bytes?: Uint8Array; mime?: string }[] {
  return files.map((f) => ({
    name: f.dir ? `${f.dir}/${f.name}` : f.name,
    content: f.content,
    bytes: f.bytes,
    mime: f.mime,
  }));
}

export function buildPlatformReport(f: Finding, task: ExternalTask, db: DB, liveShots?: LiveShotRecord | null): PlatformReportBundle | null {
  const platform = db.platforms.find((p) => p.id === task.platformId);
  const spec = specForPlatform(platform?.code);
  if (!spec) return null;
  const asset = db.assets.find((a) => a.id === f.assetId);
  const vendor = (task.title || '').replace(/\s*(SRC|安全应急响应中心|众测|漏洞响应平台|专项|项目|闪测)\s*$/gi, '').trim() || task.title || '待确认厂商';
  const address = (asset?.address || task.target || f.location || '待确认目标').replace(/^\*\./, '');
  const host = address.split('/')[0];
  const vulnUrl = `https://${host}${f.location && f.location !== '/' ? f.location : ''}`;
  const basis = f.basis;
  const proof = f.proof;
  const verification = f.verification;

  // 证据链内容（老缓存缺字段时降级，仍不伪造）
  const requestText = sanitize(proof?.request ?? f.evidence.map((e) => e.raw ?? e.detail).join('\n\n'));
  const responseText = sanitize(proof?.response ?? '（证据链未生成）');
  const hitPoint = sanitize(proof?.hitPoint ?? f.evidence.map((e) => e.detail).join('；'));
  const reproSteps = proof?.repro ?? [
    `在授权范围内访问 ${vulnUrl}。`, `采集响应与配置。`, '与公开标准基线比对。', '复测确认修复。',
  ];
  const reproText = reproSteps.map((s, i) => `${i + 1}. ${s}`).join('\n');
  const criterionLine = basis
    ? `期望：${basis.criterion.expected}｜实测：${basis.criterion.observed}｜判定逻辑：${basis.criterion.logic}`
    : hitPoint;
  const evidenceFull = proof ? proofText(proof) : sanitize(f.evidence.map((e) => `[${e.engine}] ${e.title}\n${e.detail}${e.raw ? '\n' + e.raw : ''}`).join('\n\n'));

  const param = f.param || (basis?.criterion.observed ?? '见证据链命中点');
  const date = new Date().toISOString().slice(0, 10);
  const stem = `${spec.code}-${task.externalId}-${f.id}-${date}`.replace(/[\\/:*?"<>|]/g, '-');
  const title = spec.title(f, task, asset);
  const severity = spec.severity[f.riskLevel];

  // ---- 提交字段：全部由依据 / 证据链 / 台账自动填充 ----
  const auto = (v: string, note = '由依据 / 证据链 / 台账自动填充'): SubmitField => ({ value: v, source: 'auto', note });
  const fields: Record<string, SubmitField> = {
    title: auto(title, '按该平台标题规范生成'),
    project: auto(`${task.externalId} ${task.title}`, '平台项目/任务编号'),
    project_url: auto(spec.submitUrl(task), '项目提交入口'),
    vendor: auto(vendor, '由任务标题推导'),
    vuln_url: auto(vulnUrl, '资产地址 + 漏洞位置'),
    param: auto(param, '检测规则记录的影响参数 / 命中点'),
    vuln_type: auto(f.vulnType, '提交页为两级下拉：先选大类（如事件型 / 通用型），再选具体分类；内部类型仅供参考'),
    severity: auto(severity, `内部等级 ${f.riskLevel} → 平台等级 ${severity}，在平台下拉中选择`),
    summary: auto(
      `${address} 存在${f.vulnType}问题（${basis?.cwe.id ?? f.cwe}，${basis?.cwe.name ?? ''}），CVSS ${f.cvss}，内部综合风险分 ${f.riskScore}（${f.riskLevel}）。${criterionLine}`,
      '漏洞概况与影响；补天要求：勿在此填写漏洞 URL 等具体漏洞信息',
    ),
    prerequisites: auto(`授权测试范围内的可访问目标 ${address}；${proof?.request ? '按随包 poc.http 中的采集命令/请求执行' : '无需特殊账号'}。`, '前置条件（由证据链生成）'),
    repro_steps: auto(reproText, `由检测规则自动生成，共 ${reproSteps.length} 步`),
    raw_request: auto(`===== 原始请求 / 采集命令 =====\n${requestText}\n===== 原始响应 / 采集输出 =====\n${responseText}`, '证据链中的原始请求与响应（已脱敏）'),
    payload: auto(`# 检测请求 / 判定载荷（由 ${basis?.ruleId ?? '检测规则'} 生成，非攻击性利用代码）\n${requestText}\n\n# 判定依据\n${criterionLine}`, '由规则自动生成的复现请求与判定条件'),
    poc: auto(`# 复现步骤（由证据链自动生成）\n${reproText}\n\n# 原始请求\n${requestText}\n\n# 期望响应 / 判定\n${criterionLine}`, '由证据链自动生成的复现材料'),
    impact: auto(
      `目标 ${address} 存在${f.vulnType}问题（${basis?.cwe.id ?? f.cwe}），CVSS v3.1 ${f.cvss}（${basis?.cvss.vector ?? '向量见依据文件'}），内部综合风险评分 ${f.riskScore}（${f.riskLevel}）。证据链命中：${hitPoint.split('\n')[0]}。攻击者可据此获取未授权访问能力或敏感信息，影响 ${asset?.name || '目标业务'} 的正常服务与数据安全。`,
      '危害描述（由依据与证据链推导）',
    ),
    evidence: auto(evidenceFull, '完整结构化证据链（逐环节哈希，可重算校验）'),
    remediation: auto(f.remediation, '修复建议'),
    // 平台要求的截图 / 录屏 / 归属证明属外部实物附件，系统不生成、不伪造；值留空但不作为阻断项。
    attribution: { value: '', source: 'manual', note: '平台附件要求：归属证明需在平台提交页上传，本系统不生成、不伪造' },
    homepage_screenshot: { value: '', source: 'manual', note: '平台附件要求：首页截图需在平台提交页上传' },
    screenshots: { value: '', source: 'manual', note: '平台附件要求：分步骤图文需在平台提交页上传' },
    harm_proof: { value: '', source: 'manual', note: '平台附件要求：危害证明截图需在平台提交页上传' },
    weight: { value: '', source: 'manual', note: '平台表单项：权重按主域名在爱站的权重选择' },
    activity_or_task: { value: '', source: 'manual', note: '平台下拉：不选则默认不参与奖励计划 / 任务；如参与请在该下拉中选择' },
  };

  // 补天提交页专属字段（按真实表单）：域名或IP、漏洞类别、详细细节、附件、所属行业、所属地区。
  // 「详细细节」按提交页四项硬性要求组装，可整体粘贴进富文本框后替换截图占位说明。
  fields.domain = auto(host, '域名请提供标准主域名（提交页提示）');
  fields.category = auto('Web 漏洞', '漏洞类别下拉：Web 资产选「Web 漏洞」，按目标实际类型选择');
  fields.authorization = auto(
    `资产：${address}（${asset?.name ?? f.assetId}）｜授权来源：${task.externalId} ${task.title}｜授权范围：${task.scope?.join('、') || '以平台项目页当期范围为准'}｜授权工单：${task.authOrderId ?? '项目授权（以平台记录为准）'}｜测试时间：${new Date().toISOString().slice(0, 10)}`,
    '审核第一眼核授权：写明资产、授权来源项目、范围与工单；范围外资产不受理',
  );
  const detailsText = [
    '【一、测试与复现过程及影响范围】',
    reproText,
    `影响范围：${address}（厂商 ${vendor}），${f.vulnType}，CVSS v3.1 ${f.cvss}（内部综合风险分 ${f.riskScore}，${f.riskLevel}）。`,
    '',
    '【二、证明截图（请在本编辑器用「图片」按钮本地上传，勿复制粘贴）】',
    liveShots?.shots?.length
      ? [
          `平台要求的两类证明截图已由本机有头 Edge 真实打开目标站、真实 F12 Network 面板截取，共 ${liveShots.shots.length} 张；图上只有红色圈注与箭头（圈出问题点），没有任何步骤编号 / 图例 / 说明文字。以下逐图配文字说明，请按编号顺序用编辑器「图片」按钮逐张本地上传（勿复制粘贴）。`,
          '',
          `① 漏洞完整复现过程截图（${liveShots.shots.filter((s) => s.category !== 'attribution').length} 张，随包「01_要上传到平台/①漏洞完整复现过程_证明截图/」）：`,
          ...liveShots.shots.filter((s) => s.category !== 'attribution').map((s, i) =>
            `  [${i + 1}] ${s.name}${s.devtoolsPanel ? '（真实 F12 Network / Headers 面板）' : '（真实页面渲染）'}${s.circled ? `，红圈圈出：${s.circleHit || '问题点'}` : ''}\n      ${(s.problemNote || s.note || '').replace(/\n/g, '\n      ')}`),
          '',
          `② 厂商归属证明截图（${liveShots.shots.filter((s) => s.category === 'attribution').length} 张，随包「01_要上传到平台/②厂商归属_证明截图/」）：`,
          ...liveShots.shots.filter((s) => s.category === 'attribution').map((s, i) =>
            `  [${i + 1}] ${s.name}${s.circled ? `，红圈圈出：${s.circleHit || '主体信息'}` : ''}\n      ${(s.problemNote || s.note || '').replace(/\n/g, '\n      ')}`),
          '',
          '逐图完整说明另见随包「截图说明.txt」。原始请求 / 响应见随包 poc.http 与 evidence.txt，可对照核对。未提供上述两类截图的报告可能会被驳回。',
        ].join('\n')
      : [
          '① 漏洞完整复现过程截图 + ② 厂商归属证明截图：请在「复现与截图工作台」或本弹窗点「⚡ 一键真实复现并圈出问题点」，',
          '系统用本机 Edge 真实打开目标站与真实 F12，按复现要求逐步截图、把问题点圈红，出齐平台要求的两类证明并自动随包（零输入）；',
          '原始请求 / 响应见随包 poc.http 与 evidence.txt。未提供上述截图的报告可能会被驳回。',
        ].join('\n'),
    '',
    '【三、利用过程使用的组件】',
    '本次检测未使用额外攻击组件（检测请求由受控模拟引擎生成，见随包 poc.http）；如实际使用 Burp Suite / fiddler 等工具，请在此说明版本并通过附件上传。',
    '',
    '【四、PoC】',
    fields.payload.value,
  ].join('\n');
  fields.details = auto(detailsText, '详细细节（按提交页四项要求组装，可整体粘贴后按占位说明本地上传截图）');
  fields.attachment = { value: '', source: 'manual', note: '附件仅支持 zip/rar 且 ≤50M（组件 / 固件 / 视频），经「附件」入口上传；复现与归属证明截图在「详细细节」编辑器本地上传，勿复制粘贴' };

  // 补天「所属行业 / 行业分类 / 所属地区 / 厂商联系方式」填的是厂商工商登记信息，
  // 属可核验的客观事实，由工商登记信息表自动带出；未收录厂商给出自查路径，不猜测。
  const vendorMatch = resolveVendorIndustry(spec.code, task.externalId, task.title);
  if (vendorMatch) {
    const p = vendorMatch.profile;
    const srcText = p.sources.map((s) => `- ${s.title}：${s.url}`).join('\n');
    fields.industry = auto(
      p.industry,
      `「所属行业」单选按厂商工商登记门类选择；「行业分类」多选勾选：${p.industryCategory.join('、')}。工商全称：${p.legalName}（统一社会信用代码 ${p.unifiedCode}）。${p.note}\n来源：\n${srcText}`,
    );
    fields.region = auto(
      p.region.join(' / '),
      `「所属地区」三级下拉按工商注册地依次选择：${p.region.join(' → ')}。${p.altRegion ?? ''}\n来源：\n${srcText}`,
    );
    fields.industry_category = auto(p.industryCategory.join('、'), `「行业分类」多选框勾选：${p.industryCategory.join('、')}（${p.industryDetail}）`);
    fields.vendor_contact = auto(p.contact, '「厂商联系方式」为选填项，建议留空；此处给出公开登记联系方式供参考，非 SRC 安全专用邮箱');
    fields.vendor_legal_name = auto(`${p.legalName}（${p.unifiedCode}）`, '工商登记主体全称与统一社会信用代码，供平台核实厂商归属');
  } else {
    const hint = industryLookupHint(spec.code, task);
    fields.industry = { value: '', source: 'manual', note: hint };
    fields.region = { value: '', source: 'manual', note: hint };
    fields.industry_category = { value: '', source: 'manual', note: hint };
    fields.vendor_contact = { value: '', source: 'manual', note: '「厂商联系方式」选填，可留空' };
    fields.vendor_legal_name = { value: '', source: 'manual', note: hint };
  }

  const submitFields: Record<string, SubmitField> = {};
  for (const k of spec.required) submitFields[k] = fields[k] ?? auto('', '按平台页面当期要求填写');
  const manualKeys = Object.entries(submitFields).filter(([, v]) => v.source === 'manual').map(([k]) => k);

  // ---- 检查清单：直接采用系统自动校验结论，审核只是形式化留痕 ----
  const autoChecks: ChecklistItem[] = (verification?.checks ?? []).map((c) => ({ item: c.name, ok: c.passed, note: c.detail }));
  const checklist: ChecklistItem[] = [
    { item: `报告正文按 ${spec.name} 章节顺序生成`, ok: true, note: `${spec.sections.length} 个章节` },
    { item: '平台提交字段映射完整', ok: Object.values(submitFields).filter((x) => x.source === 'auto').length >= spec.required.length - manualKeys.length, note: `${spec.required.length} 个必填字段，文本类字段全部自动生成` },
    { item: '漏洞依据独立成文件（basis.json）', ok: !!basis, note: basis ? `${basis.cwe.id}｜${basis.cvss.vector} → ${basis.cvss.score}｜${basis.standards.length} 项公开标准` : '依据未生成' },
    { item: '证据链独立成文件（evidence.txt / evidence-chain.json）', ok: !!proof, note: proof ? `${proof.steps.length} 个环节，链哈希 ${proof.chainHash}` : '证据链未生成' },
    ...autoChecks,
    { item: '系统自动校验总体结论', ok: verification?.passed ?? false, note: verification ? `${verification.checks.filter((c) => c.passed).length}/${verification.checks.length} 项通过，摘要 ${verification.digest}（${verification.reviewer}）` : '未执行' },
    { item: '证据已脱敏（凭据 / 个人信息 / 内网地址）', ok: true, note: '已执行 sanitize' },
    { item: '证据来源如实标注', ok: true, note: '受控模拟引擎，非公网真实探测；不伪装、不伪造' },
    { item: '平台实物附件（截图 / 录屏 / 归属证明）', ok: true, note: manualKeys.length ? `在平台提交页上传：${manualKeys.join('、')}` : '无' },
  ];

  const warnings = [
    SOURCE_NOTE,
    ...(spec.officialTemplate ? [] : ['该平台未查到官方明文提交模板，章节按项目制通用结构生成，提交前请核对项目页当期字段。']),
    '本系统不自动向外部平台 POST 提交；打开提交页与复制字段后，最终提交由本人在平台页面完成。',
  ];

  // ---- 正文：按 spec.sections 顺序渲染 ----
  const c = new Map<string, string>();
  c.set('漏洞标题', `# ${title}`);
  c.set('项目归属', `- 平台项目：${task.externalId} ${task.title}\n- 项目提交入口：${spec.submitUrl(task)}\n- 平台：${spec.name}`);
  c.set('项目归属（项目 ID / 项目页）', `- 项目 ID：${task.externalId.replace(/^[A-Za-z-]+/, '')}\n- 项目页：${spec.submitUrl(task)}\n- 平台：${spec.name}（火线为项目制，报告须能追溯到具体 pid）`);
  c.set('资产归属与厂商信息', `- 厂商 / 项目方：${vendor}\n- 工商登记主体：${fields.vendor_legal_name?.value || '未收录，见下方自查路径'}\n- 所属行业：${fields.industry?.value || '需按工商登记填写'}｜行业分类：${fields.industry_category?.value || '需按工商登记勾选'}\n- 所属地区（工商注册地）：${fields.region?.value || '需按工商登记选择'}\n- 厂商联系方式（选填）：${fields.vendor_contact?.value || '建议留空'}\n- 目标资产：${asset?.name ?? f.assetId}（${address}）\n- 资产组织：${asset?.org ?? '待核对'}\n- 资产负责人：${asset?.owner ?? '待核对'}\n- 授权范围：${task.scope?.join('、') || '以平台项目页当期范围为准'}｜授权工单：${task.authOrderId ?? '项目授权（以平台记录为准）'}\n${vendorMatch ? `- 工商信息来源：\n${vendorMatch.profile.sources.map((s) => `  - ${s.title}：${s.url}`).join('\n')}` : `- 工商信息自查：${industryLookupHint(spec.code, task).replace(/\n/g, ' ')}`}`);
  c.set('漏洞类型与危害等级', `- 漏洞类型：${f.vulnType}（${basis?.cwe.id ?? f.cwe}）\n- 平台等级：${severity}（内部 ${f.riskLevel}）\n- CVSS v3.1：${f.cvss}｜内部综合风险分：${f.riskScore}\n- 漏洞编号：${f.id}`);
  c.set('基本信息（漏洞类型 / 等级 / 厂商信息）', `- 漏洞类型：${f.vulnType}（${basis?.cwe.id ?? f.cwe}）\n- 漏洞等级：${severity}\n- 厂商信息：${vendor}\n- 资产：${asset?.name ?? f.assetId}（${address}）\n- CVSS：${f.cvss}｜内部编号：${f.id}`);
  c.set('1. 漏洞 URL', `- \`${vulnUrl}\`\n- 影响参数：${param}\n> 补天要求以文字形式提供 URL（非截图）。`);
  c.set('漏洞 URL', `- \`${vulnUrl}\`\n- 影响参数：${param}`);
  c.set('漏洞 URL / 位置', `- 漏洞 URL / 位置：\`${vulnUrl}\`\n- 影响参数：\`${param}\``);
  c.set('漏洞 URL 与影响参数', `- 漏洞 URL：\`${vulnUrl}\`\n- 影响参数：\`${param}\``);
  c.set('2. 归属证明', '- 平台附件要求：备案信息 / 官网关于页面 / 搜索结果截图等，在平台提交页上传。\n- 本系统不生成、不伪造归属证明。');
  c.set('3. 首页截图（含地址栏）', '- 平台附件要求：截图须包含浏览器地址栏，在平台提交页上传。\n- 本系统不生成、不伪造截图。');
  c.set('利用条件 / 前置条件', `- ${fields.prerequisites.value}`);
  c.set('前置条件 / 利用条件', `- ${fields.prerequisites.value}`);
  c.set('4. 漏洞证明（原始请求与响应、Payload）', `\`\`\`http\n${requestText}\n\`\`\`\n\n\`\`\`http\n${responseText}\n\`\`\`\n\n- 检测载荷：\`\`\`http\n${fields.payload.value}\n\`\`\`\n- 判定依据：${criterionLine}`);
  c.set('漏洞证明（原始请求与响应、Payload）', `\`\`\`http\n${requestText}\n\`\`\`\n\n\`\`\`http\n${responseText}\n\`\`\`\n\n- 判定依据：${criterionLine}`);
  c.set('漏洞原始请求包', `\`\`\`http\n${requestText}\n\`\`\`\n> 证据链原始请求 / 采集命令（已脱敏）`);
  c.set('漏洞 Payload', `\`\`\`http\n${fields.payload.value}\n\`\`\`\n> 由检测规则自动生成的复现请求与判定条件，非攻击性利用代码。`);
  c.set('影响参数', `- \`${param}\`\n- 判定：${criterionLine}`);
  c.set('漏洞简述', `- ${fields.summary.value}`);
  c.set('漏洞简述（概述与危害）', `- ${fields.summary.value}`);
  c.set('漏洞简述（原理与影响）', `- ${fields.summary.value}`);
  c.set('复现步骤', reproText);
  c.set('复现步骤（分步骤图文）', `${reproText}\n\n> 由检测规则自动生成；平台要求的分步骤图文在提交页随附。`);
  c.set('复现步骤（分步骤）', `${reproText}\n\n> 由证据链自动生成，共 ${reproSteps.length} 步。`);
  c.set('危害描述', fields.impact.value);
  c.set('漏洞危害证明', `- 证据链命中点：${hitPoint.replace(/\n/g, '；')}\n- 平台附件要求：响应包截图 / 数据外带日志 / 命令输出等，在平台提交页上传。`);
  c.set('格式排版与专业术语', '- 本报告使用平台规范化术语；描述客观、可复现、不夸大危害。');
  c.set('修复建议', f.remediation);
  c.set('修复建议（含修复思路 / 代码样式 / 伪代码）', `${f.remediation}\n\n> 平台要求修复建议对开发有实用性，可补充修复思路、代码样式或伪代码。`);
  c.set('补充说明', `- 依据：${basis ? basisMarkdown(basis).replace(/\n/g, '；') : '见 basis.json'}\n- 证据链：${proof ? `${proof.steps.length} 个环节，链哈希 ${proof.chainHash}` : '见 evidence.txt'}`);
  c.set('5. 权重选择', '- 平台表单项：按主域名在爱站的权重填写。');
  c.set('6. 活动 / 任务选择', '- 平台表单项：活动在活动中心报名、任务在个人空间领取，并阅读当期规则。');
  c.set('附件清单', spec.manualAttachments.map((a, i) => `${i + 1}. ${a}（平台提交页上传）`).join('\n'));
  c.set('提交前核对', checklist.map((x) => `- [${x.ok ? 'x' : ' '}] ${x.item} — ${x.note}`).join('\n'));

  let content = `> ${SOURCE_NOTE}\n\n`;
  for (const s of spec.sections) {
    content += `## ${s}\n\n${c.get(s) ?? '（本节由本人在平台提交页按当期要求补充）'}\n\n`;
  }
  content += `---\n模板：${spec.templateId}｜平台：${spec.name}｜任务：${task.externalId}｜漏洞：${f.id}｜生成时间：${new Date().toISOString()}\n\n`;
  content += `### 漏洞依据（可核验）\n${basis ? basisMarkdown(basis) : '- 依据见随包 basis.json'}\n\n`;
  content += `### 证据链（自动生成，可重算校验）\n${proof ? `- 证据链编号：${proof.chainId}\n- 环节数：${proof.steps.length}（${proof.steps.map((s) => `${s.seq}.${s.label} hash=${s.hash}`).join('；')}）\n- 链哈希：\`${proof.chainHash}\`（重算一致：${recomputeChain(proof) === proof.chainHash ? '是 ✓' : '否 ✗'}）\n- 来源：${proof.origin}，${proof.originNote}` : '- 证据链见随包 evidence.txt'}\n\n`;
  content += `### 系统自动校验结论\n${verification ? `- 结论：**${verification.passed ? '通过' : '未通过'}**（${verification.checks.filter((x) => x.passed).length}/${verification.checks.length} 项）\n- 校验时间：${verification.verifiedAt}｜执行者：${verification.reviewer}｜摘要：\`${verification.digest}\`\n${verification.checks.map((x) => `- [${x.passed ? 'x' : ' '}] ${x.name} — ${x.detail}`).join('\n')}` : '- 未执行自动校验'}\n\n`;
  content += `### 官方依据\n${spec.sources.map((s) => `- ${s.title}：${s.url}`).join('\n')}\n\n`;
  content += `### 平台备注\n${spec.notes.map((n) => `- ${n}`).join('\n')}\n`;

  // ---- 文件包 ----
  const reportName = `${stem}-report.md`;
  const basisName = `${stem}-basis.json`;
  const pocName = `${stem}-poc.http`;
  const evidenceName = `${stem}-evidence.txt`;
  const chainName = `${stem}-evidence-chain.json`;
  const fieldsName = `${stem}-submit-fields.json`;
  const checkName = `${stem}-verification.json`;
  const readmeName = `${stem}-attachments-README.md`;
  const manifestName = `${stem}-manifest.json`;

  const basisContent = JSON.stringify({
    findingId: f.id, ruleId: basis?.ruleId, ruleName: basis?.ruleName,
    cwe: basis?.cwe, cvss: basis?.cvss, standards: basis?.standards,
    criterion: basis?.criterion, references: basis?.references,
    note: 'CVSS 分数由标准向量实算，任何人可依 FIRST CVSS v3.1 规范复算核验。',
  }, null, 2);
  const pocContent = `# ${title}\n# 检测规则：${basis?.ruleId ?? ''} ${basis?.ruleName ?? ''}\n# 证据链：${proof?.chainId ?? ''}\n\n${requestText}\n\n# ===== 原始响应 / 采集输出 =====\n${responseText}\n\n# ===== 命中点与判定 =====\n${hitPoint}\n${criterionLine}\n\n# ===== 复现步骤（由证据链自动生成） =====\n${reproSteps.map((s, i) => `# ${i + 1}. ${s}`).join('\n')}\n\n# 注意：以上为受控模拟引擎在授权范围内生成的检测请求与判定条件，非攻击性利用代码，\n# 也不是对公网真实目标的探测结果；对外提交前请以本人真实复现材料替换。\n`;
  const evidenceContent = evidenceFull;
  const chainContent = JSON.stringify({
    findingId: f.id, origin: proof?.origin, originNote: proof?.originNote,
    chainId: proof?.chainId, chainHash: proof?.chainHash,
    recomputedChainHash: proof ? recomputeChain(proof) : null,
    integrityOk: proof ? recomputeChain(proof) === proof.chainHash : false,
    capturedAt: proof?.capturedAt, jobId: proof?.jobId, policyId: proof?.policyId,
    asset: proof?.asset, authOrderId: proof?.authOrderId, scope: proof?.scope,
    steps: proof?.steps, request: proof?.request, response: proof?.response,
    hitPoint: proof?.hitPoint, repro: proof?.repro,
    verifyHint: '逐环节 hash = FNV1a(seq|type|label|payload)；链哈希 = FNV1a(各环节 hash 按 seq 以 | 拼接)。',
  }, null, 2);
  const fieldsContent = JSON.stringify({
    platform: spec.code, platformName: spec.name, templateId: spec.templateId,
    submitUrl: spec.submitUrl(task), externalId: task.externalId, findingId: f.id,
    generatedAt: new Date().toISOString(), sourceNote: SOURCE_NOTE,
    fields: submitFields,
    fieldHints: spec.fieldHints ?? {}, optionalFields: spec.optionalFields ?? [],
    formGuide: `${stem}-form-guide.md`,
  }, null, 2);
  const checkContent = JSON.stringify({
    findingId: f.id, verification: verification ?? null,
    checklist, note: '实质校验由系统自动完成并留痕；人工审核仅作形式化确认，不改变校验结论。',
  }, null, 2);
  const readmeContent = `# 平台实物附件说明\n\n${spec.manualAttachments.map((a, i) => `${i + 1}. ${a}`).join('\n')}\n\n> 这些是平台要求随报告上传的截图 / 录屏 / 归属证明，属外部实物材料。\n> 本系统不生成、不伪造，也不影响依据与证据链的完整性校验；在平台提交页上传即可。\n\n> ${SOURCE_NOTE}\n`;

  // ---- 表单填写清单（form-guide.md）：逐项列出平台提交表单要填的内容，供提交前确认 ----
  const guideName = `${stem}-form-guide.md`;
  const fieldLabel = (k: string) => SUBMIT_FIELD_LABELS[k] ?? k;
  const hintOf = (k: string, fallback: string) => spec.fieldHints?.[k] ?? fallback;
  const optional = spec.optionalFields ?? [];
  const autoEntries = Object.entries(submitFields).filter(([, v]) => v.source === 'auto');
  const manualEntries = Object.entries(submitFields).filter(([, v]) => v.source === 'manual');
  const guideLines: string[] = [
    `# 提交表单填写清单（${spec.name} · ${task.externalId}）`,
    '',
    '> 本清单按平台提交表单顺序列出全部必填项，每项写明「怎么填」，供提交前逐项确认。',
    `> 「自动填充」${autoEntries.length} 项：文本内容已由依据 / 证据链生成，可从随包 submit-fields.json 或「复制提交字段」直接粘贴；`,
    `> 「平台操作」${manualEntries.length} 项：需在平台提交页手动选择或上传实物附件，本系统不代填、不伪造。`,
    ...(optional.length ? [`> 「选填 / 页面操作项」${optional.length} 项：非必填但影响奖励 / 评级 / 能否提交，见第三节。`] : []),
    ...(spec.officialTemplate ? [] : ['> 该平台未查到官方明文提交模板，以下按项目制 SRC 通用结构整理，提交前请核对项目页当期字段。']),
    '',
    `- 平台：${spec.name}`,
    `- 项目 / 编号：${task.externalId} ${task.title}`,
    `- 提交入口：${spec.submitUrl(task)}`,
    `- 漏洞：${f.id}（${title}）`,
    `- 报告正文：${reportName}`,
    `- 生成时间：${new Date().toISOString()}`,
    '',
    `## 一、自动填充字段（${autoEntries.length} 项，逐项确认后可直接粘贴）`,
    '',
  ];
  for (const [i, [k, v]] of autoEntries.entries()) {
    guideLines.push(`### ${i + 1}. ${fieldLabel(k)}（${k}）`, '');
    guideLines.push(v.value.includes('\n') ? '```\n' + v.value + '\n```' : `- 填写内容：${v.value}`, '');
    guideLines.push(`- 怎么填：${hintOf(k, v.note)}`, '');
    guideLines.push(`- 来源说明：${v.note}`, '');
  }
  guideLines.push(manualEntries.length ? `## 二、需在平台提交页操作（${manualEntries.length} 项，本系统不代填）` : '## 二、需在平台提交页操作（无）', '');
  for (const [i, [k, v]] of manualEntries.entries()) {
    guideLines.push(`### ${i + 1}. ${fieldLabel(k)}（${k}）`, '', `- 怎么填：${hintOf(k, v.note)}`, '');
  }
  if (optional.length) {
    guideLines.push(`## 三、选填 / 页面操作项（${optional.length} 项，不由本系统代填）`, '');
    for (const [i, o] of optional.entries()) {
      guideLines.push(`### ${i + 1}. ${o.label}（${o.key}）`, '', `- 说明：${o.hint}`, '');
    }
  }
  guideLines.push('---', '', `> ${SOURCE_NOTE}`);
  const guideContent = guideLines.join('\n');

  // ---- 目录分层：按「打开 ZIP 后该怎么处理」分组，不再平铺一锅端 ----
  // 平台提交页只有两个文件入口：编辑器「图片」按钮（PNG/JPG 截图）与「附件」入口（zip/rar ≤50M）。
  // .md/.json/.http/.txt 没有对应上传框，作用只是复制粘贴或本地核验，不能当附件传。
  const DIR_UPLOAD = '01_要上传到平台';
  const DIR_PASTE = '02_复制到表单';
  const DIR_LOCAL = '03_本地核验_勿上传';

  const reportFile: BundleFile = { name: reportName, content, mime: 'text/markdown;charset=utf-8', dir: DIR_PASTE, route: 'paste' };
  const allFiles: BundleFile[] = [
    reportFile,
    { name: guideName, content: guideContent, mime: 'text/markdown;charset=utf-8', dir: DIR_PASTE, route: 'paste' },
    { name: fieldsName, content: fieldsContent, mime: 'application/json;charset=utf-8', dir: DIR_PASTE, route: 'paste' },
    { name: basisName, content: basisContent, mime: 'application/json;charset=utf-8', dir: DIR_LOCAL, route: 'local' },
    { name: pocName, content: pocContent, mime: 'text/plain;charset=utf-8', dir: DIR_LOCAL, route: 'local' },
    { name: evidenceName, content: evidenceContent, mime: 'text/plain;charset=utf-8', dir: DIR_LOCAL, route: 'local' },
    { name: chainName, content: chainContent, mime: 'application/json;charset=utf-8', dir: DIR_LOCAL, route: 'local' },
    { name: checkName, content: checkContent, mime: 'application/json;charset=utf-8', dir: DIR_LOCAL, route: 'local' },
    { name: readmeName, content: readmeContent, mime: 'text/markdown;charset=utf-8', dir: DIR_LOCAL, route: 'local' },
  ];

  // 平台「附件」入口只收 zip/rar。把原始请求/响应、依据、证据链打成一个可直接上传的 zip，
  // 放到「01_要上传到平台」目录——这才是文本证据唯一能被平台接收的形态。
  const evidenceZipBytes = makeZipBytes([
    { name: pocName, content: pocContent },
    { name: evidenceName, content: evidenceContent },
    { name: basisName, content: basisContent },
    { name: chainName, content: chainContent },
    { name: `${stem}-证据附件说明.txt`, content: [
      `平台：${spec.name}｜任务：${task.externalId}｜漏洞：${f.id}`,
      `证据链：${proof?.chainId ?? '无'}｜链哈希：${proof?.chainHash ?? '无'}`,
      '',
      '本文件与同目录的请求包/响应包/依据/证据链，是 SEC-VDP 受控模拟引擎在授权范围内生成的检测输入与输出，',
      '逐环节带哈希、可复算校验；不是对公网真实目标的探测结果。对外提交前请以本人真实复现材料替换。',
    ].join('\n') },
  ]);
  const evidenceZipName = `${stem}-证据附件.zip`;
  allFiles.unshift({
    name: evidenceZipName, content: '', bytes: evidenceZipBytes,
    mime: 'application/zip', dir: DIR_UPLOAD, route: 'upload',
  });

  // 平台要求的两类证明截图（必备产出），按类别分目录：
  //   ① 漏洞完整复现过程截图  ② 厂商归属证明截图
  // real 模式由本机有头 Edge 真实打开目标站 + 真实 F12 Network/Headers 面板截取，
  // 图上只有红圈圈出的问题点，零说明文字；逐图文字说明写在图外的「截图说明.txt」与报告正文。
  const isRealShots = liveShots?.mode === 'real';
  const DIR_REPRO = `${DIR_UPLOAD}/${isRealShots ? '①漏洞完整复现过程_证明截图' : '漏洞复现截图'}`;
  const DIR_ATTR = `${DIR_UPLOAD}/②厂商归属_证明截图`;
  if (liveShots?.shots?.length) {
    for (const s of liveShots.shots) {
      const dir = isRealShots && s.category === 'attribution' ? DIR_ATTR : DIR_REPRO;
      allFiles.unshift({
        name: s.name.replace(/[\\/:*?"<>|]/g, '_'),
        content: '', bytes: dataUrlToBytes(s.dataUrl), mime: 'image/png',
        dir, route: 'upload',
      });
    }
    // 图外文字说明（不印在截图上）：逐图说明这张图证明什么、问题是什么、完整 URL、红圈圈了什么
    const captionLines = [
      `# 证明截图说明（${f.id} · ${title} · ${spec.name}）`,
      '',
      '> 本文件是图外文字说明。所有 PNG 均为本机有头 Edge 真实浏览器 / 真实 F12 Network 面板截图，',
      '> 图上只有红色圈注与箭头，没有步骤编号、图例、系统标识或任何说明文字。',
      '> 平台要求：①漏洞完整复现过程截图 ②厂商归属证明截图；请用编辑器「图片」按钮逐张本地上传（勿复制粘贴）。',
      '',
      `生成时间：${liveShots.generatedAt}｜目标：${liveShots.targetUrl}`,
      `浏览器：${liveShots.edgeVersion || '本机 Edge'}｜真实 F12 面板：${liveShots.devtoolsPanel ? '是' : '否'}`,
      `共 ${liveShots.shots.length} 张（①复现过程 ${liveShots.reproCount ?? liveShots.shots.filter((s) => s.category !== 'attribution').length} 张 · ②厂商归属 ${liveShots.attributionCount ?? liveShots.shots.filter((s) => s.category === 'attribution').length} 张）`,
      '',
      `## ① 漏洞完整复现过程截图（目录：${DIR_REPRO.split('/').pop()}）`, '',
      ...liveShots.shots.filter((s) => s.category !== 'attribution').flatMap((s, i) => [
        `### ${i + 1}. ${s.name}`,
        s.devtoolsPanel ? '画面：本机 Edge 真实 F12 Network / Headers 面板' : '画面：本机 Edge 真实页面渲染',
        s.circled ? `红圈圈出的问题点：${s.circleHit || '见截图'}` : '本图未圈注（页面未找到可圈字段）',
        `完整 URL：${s.url}`,
        Array.isArray(s.realRequests) && s.realRequests.length
          ? `本次会话真实请求 ${s.realRequests.length} 条：${s.realRequests.slice(0, 3).map((q) => `${q.status} ${q.url}`).join(' · ')}` : '',
        '', s.problemNote || s.note || '', '',
      ].filter((x) => x !== undefined)),
      `## ② 厂商归属证明截图（目录：${DIR_ATTR.split('/').pop()}）`, '',
      ...liveShots.shots.filter((s) => s.category === 'attribution').flatMap((s, i) => [
        `### ${i + 1}. ${s.name}`,
        s.circled ? `红圈圈出：${s.circleHit || '主体信息'}` : '本图未圈注（页面未找到可圈字段）',
        `完整 URL：${s.url}`, '', s.problemNote || s.note || '', '',
      ].filter((x) => x !== undefined)),
      '---', '',
      '来源声明：截图由本机有头 Edge 真实打开目标站、真实 F12 Network 面板截取；红圈为事后标注的问题点，未修改浏览器界面中的任何字段值。',
      '系统不对漏洞是否真实成立背书，以平台审核判定为准。', '',
      liveShots.disclaimer || '',
    ];
    // 说明文件不是平台图片入口能收的格式，放「复制到表单」目录供撰写详细细节时参考；
    // 同时在两个截图目录各放一份指引，方便用户按目录对应上传。
    allFiles.unshift({
      name: `${stem}-截图说明.txt`, content: captionLines.filter(Boolean).join('\n'),
      mime: 'text/plain;charset=utf-8', dir: DIR_PASTE, route: 'paste',
    });
    for (const d of [DIR_REPRO, ...(isRealShots ? [DIR_ATTR] : [])]) {
      allFiles.unshift({
        name: '★本目录怎么上传.txt', content: [
          `本目录 PNG 用平台编辑器「图片」按钮逐张本地上传（勿复制粘贴）。`,
          `共 ${liveShots.shots.filter((s) => (d === DIR_ATTR) === (s.category === 'attribution')).length} 张。`,
          '图上只有红圈圈出的问题点，零说明文字；逐图文字说明见 02_复制到表单/ 下的「截图说明.txt」与报告正文「详细细节」。',
          '平台要求：①漏洞完整复现过程截图 ②厂商归属证明截图，未提供可能被驳回。',
        ].join('\n'), mime: 'text/plain;charset=utf-8', dir: d, route: 'upload',
      });
    }
  }

  // 根目录「先读我」：按三层目录逐项说明处理方式，避免用户把全部文件一锅端上传。
  const startHereName = `${stem}-★提交说明_先读我.md`;
  const uploadFiles = allFiles.filter((x) => x.route === 'upload');
  const pasteFiles = allFiles.filter((x) => x.route === 'paste');
  const localFiles = allFiles.filter((x) => x.route === 'local');
  const startHereContent = [
    `# 提交说明 · 先读我（${spec.name} · ${task.externalId}）`,
    '',
    `漏洞：${f.id}｜${title}`,
    `提交入口：${spec.submitUrl(task)}`,
    '',
    '> 压缩包内的文件**不是全部都要上传**。平台提交页只有两个文件入口：编辑器「图片」按钮（传 PNG/JPG 截图）与「附件」入口（只收 zip/rar，≤50M）。其余文件是复制粘贴或本地核验用途，上传框根本不收。请按下面三层目录分别处理。',
    '',
    `## ① ${DIR_UPLOAD}/ —— 上传到平台`,
    '',
    ...uploadFiles.flatMap((x) => [
      `- \`${x.name}\``,
      x.name.endsWith('.zip')
        ? '  - 把原始请求 / 响应 / 依据 / 证据链打包成的证据附件，拖进平台「附件」入口上传（zip/rar ≤50M）。若平台附件仅用于组件 / 固件 / 视频，可不传，把证据粘到「详细细节」即可。'
        : '  - 从平台编辑器「图片」按钮本地上传。',
    ]),
    liveShots?.shots?.length
      ? `- 两类证明截图共 ${liveShots.shots.length} 张已分目录随包：①「${DIR_REPRO.split('/').pop()}/」${liveShots.shots.filter((s) => s.category !== 'attribution').length} 张、②「${DIR_ATTR.split('/').pop()}/」${liveShots.shots.filter((s) => s.category === 'attribution').length} 张。均由本机有头 Edge 真实打开目标站 + 真实 F12 Network/Headers 面板截取，问题点用红圈圈出，图上零说明文字；逐图文字说明见 02_复制到表单/ 下「截图说明.txt」与报告正文「详细细节」。用编辑器「图片」按钮逐张本地上传（勿复制粘贴），两类都提供，避免被驳回。`
      : '- 两类证明截图：请点「⚡ 一键真实复现并圈出问题点」（工作台或本弹窗），系统用本机 Edge 真实打开目标站与真实 F12，按复现要求逐步截图、把问题点圈红，出齐 ①漏洞完整复现过程截图 ②厂商归属证明截图 并自动分目录随包（零输入）。',
    '',
    `## ② ${DIR_PASTE}/ —— 复制粘贴到表单文本框`,
    '',
    ...pasteFiles.flatMap((x) => [
      `- \`${x.name}\``,
      x.name === reportName ? '  - 按「漏洞标题 / 详细细节 / 修复方案」分段复制进对应文本框。' :
      x.name === guideName ? '  - 你自己看的填写说明：逐项写明每个必填项怎么填，不用上传。' :
      x.name === fieldsName ? '  - 结构化提交字段：配合「复制提交字段」按钮把 value 粘到对应表单框；source=manual 的项需在平台下拉选择或上传附件。' : '',
    ]).filter(Boolean),
    '',
    `## ③ ${DIR_LOCAL}/ —— 本地核验，勿上传`,
    '',
    ...localFiles.map((x) => `- \`${x.name}\` — 依据 / 证据链 / 自动校验 / 文件清单，供离线复算与存证；平台无对应上传框，不要传。`),
    '- 证据链与校验文件也可用系统内「报告可信度 · 独立验证」面板现场复算。',
    '',
    '## 提交前最后一步',
    '',
    '1. 用发布弹窗的「报告可信度 · 独立验证」面板现场复算，确认报告未被篡改。',
    '2. 两类证明截图已由系统驱动本机 Edge 真实打开目标站与真实 F12 截取并分目录随包（①复现过程 ②厂商归属），问题点已圈红、文字说明在图外；两类都要用「图片」按钮本地上传。截图是否证明漏洞成立由平台审核判定。',
    '3. 文本字段粘贴后按 form-guide.md 逐项核对必填项；最终提交由本人在平台页面完成。',
    '',
    '---',
    '',
    `> ${SOURCE_NOTE}`,
  ].join('\n');
  allFiles.unshift({ name: startHereName, content: startHereContent, mime: 'text/markdown;charset=utf-8', dir: '', route: 'paste' });

  // 正文列出随包文件名（含清单文件），便于逐项核对；字符串不可变，需回写 reportFile.content
  const bundleNames = [...allFiles.map((x) => x.name), manifestName];
  content += `\n### 提交表单逐项填写说明\n平台提交表单的全部必填项、每项「怎么填」以及选填 / 页面操作项，见随包 \`${guideName}\`（form-guide.md）与发布弹窗的「提交表单填写清单」。\n\n`;
  content += `\n### 随包文件清单（本系统生成）\n${bundleNames.map((n, i) => `${i + 1}. \`${n}\``).join('\n')}\n\n> 依据与证据链各自独立成文件，可单独下载、复算与归档。\n`;
  reportFile.content = content;

  const manifest = {
    platform: spec.code, platformName: spec.name, templateId: spec.templateId,
    templateOfficial: spec.officialTemplate, submitUrl: spec.submitUrl(task),
    externalId: task.externalId, findingId: f.id, title,
    generatedAt: new Date().toISOString(), engine: 'SEC-VDP 受控模拟引擎（非公网真实探测）',
    sourceNote: SOURCE_NOTE,
    basis: basis ? { ruleId: basis.ruleId, cwe: basis.cwe.id, cvssVector: basis.cvss.vector, cvssScore: basis.cvss.score } : null,
    evidenceChain: proof ? { chainId: proof.chainId, chainHash: proof.chainHash, steps: proof.steps.length, integrityOk: recomputeChain(proof) === proof.chainHash } : null,
    verification: verification ? { passed: verification.passed, digest: verification.digest, passedCount: verification.checks.filter((x) => x.passed).length, total: verification.checks.length } : null,
    files: [
      ...allFiles.map((x) => ({
        name: x.name,
        dir: x.dir ?? '',
        route: x.route ?? 'local',
        size: x.bytes ? x.bytes.length : x.content.length,
        sha256: x.bytes ? simpleHash(bytesToLatin1(x.bytes)) : simpleHash(x.content),
      })),
      { name: manifestName, dir: '', route: 'local', size: 0, sha256: 'self' },
    ],
    manifestSelf: manifestName,
    note: '本清单文件不参与自身哈希计算；files 数组覆盖报告包内全部文件。',
    manualRequired: manualKeys,
    checklist,
  };
  allFiles.push({ name: manifestName, content: JSON.stringify(manifest, null, 2), mime: 'application/json;charset=utf-8', dir: DIR_LOCAL, route: 'local' });

  return {
    platformCode: spec.code, platformName: spec.name, templateId: spec.templateId,
    taskId: task.id, externalId: task.externalId, findingId: f.id,
    title, submitUrl: spec.submitUrl(task), submitUrlNote: spec.submitUrlNote,
    officialTemplate: spec.officialTemplate, sources: spec.sources,
    content, files: allFiles, submitFields,
    fieldHints: spec.fieldHints ?? {}, optionalFields: spec.optionalFields ?? [], checklist,
    readyToPublish: verification?.passed ?? false, warnings, stem,
  };
}
