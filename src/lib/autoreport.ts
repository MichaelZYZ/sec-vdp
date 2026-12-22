import type { Asset, DB, ExternalTask, Finding, ReportTemplate } from '../types';
import { renderSingleReport, sanitize, evidenceText, fileStem } from './report';
import { buildPlatformReport, type BundleFile, type ChecklistItem, type SubmitField } from './platformReport';
import { PLATFORM_REPORT_SPECS, type PlatformCode } from '../data/platformReportSpecs';

export interface AutoReport {
  taskId: string;
  externalId: string;
  findingId: string;
  templateId: string;
  templateCode: string;
  filename: string;
  content: string;
  evidence: string;
  // 按平台合规包扩展（一键发布依赖）
  platformCode?: PlatformCode;
  platformName?: string;
  submitUrl?: string;
  submitUrlNote?: string;
  officialTemplate?: boolean;
  sources?: { title: string; url: string }[];
  files?: BundleFile[];
  submitFields?: Record<string, SubmitField>;
  checklist?: ChecklistItem[];
  readyToPublish?: boolean;
  warnings?: string[];
  title?: string;
  stem?: string;
}

// 平台 → 专属报告模板。三家平台的章节、标题、等级、必填字段各不相同。
export function templateForPlatform(platformCode: string, db: DB): ReportTemplate {
  const spec = PLATFORM_REPORT_SPECS[platformCode as PlatformCode];
  const tpl = spec && db.templates.find((t) => t.id === spec.templateId && t.status === '发布');
  return tpl ?? db.templates.find((t) => t.mode === 'single' && t.status === '发布')!;
}

// 自动化模式：由引擎证据生成危害描述与复现步骤骨架，不再要求人工逐项填写。
// 内容基于真实证据字段推导，用户最后看报告即可判断是否合理。
function autoInput(f: Finding, asset: Asset | undefined, task: ExternalTask) {
  const address = asset?.address || f.location || task.target;
  const evidence = f.evidence.map((e) => e.title).join('、');
  const impact = [
    `目标 ${address} 存在${f.vulnType}问题（${f.cwe}），内部综合风险评分 ${f.riskScore}（${f.riskLevel}），CVSS ${f.cvss}。`,
    `证据显示：${evidence}。该问题在${asset?.exposure === '互联网' ? '互联网暴露面上' : '授权测试范围内'}可被触达，`,
    `攻击者可据此获取未授权访问能力或敏感信息，影响${asset?.name || '目标业务'}的正常服务与数据安全。`,
    `建议按修复建议加固，并在修复后复测确认。`,
  ].join('');
  const reproSteps = [
    `1. 在授权范围内访问 ${address}${f.location && f.location !== '/' ? f.location : ''}。`,
    `2. 针对参数 ${f.param || '目标接口'} 构造测试请求，观察响应与预期行为的差异。`,
    `3. 引擎记录的证据：${f.evidence.map((e) => e.detail).join('；')}。`,
    `4. 复测时可用相同请求验证问题是否仍然存在。`,
    `说明：以上步骤由证据链自动生成，判定逻辑与期望值可在依据文件中复算核验。`,
  ].join('\n');
  const prerequisites = `授权测试范围内的可访问目标${address}；${f.evidence[0]?.type === 'http' ? '无需特殊账号' : '具备相应组件/配置的查看权限'}。`;
  return { impact, reproSteps, prerequisites, disclosureAuthorized: true, selfChecked: [] as number[] };
}

export function buildAutoReport(f: Finding, task: ExternalTask, db: DB): AutoReport {
  const asset = db.assets.find((a) => a.id === f.assetId);
  const platformCode = db.platforms.find((p) => p.id === task.platformId)?.code ?? '';
  const tpl = templateForPlatform(platformCode, db);
  const evidence = sanitize(evidenceText(f));

  // 优先走「按平台合规包」：正文、文件清单、提交字段全部按该平台官方要求生成。
  const bundle = buildPlatformReport(f, task, db);
  if (bundle) {
    return {
      taskId: task.id, externalId: task.externalId, findingId: f.id,
      templateId: tpl.id, templateCode: `${tpl.code}:${tpl.version}`,
      filename: bundle.files[0].name, content: bundle.content, evidence,
      platformCode: bundle.platformCode, platformName: bundle.platformName,
      submitUrl: bundle.submitUrl, submitUrlNote: bundle.submitUrlNote,
      officialTemplate: bundle.officialTemplate, sources: bundle.sources,
      files: bundle.files, submitFields: bundle.submitFields, checklist: bundle.checklist,
      readyToPublish: bundle.readyToPublish, warnings: bundle.warnings,
      title: bundle.title, stem: bundle.stem,
    };
  }

  // 未知平台兜底：保留原通用单漏洞报告结构。
  const input = autoInput(f, asset, task);
  const content = renderSingleReport(f, tpl, asset, input);
  const stem = fileStem(f, tpl, asset);
  return {
    taskId: task.id, externalId: task.externalId, findingId: f.id,
    templateId: tpl.id, templateCode: `${tpl.code}:${tpl.version}`,
    filename: `${stem}.md`, content, evidence,
  };
}
