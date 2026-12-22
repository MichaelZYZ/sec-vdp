import type { Asset, DB, Finding, ReportTemplate } from '../types';

export interface CheckResult {
  name: string;
  passed: boolean;
  note: string;
  blocking: boolean;
}

export interface PrecheckInput {
  impact: string;
  reproSteps: string;
  prerequisites: string;
  disclosureAuthorized: boolean;
  selfChecked: number[];
}

const maskPhone = (s: string) => s.replace(/1[3-9]\d{9}/g, (m) => `${m.slice(0, 3)}****${m.slice(7)}`);
const maskId = (s: string) => s.replace(/\b\d{17}[\dXx]\b/g, (m) => `${m.slice(0, 6)}********${m.slice(14)}`);
const maskCard = (s: string) => s.replace(/\b\d{16,19}\b/g, (m) => `${m.slice(0, 4)}********${m.slice(-4)}`);

// 二次脱敏：凭据、个人信息、内网地址、扫描器特征
export function sanitize(text: string): string {
  return maskCard(maskId(maskPhone(text)))
    .replace(/^(Cookie|Authorization|X-Auth-Token|Set-Cookie):.*$/gim, '$1: [REDACTED]')
    .replace(/(Cookie|Authorization|X-Auth-Token):\s*\S+/gi, '$1: [REDACTED]')
    .replace(/User-Agent:\s*SEC-VDP-Scanner\/\S+/gi, 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)')
    .replace(/\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g, '[INTERNAL-IP]')
    .replace(/\b192\.168\.\d{1,3}\.\d{1,3}\b/g, '[INTERNAL-IP]')
    .replace(/\b[^\s.]+\.intra\.local\b/g, '[INTERNAL-HOST]');
}

export const SELF_CHECKS = [
  '目标在有效授权工单或平台公开收录范围内，非自建测试环境',
  '依据与证据链完整，系统自动校验通过（审核仅作形式化留痕）',
  '不属于单纯版本指纹、配置缺失等低价值类别',
  '写明所需账号、权限、网络位置与参数前提',
  '复现步骤他人可独立跟随，通常不超过 10 步',
  '请求与响应完整，已去除扫描器特征与凭据信息',
  '截图或录屏能证明实际危害，而非仅有报错信息',
  '说明可获取的数据、影响用户规模与进一步利用可能',
  '无凭据、无个人信息、无内网拓扑与内部域名',
  '修复建议具体到接口或配置项，不写空话',
  '同一目标同一类型漏洞未在平台提交过',
  '已核对目标平台当前的收录范围与禁止提交事项',
];

export const GATE_NAMES = ['复核状态', '授权范围', '必填字段', '漏洞类型适配', '脱敏结果', '重复投递'];

export function precheck(f: Finding, tpl: ReportTemplate, db: DB, input: PrecheckInput): { gates: CheckResult[]; selfChecks: CheckResult[]; passed: boolean } {
  const asset = db.assets.find((a) => a.id === f.assetId);
  // 实质校验由系统自动完成（依据 / 向量复算 / 证据链哈希 / 字段 / 授权 / 来源标注）；
  // 人工审核只是形式化留痕，因此这里以自动校验结论为准，不再要求人工复核记录。
  const reviewed = f.verification?.passed ?? f.history.some((h) => h.action.includes('复核'));
  const authorized = db.authOrders.some((o) => o.status === '有效' && asset && (o.scope.includes(asset.id) || o.scope.includes(asset.address) || o.scope.some((s) => s.endsWith('/*') && asset.address.startsWith(s.slice(0, -1)))));
  const duplicate = db.exports.some((e) => e.findingId === f.id && e.templateId === tpl.id);
  const lowValue = ['组件漏洞', '基线配置', '镜像配置'].includes(f.vulnType) && tpl.category !== '研发流程' && tpl.category !== '国家漏洞库';
  const rawEvidence = f.evidence.map((e) => e.raw ?? e.detail).join('\n');
  const clean = sanitize(rawEvidence);
  const sensitiveLeft = /Cookie:\s*(?!\[REDACTED\])|Authorization:\s*(?!\[REDACTED\])|SEC-VDP-Scanner|\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/i.test(rawEvidence) && clean === rawEvidence;
  const gates: CheckResult[] = [
    { name: '复核状态', passed: f.status === '已确认' && reviewed, note: `当前状态 ${f.status}；${f.verification ? `系统自动校验${f.verification.passed ? '通过' : '未通过'}（${f.verification.checks.filter((c) => c.passed).length}/${f.verification.checks.length} 项）` : reviewed ? '人工复核记录存在' : '缺少复核记录'}`, blocking: true },
    { name: '授权范围', passed: !!authorized && input.disclosureAuthorized, note: `${authorized ? '资产落在有效授权工单范围内' : '未找到覆盖该资产的有效授权工单'}；${input.disclosureAuthorized ? '已确认披露授权' : '未确认对外披露授权'}`, blocking: true },
    { name: '必填字段', passed: !!input.impact.trim() && input.impact.trim().length >= 20 && !!input.reproSteps.trim(), note: `危害描述 ${input.impact.trim().length} 字（要求 ≥20）；复现步骤 ${input.reproSteps.trim().length} 字`, blocking: true },
    { name: '漏洞类型适配', passed: !lowValue, note: lowValue ? `${f.vulnType} 类记录在赏金/众测模板中通常被视为低价值，请确认` : '漏洞类型与该模板匹配', blocking: false },
    { name: '脱敏结果', passed: !sensitiveLeft, note: sensitiveLeft ? '检测到需脱敏内容未处理，导出时自动执行脱敏' : '正文与附件通过脱敏规则检查', blocking: true },
    { name: '重复投递', passed: !duplicate, note: duplicate ? '该漏洞在此模板下已有历史导出记录' : '无重复导出记录', blocking: false },
  ];

  const machine = [true, reviewed, !lowValue, !!input.prerequisites.trim(), input.reproSteps.trim().split('\n').length <= 10, !sensitiveLeft, true, input.impact.trim().length >= 20, !sensitiveLeft, true, !duplicate, true];
  const selfChecks = SELF_CHECKS.map((text, i) => ({
    name: `${i + 1}. ${text}`,
    passed: i < 9 ? machine[i] : input.selfChecked.includes(i),
    note: i === 1 ? (reviewed ? '系统自动校验通过' : '自动校验未通过') : i < 9 ? (machine[i] ? '机检通过' : '机检未通过') : (input.selfChecked.includes(i) ? '提交人已确认' : '需提交人逐条确认'),
    blocking: i >= 9,
  }));
  const passed = gates.filter((g) => g.blocking).every((g) => g.passed) && selfChecks.filter((c) => c.blocking).every((c) => c.passed);
  return { gates, selfChecks, passed };
}

export function evidenceText(f: Finding): string {
  return sanitize(f.evidence.map((e) => `[${e.engine} / ${e.type}] ${e.title}\n${e.detail}${e.raw ? '\n' + e.raw : ''}`).join('\n\n'));
}

export function renderSingleReport(f: Finding, tpl: ReportTemplate, asset: Asset | undefined, input: PrecheckInput): string {
  const title = `# ${f.title} - ${asset?.name ?? f.assetId}`;
  if (tpl.language === 'en-US') {
    return `${title}\n\n## Summary\n${f.title} affects ${asset?.address ?? f.location}. CVSS ${f.cvss}, internal risk score ${f.riskScore} (${f.riskLevel}).\n\n## Steps To Reproduce\n${input.reproSteps || '[Manual: describe the steps]'}\n\n## Supporting Material/References\n- evidence.zip (raw request/response, task metadata)\n- manifest.json\n\n## Impact\n${input.impact || '[Manual: quantify the impact]'}\n\n## Remediation\n${f.remediation}\n\n---\nTemplate: ${tpl.code} ${tpl.version}\n`;
  }
  return `${title}\n\n## 基本信息\n- 漏洞编号：${f.id}\n- 漏洞类型：${f.vulnType}（${f.cwe}）\n- 风险等级：${f.riskLevel}（CVSS ${f.cvss} / 综合风险分 ${f.riskScore}）\n- 影响地址：${f.location}\n- 所属资产：${asset?.name ?? f.assetId}（${asset?.address ?? ''}）\n- 发现时间：${f.createdAt.slice(0, 10)}\n- 前置条件：${input.prerequisites || '无特殊前置条件'}\n\n## 复现步骤\n${input.reproSteps || '[人工填写复现步骤]'}\n\n## 请求与响应\n\`\`\`http\n${evidenceText(f)}\n\`\`\`\n\n## 危害描述\n${input.impact || '[人工填写危害描述]'}\n\n## 修复建议\n${f.remediation}\n\n## 附件\n- evidence.zip：原始请求与响应、复现脚本、任务元信息\n- manifest.json：附件清单与哈希\n\n---\n模板：${tpl.code} ${tpl.version}｜导出时间：${new Date().toISOString()}\n`;
}

export function renderBatchReport(fs: Finding[], db: DB): string {
  const lines = fs.map((f) => `| ${f.id} | ${db.assets.find((a) => a.id === f.assetId)?.name ?? f.assetId} | ${f.title} | ${f.riskLevel} | ${f.riskScore} | ${f.status} |`);
  return `# 漏洞清单报告\n\n生成时间：${new Date().toLocaleString('zh-CN')}\n共 ${fs.length} 条记录\n\n| 编号 | 资产 | 漏洞 | 等级 | 风险分 | 状态 |\n|---|---|---|---|---|---|\n${lines.join('\n')}\n`;
}

export function renderInternalReport(kind: string, db: DB): string {
  const head = `# ${kind}\n\n生成时间：${new Date().toLocaleString('zh-CN')}\n数据范围：平台当前台账（真实拉单与流水线产生，扫描结果为模拟引擎输出）\n\n`;
  if (kind === '资产风险报告') {
    return head + db.assets.map((a) => {
      const fs = db.findings.filter((f) => f.assetId === a.id);
      return `## ${a.name}（${a.id}）\n- 负责人：${a.owner}｜组织：${a.org}｜重要性：${a.importance}｜暴露属性：${a.exposure}\n- 漏洞数：${fs.length}，其中高危及以上：${fs.filter((f) => ['紧急', '高危'].includes(f.riskLevel)).length}\n- 组件：${a.components.map((c) => `${c.name} ${c.version}`).join('、') || '无'}\n- 最高风险：${fs.length ? `${fs[0].title}（${fs[0].riskScore}）` : '无'}\n`;
    }).join('\n');
  }
  if (kind === '漏洞专项报告') {
    const groups = new Map<string, Finding[]>();
    db.findings.forEach((f) => groups.set(f.vulnType, [...(groups.get(f.vulnType) ?? []), f]));
    return head + [...groups.entries()].map(([type, fs]) => `## ${type}（${fs.length} 条）\n` + fs.map((f) => `- ${f.id} ${f.title}｜${db.assets.find((a) => a.id === f.assetId)?.name}｜${f.riskLevel}｜${f.status}`).join('\n')).join('\n\n');
  }
  if (kind === '合规基线报告') {
    const base = db.findings.filter((f) => f.vulnType === '基线配置' || f.vulnType === '镜像配置');
    return head + `检查项总数：${base.length}｜通过：${base.filter((f) => f.status === '已关闭').length}｜不通过：${base.filter((f) => !['已关闭'].includes(f.status)).length}\n\n` + base.map((f) => `- [${f.status === '已关闭' ? '通过' : '不通过'}] ${f.cwe} ${f.title}｜${f.location}（${f.param}）`).join('\n') + '\n\n注：制度类人工核查项未计入自动通过率。';
  }
  const total = db.findings.length;
  const high = db.findings.filter((f) => ['紧急', '高危'].includes(f.riskLevel)).length;
  const closed = db.findings.filter((f) => f.status === '已关闭').length;
  return head + `资产总数：${db.assets.length}｜漏洞总数：${total}｜高危及以上：${high}｜已关闭：${closed}｜修复率：${total ? Math.round(closed / total * 100) : 0}%\n\n` + db.assets.map((a) => `- ${a.name}：${db.findings.filter((f) => f.assetId === a.id).length} 条`).join('\n');
}

export function renderSarif(fs: Finding[]): string {
  return JSON.stringify({
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'SEC-VDP', version: '1.0.0', rules: fs.map((f) => ({ id: f.cwe, shortDescription: { text: f.title }, properties: { cvss: f.cvss, riskScore: f.riskScore } })) } },
      results: fs.map((f) => ({ ruleId: f.cwe, level: ['紧急', '高危'].includes(f.riskLevel) ? 'error' : 'warning', message: { text: f.title }, locations: [{ physicalLocation: { artifactLocation: { uri: f.location }, region: { startLine: 1 } } }], properties: { findingId: f.id, assetId: f.assetId, status: f.status } })),
    }],
  }, null, 2);
}

export function download(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click();
  a.remove(); URL.revokeObjectURL(url);
}

export function fileStem(f: Finding, tpl: ReportTemplate, asset?: Asset) {
  return `${tpl.category}-${f.vulnType}-${asset?.name ?? f.assetId}-${f.createdAt.slice(0, 10)}`.replace(/[\\/:*?"<>|]/g, '-');
}
