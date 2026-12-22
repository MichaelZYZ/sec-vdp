import type {
  AuthOrder, AuditLog, AutoSelectRule, DB, ExportRecord, Finding, PlatformConfig,
  Poc, PublishRecord, ReportTemplate, ScanJob, ScanPolicy, Ticket,
} from '../types';
import { DEFAULT_WEIGHTS } from '../lib/risk';
import { PLATFORM_PRESETS } from '../lib/platforms';
import { PLATFORM_REPORT_SPECS } from './platformReportSpecs';

// 本平台不预置任何业务假数据。资产/授权/作业/漏洞/审计/工单/导出记录
// 全部由真实拉单、范围抓取与流水线运行产生，初始为空。
// 仅保留系统运行必需的配置骨架：扫描策略、报告模板、权重、平台适配器、自动选单规则。

const policies: ScanPolicy[] = [
  { id: 'POL-001', name: 'web-prod-standard', targetType: 'web', checks: ['web-injection', 'web-xss', 'web-access-control'], excluded: ['web-upload-active'], concurrency: 8, rateLimit: 10, window: '00:00-06:00', credentialRef: '', retry: 2, onExhausted: 'skip', circuit: { errorRate: 0.3, p95: 3000 }, rawRetentionDays: 90, level: 'B', enabled: true },
  { id: 'POL-002', name: 'host-baseline-weekly', targetType: 'host', checks: ['patch-check', 'cis-baseline', 'account-policy'], excluded: ['weak-password-online'], concurrency: 20, rateLimit: 5, window: '01:00-05:00', retry: 3, onExhausted: 'skip', circuit: { errorRate: 0.3, p95: 5000 }, rawRetentionDays: 30, level: 'A', enabled: true },
  { id: 'POL-003', name: 'image-deep-scan', targetType: 'image', checks: ['sbom-cve', 'image-config', 'base-image'], excluded: [], concurrency: 6, rateLimit: 10, window: '任意', retry: 2, onExhausted: 'stop', circuit: { errorRate: 0.4, p95: 8000 }, rawRetentionDays: 90, level: 'A', enabled: true },
  { id: 'POL-004', name: '内网主机快扫', targetType: 'host', checks: ['patch-check', 'service-exposure'], excluded: ['weak-password-online'], concurrency: 12, rateLimit: 8, window: '02:00-05:00', retry: 1, onExhausted: 'skip', circuit: { errorRate: 0.3, p95: 4000 }, rawRetentionDays: 30, level: 'A', enabled: true },
  { id: 'POL-005', name: '核心站点高危复核', targetType: 'web', checks: ['web-injection', 'web-access-control'], excluded: ['web-upload-active', 'web-xss'], concurrency: 3, rateLimit: 3, window: '00:00-06:00', retry: 2, onExhausted: 'stop', circuit: { errorRate: 0.2, p95: 3000 }, rawRetentionDays: 90, level: 'B', enabled: false },
];

const templates: ReportTemplate[] = [
  { id: 'TPL-001', code: 'svr:aliyun-src:zh-CN:v3', name: '国内厂商响应平台（通用）', category: '厂商响应平台', format: 'markdown', language: 'zh-CN', version: 'v3', status: '发布', mode: 'single', sections: ['基本信息', '复现步骤', '请求与响应', '危害描述', '修复建议', '附件'], required: ['impact', 'repro_steps', 'evidence.http_raw', 'authorization'], hints: ['仅限该厂商自有资产', '不接受批量清单', '纯版本指纹通常不计奖'], updatedAt: '' } as ReportTemplate,
  { id: 'TPL-002', code: 'bounty:generic:zh-CN:v2', name: '国内众测平台（通用）', category: '众测平台', format: 'markdown', language: 'zh-CN', version: 'v2', status: '发布', mode: 'single', sections: ['项目归属', '资产归属', '利用条件', '影响业务', '危害等级', '证据'], required: ['project', 'asset_owner', 'impact', 'evidence'], hints: ['仅限项目授权资产', '需提供录屏或截图'], updatedAt: '' } as ReportTemplate,
  { id: 'TPL-003', code: 'bounty:hackerone:en-US:v4', name: '海外赏金平台（英文）', category: '海外赏金平台', format: 'markdown', language: 'en-US', version: 'v4', status: '发布', mode: 'single', sections: ['Summary', 'Steps To Reproduce', 'Supporting Material', 'Impact', 'Remediation'], required: ['impact', 'steps', 'cvss'], hints: ['Impact 需量化', '英文须人工校对'], updatedAt: '' } as ReportTemplate,
  { id: 'TPL-004', code: 'cnvd:report:zh-CN:v1', name: '国家漏洞库申报表', category: '国家漏洞库', format: 'docx', language: 'zh-CN', version: 'v1', status: '发布', mode: 'single', sections: ['厂商与版本', '漏洞成因', '验证方法', '补丁状态'], required: ['vendor', 'version', 'verify_method'], hints: ['面向通用产品漏洞', '不适用于单一站点问题'], updatedAt: '' } as ReportTemplate,
  { id: 'TPL-005', code: 'internal:sarif:v2', name: '内部研发流程（SARIF）', category: '研发流程', format: 'json', language: 'zh-CN', version: 'v2', status: '发布', mode: 'batch', sections: ['规则标识', '代码位置', '等级', '修复建议'], required: ['rule_id', 'location'], hints: ['用于流水线门禁', '与赏金场景无关'], updatedAt: '' } as ReportTemplate,
  // 三家真实平台的专属提交模板：章节与必填字段直接由平台官方规范推导，避免三平台共用一份通用报告。
  ...(['huoxian', 'butian', 'vulbox'] as const).map((code) => {
    const s = PLATFORM_REPORT_SPECS[code];
    return {
      id: s.templateId, code: `bounty:${code}:zh-CN:v1`, name: `${s.name} · 漏洞提交报告`,
      category: `${s.name}报告`, format: 'markdown', language: 'zh-CN', version: 'v1',
      status: '发布', mode: 'single', sections: s.sections, required: s.required,
      hints: [
        ...s.notes,
        ...s.manualAttachments.map((a) => `平台实物附件（提交页上传）：${a}`),
        '漏洞自带依据与证据链，系统自动完成实质校验；审核仅作形式化确认',
        '证据由受控模拟引擎在授权范围内生成，非公网真实探测结果，对外提交前须以真实复现材料替换',
      ],
      updatedAt: '',
    } as ReportTemplate;
  }),
];

const seedPlatforms: PlatformConfig[] = PLATFORM_PRESETS.map((p, i) => ({ ...p, id: `PLT-${String(i + 1).padStart(3, '0')}` }));

const seedAutoRules: AutoSelectRule[] = [
  { id: 'RULE-001', name: '授权范围内中危及以上优先', enabled: false, platforms: seedPlatforms.map((p) => p.id), severities: ['中危', '高危', '严重', 'high', 'critical'], minReward: 1000, maxConcurrent: 2, requireAuth: true, maxRate: 5, timeWindow: '00:00-24:00', autoReport: true },
];

export const seedDB = (): DB => ({
  assets: [],
  policies,
  authOrders: [] as AuthOrder[],
  jobs: [] as ScanJob[],
  findings: [] as Finding[],
  pocs: [] as Poc[],
  templates,
  exports: [] as ExportRecord[],
  publishes: [] as PublishRecord[],
  audits: [] as AuditLog[],
  tickets: [] as Ticket[],
  weights: { ...DEFAULT_WEIGHTS },
  platforms: seedPlatforms,
  externalTasks: [],
  autoRules: seedAutoRules,
});
