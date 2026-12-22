// 企业级网络安全漏洞检测平台 · 核心数据模型（对应设计文档第 5 章）

export type AssetType = 'host' | 'web' | 'image' | 'network';
export type Lifecycle = '在用' | '下线' | '待确认' | '已归档';
export type Importance = '核心' | '重要' | '一般' | '测试';
export type Exposure = '互联网' | '内网' | '隔离区';

export interface Component {
  id: string;
  name: string;
  version: string;
  cpe?: string;
  confidence: number; // 0-100
  source: string;
}

export interface Asset {
  id: string;
  name: string;
  type: AssetType;
  address: string;
  org: string;
  owner: string;
  importance: Importance;
  exposure: Exposure;
  sensitivity: string;
  lifecycle: Lifecycle;
  sources: string[];
  components: Component[];
  firstSeen: string;
  lastSeen: string;
  tags: string[];
}

export type CheckLevel = 'A' | 'B' | 'C';

export interface ScanPolicy {
  id: string;
  name: string;
  targetType: AssetType | 'all';
  checks: string[];
  excluded: string[];
  concurrency: number;
  rateLimit: number;
  window: string;
  credentialRef?: string;
  retry: number;
  onExhausted: 'skip' | 'stop';
  circuit: { errorRate: number; p95: number };
  rawRetentionDays: number;
  level: CheckLevel;
  enabled: boolean;
}

export interface AuthOrder {
  id: string;
  title: string;
  scope: string[]; // IP / 域名 / 资产标识
  validFrom: string;
  validTo: string;
  approver: string;
  maxLevel: CheckLevel;
  maxRate: number;
  status: '有效' | '已过期' | '已撤销';
  purpose: string;
}

export type JobStatus = '待授权' | '排队' | '执行中' | '部分成功' | '成功' | '失败' | '已取消' | '已熔断';

export interface ScanTask {
  id: string;
  assetId: string;
  status: '排队' | '执行中' | '成功' | '失败' | '已熔断';
  checks: string[];
  progress: number;
}

export interface ScanJob {
  id: string;
  name: string;
  policyId: string;
  authOrderId: string;
  assetIds: string[];
  status: JobStatus;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  tasks: ScanTask[];
  circuitReason?: string;
  mode: '模拟执行' | '引擎执行';
}

export type FindingStatus = '待确认' | '已确认' | '修复中' | '待复测' | '已关闭' | '审批中' | '已接受';

export interface ScoreFactorSnapshot {
  cvss: number;
  exposure: number;
  importance: number;
  threat: number;
  reachability: number;
}

export interface Evidence {
  engine: string;
  type: 'http' | 'component' | 'baseline' | 'sbom';
  title: string;
  detail: string;
  raw?: string;
}

/** 漏洞判定依据：全部引用可核验的公开标准，分数由 CVSS 向量实算得出 */
export interface VulnBasis {
  ruleId: string;
  ruleName: string;
  cwe: { id: string; name: string; url: string };
  cvss: { vector: string; score: number; formula: string; metrics: Record<string, number> };
  standards: { name: string; clause: string; url: string }[];
  criterion: { expected: string; observed: string; logic: string };
  references: { name: string; url: string }[];
}

/** 证据链中的单个环节，逐项带哈希 */
export interface ProofStep {
  seq: number;
  type: 'context' | 'request' | 'response' | 'hit' | 'repro' | 'criterion';
  label: string;
  payload: string;
  hash: string;
}

/** 结构化证据链：检出时由引擎一次性生成，可重算哈希自校验 */
export interface EvidenceChain {
  chainId: string;
  origin: 'controlled-simulation';
  originNote: string;
  capturedAt: string;
  jobId: string;
  policyId: string;
  asset: { id: string; address: string; name: string };
  authOrderId: string;
  scope: string[];
  request: string;
  response: string;
  hitPoint: string;
  repro: string[];
  steps: ProofStep[];
  chainHash: string;
}

export interface VerificationCheck { name: string; passed: boolean; detail: string }

/** 系统自动校验结论：审核只需要形式化确认，实质校验由系统完成 */
export interface VulnVerification {
  mode: 'automatic';
  verifiedAt: string;
  reviewer: string;
  checks: VerificationCheck[];
  passed: boolean;
  digest: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  assetId: string;
  vulnId: string;
  title: string;
  vulnType: string;
  cwe: string;
  cvss: number;
  location: string;
  param: string;
  component?: string;
  confidence: 1 | 2 | 3;
  sources: string[];
  evidence: Evidence[];
  riskScore: number;
  riskLevel: '紧急' | '高危' | '中危' | '低危';
  scoreFactors: ScoreFactorSnapshot;
  status: FindingStatus;
  assignee: string;
  dueAt: string;
  createdAt: string;
  fixedAt?: string;
  verifiedAt?: string;
  falsePositive?: boolean;
  whitelisted?: boolean;
  history: { at: string; action: string; actor: string; note?: string }[];
  remediation: string;
  externalStatus: '未提交' | '已提交' | '待反馈' | '已受理' | '已驳回';
  /** 依据 / 证据链 / 自动校验（老缓存可能缺失，读取处需容错） */
  basis?: VulnBasis;
  proof?: EvidenceChain;
  verification?: VulnVerification;
}

export interface Poc {
  id: string;
  name: string;
  type: string;
  level: CheckLevel;
  status: '草稿' | '评审中' | '灰度' | '已上线' | '已下线';
  version: string;
  versions: string[];
  author: string;
  description: string;
  updatedAt: string;
}

export interface ReportTemplate {
  id: string;
  code: string;
  name: string;
  category: string;
  format: 'markdown' | 'docx' | 'json';
  language: 'zh-CN' | 'en-US';
  version: string;
  status: '草稿' | '评审' | '发布' | '废弃';
  mode: 'single' | 'batch';
  sections: string[];
  required: string[];
  hints: string[];
  updatedAt: string;
}

export interface ExportRecord {
  id: string;
  findingId: string;
  templateId: string;
  templateVersion: string;
  operator: string;
  at: string;
  passed: boolean;
  files: string[];
}

// 一键发布台账：记录按平台生成的合规报告包与提交进度。
// 注意：本系统不向外部平台发起自动 POST 提交，最终提交由本人在平台页面完成。
export interface PublishRecord {
  id: string;
  platformCode: string;
  platformName: string;
  externalId: string;
  findingId: string;
  title: string;
  submitUrl: string;
  files: string[];
  status: '待提交' | '已打开提交页' | '已提交';
  operator: string;
  at: string;
  manualRequired: string[];
  note?: string;
}

export interface AuditLog {
  id: string;
  at: string;
  actor: string;
  action: string;
  object: string;
  before?: string;
  after?: string;
  ip: string;
  traceId: string;
  kind: '操作审计' | '行为审计';
  note?: string;
}

export interface Ticket {
  id: string;
  findingId: string;
  title: string;
  assignee: string;
  status: '待处理' | '处理中' | '待复测' | '已完成' | '已撤销';
  createdAt: string;
  dueAt: string;
  note: string;
}

export type Role = '平台管理员' | '安全运营' | '资产责任人' | '审批人' | '审计员' | '管理层';

export interface Weights {
  cvss: number;
  exposure: number;
  importance: number;
  threat: number;
  reachability: number;
}

export interface DB {
  assets: Asset[];
  policies: ScanPolicy[];
  authOrders: AuthOrder[];
  jobs: ScanJob[];
  findings: Finding[];
  pocs: Poc[];
  templates: ReportTemplate[];
  exports: ExportRecord[];
  publishes: PublishRecord[];
  audits: AuditLog[];
  tickets: Ticket[];
  weights: Weights;
  platforms: PlatformConfig[];
  externalTasks: ExternalTask[];
  autoRules: AutoSelectRule[];
}

// ===== 外部漏洞平台任务拉取与自动选单 =====

export interface PlatformConfig {
  id: string;
  name: string;
  code: string;
  endpoint: string;
  authType: 'Bearer' | 'APIKey' | 'Basic';
  credentialRef: string;
  enabled: boolean;
  autoFetch: boolean;
  fetchIntervalMin: number;
  status: '未配置' | '已连接' | '异常';
  lastFetch?: string;
  live?: boolean;
  docs?: string;
  fieldMap: { title: string; target: string; reward: string; deadline: string; severity: string };
}

export type TaskStatus = '待选择' | '已选中' | '扫描中' | '已出报告' | '已提交' | '已忽略';

export interface ExternalTask {
  id: string;
  platformId: string;
  externalId: string;
  title: string;
  target: string;
  targetType: AssetType;
  severity: string;
  reward: number;
  deadline: string;
  scope: string[];
  status: TaskStatus;
  receivedAt: string;
  assetId?: string;
  authOrderId?: string;
  jobId?: string;
  findingIds: string[];
  authorized: boolean;
  authIssue?: string;
  note?: string;
  url?: string;
  expired?: boolean;
}

export interface AutoSelectRule {
  id: string;
  name: string;
  enabled: boolean;
  platforms: string[];
  severities: string[];
  minReward: number;
  maxConcurrent: number;
  requireAuth: boolean;
  maxRate: number;
  timeWindow: string;
  autoReport: boolean;
}
