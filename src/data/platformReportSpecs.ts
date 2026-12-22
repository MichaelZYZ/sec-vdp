// 三家平台的漏洞报告规范（依据平台官方公开页面整理，2026-12-07 核对）。
// 用途：按平台生成不同结构的报告正文、不同文件清单、不同提交字段，
// 并为「一键发布」提供提交地址与字段映射。
//
// 边界：
// - 漏洞依据引用公开标准且 CVSS 由向量实算；证据链由引擎在检出时生成，逐环节带哈希，
//   系统自动完成实质校验，审核仅作形式化留痕；文本类提交字段全部自动生成。
// - 证据如实标注为「受控模拟引擎在授权范围内生成」，不伪装成对公网真实目标的探测结果；
//   对外提交前须以本人真实复现材料替换。
// - 平台要求的「截图 / 录屏 / 归属证明」属外部实物附件，本系统不生成、不伪造，
//   在平台提交页上传即可，不作为材料完整性校验的阻断项。
// - 火线未查到官方明文提交模板，按项目制通用结构生成并标注需核对当期页面。

import type { Asset, ExternalTask, Finding } from '../types';

export type PlatformCode = 'huoxian' | 'butian' | 'vulbox';

export interface PlatformReportSpec {
  code: PlatformCode;
  name: string;
  templateId: string;
  /** 该项目的提交入口（打开后由本人在平台上完成最终提交） */
  submitUrl: (task: ExternalTask) => string;
  submitUrlNote: string;
  /** 平台通用提交入口（无项目归属时兜底） */
  fallbackSubmitUrl: string;
  /** 按平台规范生成漏洞标题 */
  title: (f: Finding, task: ExternalTask, asset?: Asset) => string;
  /** 内部风险等级 → 平台等级枚举 */
  severity: Record<Finding['riskLevel'], string>;
  /** 报告章节顺序（严格按平台要求排列） */
  sections: string[];
  /** 平台提交表单必填字段（生成 submit-fields.json 与自检清单） */
  required: string[];
  /** 每个必填字段在提交页怎么填（覆盖 form-guide / 弹窗里的说明） */
  fieldHints?: Record<string, string>;
  /** 选填 / 加分项与页面级操作项（不生成内容，仅提示） */
  optionalFields?: { key: string; label: string; hint: string }[];
  /** 需要人工补齐的附件（不自动生成、不伪造） */
  manualAttachments: string[];
  /** 官方依据 */
  sources: { title: string; url: string }[];
  /** 是否查到官方明文模板 */
  officialTemplate: boolean;
  notes: string[];
}

const vendorOf = (task: ExternalTask): string =>
  task.title
    .replace(/\s*(SRC|安全应急响应中心|众测|漏洞响应平台|专项|项目|闪测)\s*$/gi, '')
    .replace(/第\d+期\s*/g, '')
    .trim() || task.title;

const numericId = (externalId: string) => externalId.replace(/^[A-Za-z]+-/, '');
/** 授权范围里的 *.example.com 是范围描述，不能当作具体漏洞 URL / 标题里的主机 */
const hostOf = (s: string | undefined) => (s ?? '').replace(/^\*\./, '').replace(/^https?:\/\//, '').split('/')[0];

export const PLATFORM_REPORT_SPECS: Record<PlatformCode, PlatformReportSpec> = {
  butian: {
    code: 'butian',
    name: '补天 SRC',
    templateId: 'TPL-012',
    submitUrl: (t) => `https://www.butian.net/Reward/plan?id=${numericId(t.externalId)}`,
    submitUrlNote: '专属 SRC 项目页（需先报名/签署协议，在项目内提交漏洞）',
    fallbackSubmitUrl: 'https://www.butian.net/Loo/submit',
    title: (f, t, a) => `${vendorOf(t)} ${hostOf(a?.address ?? t.target)}${f.location && f.location !== '/' ? ' ' + f.location : ''} 存在${f.vulnType}漏洞`,
    severity: { 紧急: '严重', 高危: '高', 中危: '中', 低危: '低' },
    sections: [
      '漏洞标题', '项目归属', '资产归属与厂商信息', '漏洞类型与危害等级',
      '1. 漏洞 URL', '2. 归属证明', '3. 首页截图（含地址栏）',
      '利用条件 / 前置条件', '4. 漏洞证明（原始请求与响应、Payload）',
      '复现步骤（分步骤图文）', '危害描述', '修复建议',
      '5. 权重选择', '6. 活动 / 任务选择', '附件清单', '提交前核对',
    ],
    required: [
      'vendor', 'vendor_legal_name', 'domain', 'category', 'title', 'vuln_url', 'vuln_type', 'severity',
      'activity_or_task', 'summary', 'details', 'attachment', 'remediation',
      'industry', 'industry_category', 'region', 'vendor_contact',
    ],
    fieldHints: {
      vendor: '「厂商名称」下拉：搜索并选择目标厂商全称（如「上海贝锐信息科技股份有限公司」），不要手输简称',
      domain: '「域名或ip」填所属标准主域名（如 example.com），不带 http(s)、路径、端口或通配符',
      category: '「漏洞类别」下拉：Web 资产选「Web 漏洞」，按目标实际类型选择',
      title: '「漏洞标题」按「单位名称+漏洞类型」填，如「某单位存在SQL注入漏洞」；通用型另走 /Loo/submit',
      vuln_url: '「漏洞URL」须以 http:// 或 https:// 开头（系统已带 https://），可点「+添加URL」补多条',
      vuln_type: '「漏洞类型」两级下拉：先选大类（事件型 / 通用型），再选最接近的具体分类；内部类型仅供参考',
      severity: '「漏洞等级」下拉选 严重 / 高 / 中 / 低；内部等级已给出平台映射值',
      activity_or_task: '「选择参与的活动」「选择参与的任务」：不选则默认不参与奖励计划 / 任务；参与时分别选当期活动与任务，并在个人中心检查是否遗漏',
      summary: '「简要描述」只写漏洞概况与影响，勿填写漏洞 URL 等具体漏洞信息（提交页提示）',
      details: '「详细细节」富文本：按四项要求整段粘贴（复现过程与影响范围 / 两类证明截图 / 组件链接 / PoC）；截图须用编辑器「图片」按钮本地上传，勿复制粘贴。复现步骤配图可用「复现与截图工作台」按证据链重放生成的截图包（带水印 / 链哈希），真实目标截图仍需本人实测',
      attachment: '「附件」仅支持 zip/rar 且 ≤50M，用于组件 / 固件 / 视频；复现与归属证明截图在「详细细节」里上传',
      remediation: '「修复方案」粘贴具体可落地、对开发有实用性的修复建议',
      vendor_legal_name: '「厂商名称」下拉搜索工商登记全称；本字段给出全称 + 统一社会信用代码，便于核对主体',
      industry: '「所属行业」单选按厂商工商登记门类选择，已由系统按工商登记信息带出并附来源',
      industry_category: '「行业分类」多选框勾选，已按厂商工商大类带出；如有多选项目按来源勾最接近的一项',
      region: '「所属地区」三级下拉按工商注册地依次选择，已由系统按工商登记信息带出并附来源',
      vendor_contact: '「厂商联系方式」选填，建议留空；系统给出的是公开登记联系方式（IR / 法务 / 客服），非 SRC 安全专用邮箱',
    },
    optionalFields: [
      { key: 'asset_scope', label: '厂商资产范围', hint: '表单自动显示（如「无限制」），无需填写' },
      { key: 'anonymous', label: '匿名提交', hint: '自选；勾选后平台不公开白帽子细节，显示为「带头大哥」' },
      { key: 'agreement', label: '同意《用户服务协议》《用户隐私政策》', hint: '必勾，否则无法点「提交漏洞」' },
    ],
    manualAttachments: [
      '漏洞完整复现过程截图（在「详细细节」编辑器本地上传，勿复制粘贴）',
      '厂商归属证明截图（备案信息 / 官网关于页 / 搜索结果截图；未提供可能会被驳回）',
      '利用组件 / 固件 / 视频附件（仅支持 zip/rar，≤50M，经「附件」入口上传）',
    ],
    sources: [
      { title: '补天平台规范化提交漏洞须知（公益 SRC 模板：漏洞 URL / 归属证明 / 首页截图 / 漏洞证明 / 权重 / 活动任务）', url: 'https://www.butian.net/Article/content/id/543' },
      { title: '补天通用 2.0 漏洞奖励计划 · 七、报告提交要求（标题格式、环境、版本证明、分析、复现视频、EXP 附件）', url: 'https://www.butian.net/Article/content/id/667' },
      { title: '补天专属 SRC 项目测试规范', url: 'https://www.butian.net/Article/content/id/683' },
    ],
    officialTemplate: true,
    notes: [
      '专属 SRC 项目须先报名并同意保密协议，范围与提交入口以项目页当期规则为准。',
      '通用型漏洞另走 /Loo/submit，标题格式为「[厂商全称]+[产品名称]+存在[漏洞名称]漏洞」。',
      '平台等级枚举：严重 / 高 / 中 / 低；PoC 必须脱敏。',
      '提交页表单按序：厂商名称（下拉选厂商）→ 厂商资产范围（自动显示，无需填写）→ 域名或IP（标准主域名）→ 漏洞类别 → 漏洞标题（单位名称+漏洞类型）→ 漏洞URL（http(s):// 开头，可加多条）→ 漏洞类型（两级下拉）→ 漏洞等级 → 参与活动/任务（不选默认不参与奖励计划）→ 简要描述 → 详细细节 → 附件 → 修复方案 → 所属行业/行业分类 → 所属地区 → 厂商联系方式（选填）→ 匿名提交（自选）→ 同意协议（必勾）。',
      '简要描述仅写漏洞概况与影响，漏洞 URL 等具体信息勿写入简要描述（提交页提示）。',
      '详细细节四项要求：①复现过程与影响范围 ②本地上传证明截图（完整复现过程截图 + 厂商归属证明截图，勿复制粘贴，未提供可能会被驳回）③利用组件下载链接或附件 ④PoC/Exploit；form-guide.md 的「详细细节」已按此结构组装，可整体粘贴后替换截图占位说明。',
      '所属行业 / 行业分类 / 所属地区 / 厂商联系方式填的是厂商工商登记信息，已由系统按工商登记信息表（附来源链接）自动带出，提交前对照下拉确认即可；未收录厂商给出国家企业信用信息公示系统 / 爱企查自查路径，不猜测。',
    ],
  },

  vulbox: {
    code: 'vulbox',
    name: '漏洞盒子',
    templateId: 'TPL-013',
    submitUrl: (t) => `https://www.vulbox.com/user/submit-${numericId(t.externalId)}`,
    submitUrlNote: 'V3.1 起项目漏洞提交页（也可从「我的项目」进入对应项目提交）',
    fallbackSubmitUrl: 'https://www.vulbox.com/',
    title: (f, t, a) => `${hostOf(a?.address ?? t.target ?? vendorOf(t))}${f.location && f.location !== '/' ? '站 ' + f.location + ' 请求' : '站'}存在${f.vulnType}漏洞`,
    severity: { 紧急: '严重', 高危: '高危', 中危: '中危', 低危: '低危' },
    sections: [
      '漏洞标题', '基本信息（漏洞类型 / 等级 / 厂商信息）', '漏洞简述（概述与危害）',
      '漏洞 URL / 位置', '影响参数', '漏洞原始请求包', '漏洞 Payload',
      '复现步骤（分步骤图文）', '漏洞危害证明', '格式排版与专业术语',
      '修复建议（含修复思路 / 代码样式 / 伪代码）', '补充说明', '附件清单', '提交前核对',
    ],
    required: [
      'project', 'title', 'vendor', 'vuln_type', 'severity', 'summary', 'vuln_url',
      'param', 'raw_request', 'payload', 'repro_steps', 'harm_proof', 'remediation', 'screenshots',
    ],
    fieldHints: {
      project: '从「我的项目」进入对应项目提交；项目 / 任务编号已由工单带出，勿选错项目（V3.1 为项目漏洞提交页）',
      title: '「漏洞标题」点明站点与漏洞类型，例如「testasp.vulnweb.com 站 showforum.asp 请求存在 SQL 注入漏洞」',
      vendor: '「厂商信息」按风鸟 / 爱企查核对厂商全称后填写，勿写简称',
      vuln_type: '「漏洞类型」按平台分类下拉选择（WEB / 组件等），别自造名字；通用型漏洞走 CNVD/CNNVD 编号',
      severity: '「漏洞等级」下拉：严重 / 高危 / 中危 / 低危；内部等级已给出平台映射值',
      summary: '「漏洞简述」写概述与危害（类型、位置、影响），不要只贴数据包',
      vuln_url: '「漏洞 URL/位置」以 http(s):// 开头填完整 URL，例如 https://www.vulbox.com/fuck.php?id=1',
      param: '「影响参数」只填参数名（如 id），不是整个 URL 或完整 Payload',
      raw_request: '「漏洞原始请求包」贴完整 HTTP 请求（Host / User-Agent / Cookie 等，凭据脱敏），不要只写文字描述',
      payload: '「漏洞 Payload」贴触发载荷，例如 ">alert(\'payload poc for xss.\')；PoC 必须脱敏',
      repro_steps: '「复现步骤」按编号写完整过程（含前置状态 / 测试账号 / 会话），确保厂商照做能复现；V3.1 要求分步骤图文',
      harm_proof: '「漏洞危害证明」贴响应包截图 / 数据外带日志 / 命令输出；无利用截图、无详细过程的报告会被忽略',
      remediation: '「修复建议」含修复思路 / 代码样式 / 伪代码，对开发有实用性',
      screenshots: '「分步骤图文截图」每一步一张，含完整 URL 可见的地址栏，按复现顺序排列',
    },
    optionalFields: [
      { key: 'supplement', label: '补充说明（非必填）', hint: '官方 V3.1：补充漏洞详细信息，填写详细可加分；建议补环境、版本、测试时间、脏数据清理说明' },
      { key: 'recording', label: '录屏', hint: '高危及以上强烈建议，30s–2min；无利用截图 / 无详细过程的报告会被忽略' },
      { key: 'component', label: '利用组件', hint: '如使用 Burp Suite / fiddler 等组件，提供下载链接或经附件上传' },
    ],
    manualAttachments: [
      '每一步复现的图文截图（分步骤，含完整 URL 地址栏）',
      '漏洞危害证明截图 / 响应包截图',
      '录屏（高危及以上强烈建议）',
    ],
    sources: [
      { title: '漏洞盒子 V3.1 主要更新 · 提交漏洞新增必填：URL/位置、影响参数、原始请求包、Payload、复现步骤', url: 'https://www.vulbox.com/news/detail-13' },
      { title: '漏洞盒子 FAQ · 优秀的报告标准（标题、基本信息、简述、复现过程、危害证明、修复建议）', url: 'https://www.vulbox.com/faq?id=97' },
    ],
    officialTemplate: true,
    notes: [
      '标题须点明站点与漏洞类型，例如「testasp.vulnweb.com 站 showforum.asp 请求存在 SQL 注入漏洞」。',
      'V3.1 起 URL/位置、影响参数、原始请求包、Payload、复现步骤均为必填。',
      '复现过程要求分步骤图文描述，无利用截图 / 无详细过程的报告会被忽略。',
      '提交页表单按序（V3.1）：项目 → 漏洞标题 → 基本信息（类型 / 等级 / 厂商）→ 漏洞简述 → 漏洞 URL/位置 → 影响参数 → 漏洞原始请求包 → 漏洞 Payload → 复现步骤 → 漏洞危害证明 → 修复建议 → 补充说明（非必填，填详细可加分）→ 附件（分步骤截图 / 录屏）。',
      '复现 PoC 必须脱敏；漏洞类型按平台分类下拉选择，通用型漏洞走 CNVD/CNNVD 编号。',
      'form-guide.md 已逐项写明每项怎么填；「选填 / 页面操作项」列出补充说明、录屏、利用组件等加分项。',
    ],
  },

  huoxian: {
    code: 'huoxian',
    name: '火线 SRC',
    templateId: 'TPL-011',
    submitUrl: (t) => t.url || `https://www.huoxian.cn/project/detail?pid=${numericId(t.externalId)}`,
    submitUrlNote: '项目详情页（范围与提交入口在签署保密协议后可见）',
    fallbackSubmitUrl: 'https://www.huoxian.cn/',
    title: (f, t, a) => `[${vendorOf(t)}] ${hostOf(a?.address ?? t.target)}${f.location && f.location !== '/' ? ' ' + f.location : ''} 存在${f.vulnType}漏洞`,
    severity: { 紧急: '严重', 高危: '高危', 中危: '中危', 低危: '低危' },
    sections: [
      '漏洞标题', '项目归属（项目 ID / 项目页）', '资产归属与厂商信息',
      '漏洞类型与危害等级', '漏洞 URL 与影响参数', '前置条件 / 利用条件',
      '漏洞简述（原理与影响）', '复现步骤（分步骤）',
      '漏洞证明（原始请求与响应、Payload）', '危害描述', '修复建议',
      '附件清单', '提交前核对',
    ],
    required: [
      'project', 'project_url', 'authorization', 'vendor', 'vuln_type', 'severity',
      'summary', 'vuln_url', 'param', 'prerequisites', 'repro_steps', 'raw_request',
      'payload', 'harm_proof', 'impact', 'remediation', 'screenshots',
    ],
    fieldHints: {
      project: '「项目 ID」必填：火线为项目制，报告必须能追溯到具体 pid，不可只写站名',
      project_url: '「项目页」填项目详情 URL（签署保密协议后可见），作为项目归属凭据',
      authorization: '「资产与授权范围」写清资产、授权来源项目 / 编号、范围与授权工单；审核第一眼核授权，范围外资产不受理',
      vendor: '「厂商信息」按项目方工商全称填写',
      vuln_type: '「漏洞类型」按平台分类下拉选择，别自造名字；以项目页当期分类为准',
      severity: '「漏洞等级」下拉：严重 / 高危 / 中危 / 低危；内部等级已给出映射值',
      summary: '「漏洞简述」写原理与影响，客观不夸大',
      vuln_url: '「漏洞 URL 与影响参数」以 http(s):// 开头填完整 URL，并写明影响参数名',
      param: '「影响参数」填参数名，与证据链命中点一致',
      prerequisites: '「前置条件 / 利用条件」写清是否需要登录、用哪个测试账号、会话如何保持（最易漏项）',
      repro_steps: '「复现步骤」编号写，含前置状态 → 操作与参数 → 预期结果，确保审核照做能复现',
      raw_request: '「漏洞证明」贴完整原始请求与响应（脱敏），并标出关键行，不要只贴数据包',
      payload: '「Payload」贴检测载荷与判定条件，PoC 必须脱敏',
      harm_proof: '「危害证明」写具体可读字段 / 可执行操作，并附响应包截图或录屏；无危害证明的报告会被挂「待补充」',
      impact: '「影响范围」用数量级写（多少用户 / 哪类数据 / 是否可批量），避免「大量」「部分」等模糊词',
      remediation: '「修复方案」给一条可落地的防御（如服务端逐条鉴权 / 接口频率限制），也可补修复思路与伪代码',
      screenshots: '「证据附件」截图须含完整 URL 地址栏，按复现顺序编号，每张对应某一步；请求响应报文脱敏',
    },
    optionalFields: [
      { key: 'project_select', label: '项目选择', hint: '从项目详情页进入提交；范围与提交入口在签署保密协议后可见' },
      { key: 'agreement', label: '保密协议 / 项目规则', hint: '以项目页当期规则为准；未签协议时范围不可见' },
      { key: 'vendor_contact', label: '厂商联系方式', hint: '如平台提供则选填，可留空' },
      { key: 'anonymous', label: '匿名提交', hint: '如平台提供，由本人决定' },
    ],
    manualAttachments: [
      '漏洞复现截图 / 响应包截图（含完整 URL 地址栏，按步骤编号）',
      '危害证明截图或录屏',
      '证据附件（请求响应报文，脱敏后按步骤对应）',
    ],
    sources: [
      { title: '火线项目详情页（项目 ID 关联，测试范围与提交入口需签署协议后可见）', url: 'https://www.huoxian.cn/project/detail?pid=489' },
    ],
    officialTemplate: false,
    notes: [
      '未查到火线官方明文公布的提交模板，本规范按「项目制 SRC 通用结构 + 项目 ID 归属」生成；officialTemplate=false，提交前请在项目详情页核对当期必填字段。',
      '提交前请在项目详情页核对当期必填字段；范围以签署保密协议后平台展示的内容为准。',
      '火线为项目制，报告必须能追溯到具体 pid，不可只写站名。',
      '必填项按序（项目制通用结构）：项目 ID / 项目页 → 资产与授权范围 → 厂商信息 → 漏洞类型 / 等级 → 漏洞简述 → URL 与影响参数 → 前置条件 → 复现步骤 → 原始请求 / Payload → 危害证明 → 影响范围 → 修复方案 → 证据附件。',
      '报告七要素：标题、资产与授权范围、漏洞类型、复现步骤、危害证明、影响范围、修复建议；审核第一眼核授权，范围外资产不受理。',
      '危害证明与影响范围写具体（能读到什么、影响多少用户 / 哪类数据），避免「危害较大」这类模糊表述；截图须含完整 URL。',
      'form-guide.md 已逐项写明每项怎么填；无官方明文模板的部分均标注「以项目页当期要求为准」，不猜测平台下拉枚举。',
    ],
  },
};

export function specForPlatform(code: string | undefined): PlatformReportSpec | null {
  if (!code) return null;
  return PLATFORM_REPORT_SPECS[code as PlatformCode] ?? null;
}
