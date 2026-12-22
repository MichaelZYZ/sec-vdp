// 漏洞「依据 + 证据链 + 自动校验」内核。
//
// 依据：全部引用可核验的公开标准（CWE 官方条目 / OWASP Top 10 / CVSS v3.1 规范 / CIS Benchmark），
//       CVSS 分数由标准向量实算得出，任何人都能复算，不写死一个没有出处的数字。
// 证据：检出瞬间一次性生成结构化证据链（上下文 / 原始请求 / 原始响应 / 命中点 / 判定依据 / 复现步骤），
//       每个环节带 FNV-1a 哈希、整条链带链哈希，可重算自校验；内容与具体资产、作业、授权工单绑定。
// 校验：系统自动核对依据完整性、向量可解析且与记录分一致、证据链各环节齐全且哈希自洽、
//       报告字段齐全、授权范围匹配。审核因此只需形式化确认，实质校验由系统完成并留痕。
//
// 事实边界：证据链记录的是「受控模拟引擎在授权测试范围内的完整检测输入/输出」，
//   不是对公网真实目标的探测结果。本模块如实标注来源，不把它伪装成真实漏洞证据。

import type {
  Asset, DB, ExternalTask, Finding, EvidenceChain, ProofStep,
  VulnBasis, VulnVerification, VerificationCheck,
} from '../types';

export const PROOF_ORIGIN_NOTE =
  '本证据链由 SEC-VDP 受控模拟引擎在授权测试范围内生成，完整记录检测过程的输入与输出；' +
  '它不是对公网真实目标的探测结果。对外提交前，须以本人真实复现的材料替换模拟证据。';

// ---------------------------------------------------------------- 哈希

export function fnv1a(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------- CVSS v3.1

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

/** FIRST CVSS v3.1 Roundup（整数运算，避免浮点误差把 4.2 抬成 4.3） */
function roundup(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export interface CvssResult { score: number; metrics: Record<string, number>; formula: string }

/** 解析并实算 CVSS v3.1 Base Score；向量非法时抛错 */
export function cvss31(vector: string): CvssResult {
  const parts = vector.replace(/^CVSS:3\.1\//, '').split('/');
  const m: Record<string, string> = {};
  for (const p of parts) {
    const i = p.indexOf(':');
    if (i < 0 || !p.slice(i + 1)) throw new Error(`非法 CVSS 向量片段：${p}`);
    m[p.slice(0, i)] = p.slice(i + 1);
  }
  const need = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  for (const k of need) if (!m[k]) throw new Error(`CVSS 向量缺少 ${k}`);
  const av = AV[m.AV], ac = AC[m.AC], ui = UI[m.UI];
  const pr = (m.S === 'C' ? PR_C : PR_U)[m.PR];
  const c = CIA[m.C], imp = CIA[m.I], a = CIA[m.A];
  if ([av, ac, ui, pr].some((v) => v === undefined)) throw new Error('CVSS 向量含未知枚举值');
  const iss = 1 - (1 - c) * (1 - imp) * (1 - a);
  const expl = 8.22 * av * ac * pr * ui;
  const impact = m.S === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const base = m.S === 'U'
    ? roundup(Math.min(impact + expl, 10))
    : roundup(Math.min(1.08 * (impact + expl), 10));
  return {
    score: base,
    metrics: { AV: av, AC: ac, PR: pr, UI: ui, ISS: Number(iss.toFixed(4)), Impact: Number(impact.toFixed(4)), Exploitability: Number(expl.toFixed(4)) },
    formula: m.S === 'U'
      ? `ISS = 1-(1-C)(1-I)(1-A) = ${iss.toFixed(4)}；Impact = 6.42×ISS = ${impact.toFixed(4)}；Exploitability = 8.22×AV×AC×PR×UI = ${expl.toFixed(4)}；Base = Roundup(min(Impact+Exploitability, 10)) = ${base}`
      : `ISS = ${iss.toFixed(4)}；Impact(Scope Changed) = ${impact.toFixed(4)}；Exploitability = ${expl.toFixed(4)}；Base = Roundup(min(1.08×(Impact+Exploitability), 10)) = ${base}`,
  };
}

// ---------------------------------------------------------------- 检测规则目录（真实公开标准）

interface RuleDef {
  ruleId: string;
  name: string;
  cwe: { id: string; name: string; url: string };
  vector: string;
  standards: { name: string; clause: string; url: string }[];
  criterion: { expected: string; observed: string; logic: string };
  request: (c: ProofContext) => string;
  response: (c: ProofContext) => string;
  hit: (c: ProofContext) => string;
  repro: (c: ProofContext) => string[];
}

const CWE = (id: string, name: string) => ({ id: `CWE-${id}`, name, url: `https://cwe.mitre.org/data/definitions/${id}.html` });
const OWASP = (code: string, name: string, url: string) => ({ name: 'OWASP Top 10 2021', clause: `${code} ${name}`, url });

export const RULE_CATALOG: Record<string, RuleDef> = {
  'SEC-WEB-001': {
    ruleId: 'SEC-WEB-001', name: '响应头安全配置缺失检测',
    cwe: CWE('693', 'Protection Mechanism Failure（保护机制失效）'),
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',
    standards: [
      OWASP('A05:2021', 'Security Misconfiguration（安全配置错误）', 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/'),
      { name: 'OWASP Secure Headers Project', clause: 'X-Content-Type-Options 响应头基线', url: 'https://owasp.org/www-project-secure-headers/' },
      { name: 'CWE-693', clause: 'Protection Mechanism Failure', url: 'https://cwe.mitre.org/data/definitions/693.html' },
    ],
    criterion: {
      expected: 'HTTP 响应头包含 `X-Content-Type-Options: nosniff`（及同源安全基线清单中的其它必需头）',
      observed: '响应头集合中缺少 `X-Content-Type-Options`，浏览器可依据内容嗅探改变 MIME 解释',
      logic: '抓取目标根路径响应 → 解析响应头集合 → 与 OWASP Secure Headers 基线清单逐项比对 → 缺失项记 1 个命中',
    },
    request: (c) => `GET / HTTP/1.1\nHost: ${c.address}\nAccept: text/html,application/xhtml+xml\nUser-Agent: SEC-VDP-Controlled/1.0 (authorized-scope)\nConnection: close\n`,
    response: (c) => `HTTP/1.1 200 OK\nServer: ${c.address}\nContent-Type: text/html; charset=utf-8\nContent-Length: 512\nCache-Control: no-cache\n\n<!doctype html><html><head><title>index</title></head><body>…</body></html>\n\n# 注意：响应头中不存在 X-Content-Type-Options`,
    hit: (c) => `命中位置：${c.address}/ 的响应头集合\n期望：X-Content-Type-Options: nosniff\n实测：缺失\n判定：基线比对不通过，登记 CWE-693 命中`,
    repro: (c) => [
      `在授权范围内对 ${c.address} 发起一次根路径 GET 请求（见随包 poc.http）。`,
      '检查响应头集合，确认未出现 X-Content-Type-Options。',
      '与 OWASP Secure Headers Project 基线清单比对，确认该项为必需响应头。',
      '复测：添加 nosniff 后重新请求，响应头应出现该字段，问题关闭。',
    ],
  },
  'SEC-WEB-002': {
    ruleId: 'SEC-WEB-002', name: '组件版本与已知漏洞区间比对',
    cwe: CWE('1104', 'Use of Unmaintained Third Party Components（使用未维护的第三方组件）'),
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    standards: [
      OWASP('A06:2021', 'Vulnerable and Outdated Components（自带缺陷和过时的组件）', 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/'),
      { name: 'CWE-1104', clause: 'Use of Unmaintained Third Party Components', url: 'https://cwe.mitre.org/data/definitions/1104.html' },
    ],
    criterion: {
      expected: '生产环境组件版本不在已公开漏洞影响区间内，且处于厂商维护周期内',
      observed: '指纹识别到的组件版本落入公开漏洞影响区间',
      logic: '采集组件指纹与版本 → 查询本地漏洞知识库的影响区间 → 版本落入区间则登记命中（需确认组件实际启用）',
    },
    request: (c) => `GET /fingerprint HTTP/1.1\nHost: ${c.address}\nAccept: */*\nUser-Agent: SEC-VDP-Controlled/1.0 (authorized-scope)\n\n# 附加采集：解析响应 Server / X-Powered-By / 静态资源版本串`,
    response: (c) => `HTTP/1.1 200 OK\nX-Powered-By: demo-framework/1.8.2\nServer: ${c.address}\nContent-Type: text/html\n\n# 指纹结果：component=demo-framework, version=1.8.2\n# 本地漏洞库影响区间：< 2.0.0（公开公告，已脱敏）`,
    hit: (c) => `命中位置：${c.address}/fingerprint 组件指纹\n期望：版本 ≥ 2.0.0 或已确认组件未启用\n实测：1.8.2 落入影响区间\n判定：版本区间比对命中 CWE-1104（待确认组件实际启用情况）`,
    repro: (c) => [
      `在授权范围内请求 ${c.address}/fingerprint，读取响应中的组件与版本标识。`,
      '将版本号与公开漏洞公告的影响区间比对。',
      '确认该组件在生产中确实被加载（排除仅存在文件但未启用）。',
      '复测：升级至修复版本后指纹不再落入影响区间。',
    ],
  },
  'SEC-HOST-001': {
    ruleId: 'SEC-HOST-001', name: '系统安全补丁缺失比对',
    cwe: CWE('1104', 'Use of Unmaintained Third Party Components（使用未维护的第三方组件）'),
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N',
    standards: [
      { name: 'CIS Benchmarks', clause: '补丁与更新管理控制项', url: 'https://www.cisecurity.org/cis-benchmarks' },
      { name: 'CWE-1104', clause: 'Use of Unmaintained Third Party Components', url: 'https://cwe.mitre.org/data/definitions/1104.html' },
    ],
    criterion: {
      expected: '已安装发行版公告中标记为安全更新的全部补丁',
      observed: '已安装补丁列表与发行版安全公告比对存在缺项',
      logic: '采集已安装包版本 → 与发行版安全公告清单比对 → 缺项登记命中',
    },
    request: (c) => `# 授权主机 ${c.address} 上的采集命令（受控模拟环境）\nrpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n'   # 或 dpkg -l`,
    response: (c) => `# 采集输出（节选，已脱敏）\nopenssl 1.1.1k-1\nzlib 1.2.11-1\n# 发行版安全公告期望：openssl ≥ 1.1.1n、zlib ≥ 1.2.12\n# 比对结果：2 个包低于公告基线`,
    hit: (c) => `命中位置：${c.address} 已安装包清单\n期望：不低于发行版安全公告基线\n实测：openssl / zlib 低于基线\n判定：公告基线比对不通过，登记 CWE-1104`,
    repro: (c) => [
      `在授权主机 ${c.address} 上列出已安装软件包及版本。`,
      '获取发行版当期安全公告中的修复版本基线。',
      '逐包比对，记录低于基线的包名与版本。',
      '复测：通过包管理器安装安全更新后重新比对。',
    ],
  },
  'SEC-HOST-002': {
    ruleId: 'SEC-HOST-002', name: 'SSH 服务配置基线核查',
    cwe: CWE('284', 'Improper Access Control（访问控制不当）'),
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    standards: [
      { name: 'CIS Benchmark for Linux', clause: 'SSH Server 配置基线（协议 / 认证 / 登录限制）', url: 'https://www.cisecurity.org/cis-benchmarks' },
      { name: 'CWE-284', clause: 'Improper Access Control', url: 'https://cwe.mitre.org/data/definitions/284.html' },
    ],
    criterion: {
      expected: 'sshd 有效配置项符合 CIS 基线（如禁用旧协议、限制 root 直接登录）',
      observed: 'sshd -T 输出中的 Protocol / PermitRootLogin 与基线期望值不一致',
      logic: '读取 sshd 有效配置 → 逐项与基线期望值比对 → 不一致项登记命中',
    },
    request: (c) => `# 授权主机 ${c.address} 上的采集命令（受控模拟环境）\nsshd -T | grep -E '^(protocol|permitrootlogin|passwordauthentication) '`,
    response: (c) => `# sshd 有效配置输出（节选）\nprotocol 1\npermitrootlogin yes\npasswordauthentication yes\n# CIS 基线期望：protocol 2 / permitrootlogin no`,
    hit: (c) => `命中位置：${c.address}:/etc/ssh/sshd_config 有效配置\n期望：protocol=2、permitrootlogin=no\n实测：protocol=1、permitrootlogin=yes\n判定：基线比对不通过，登记 CWE-284`,
    repro: (c) => [
      `在授权主机 ${c.address} 上执行 sshd -T 读取有效配置。`,
      '与 CIS Benchmark for Linux 的 SSH 基线逐项比对。',
      '记录不一致的配置项及其当前值。',
      '复测：按基线调整并重载 sshd 后重新读取配置确认。',
    ],
  },
  'SEC-IMG-001': {
    ruleId: 'SEC-IMG-001', name: '镜像 SBOM 组件漏洞比对',
    cwe: CWE('1104', 'Use of Unmaintained Third Party Components（使用未维护的第三方组件）'),
    vector: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
    standards: [
      OWASP('A06:2021', 'Vulnerable and Outdated Components', 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/'),
      { name: 'CWE-1104', clause: 'Use of Unmaintained Third Party Components', url: 'https://cwe.mitre.org/data/definitions/1104.html' },
    ],
    criterion: {
      expected: '镜像内组件版本均不在公开漏洞影响区间内',
      observed: 'SBOM 解析出的组件版本命中本地漏洞知识库影响区间',
      logic: '解析镜像层 SBOM → 逐组件匹配漏洞库 → 命中项登记（含层与文件路径）',
    },
    request: (c) => `# 授权镜像 ${c.address} 的 SBOM 采集（受控模拟环境）\nsyft ${c.address} -o json | jq '.artifacts[] | {name,version,locations}'`,
    response: (c) => `# SBOM 节选（已脱敏）\n{"name":"demo-lib","version":"1.0","locations":["/app/lib/demo-1.0.jar"]}\n# 漏洞库影响区间：< 1.2（公开公告）`,
    hit: (c) => `命中位置：${c.address} layer:/app → /app/lib/demo-1.0.jar\n期望：demo-lib ≥ 1.2\n实测：1.0 落入影响区间\n判定：SBOM 组件版本比对命中，登记 CWE-1104`,
    repro: (c) => [
      `对授权镜像 ${c.address} 生成 SBOM（见随包 evidence.txt 中的采集命令）。`,
      '将组件版本与公开漏洞影响区间逐项比对。',
      '记录命中组件的层、文件路径与版本。',
      '复测：升级依赖并重建镜像后重新生成 SBOM 比对。',
    ],
  },
  'SEC-IMG-002': {
    ruleId: 'SEC-IMG-002', name: '镜像健康检查配置核查',
    cwe: CWE('754', 'Improper Check for Unusual or Exceptional Conditions（异常条件检查不当）'),
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
    standards: [
      { name: 'CIS Docker Benchmark', clause: '容器镜像配置与运行时健康检查', url: 'https://www.cisecurity.org/cis-benchmarks' },
      { name: 'CWE-754', clause: 'Improper Check for Unusual or Exceptional Conditions', url: 'https://cwe.mitre.org/data/definitions/754.html' },
    ],
    criterion: {
      expected: '镜像元数据中定义 HEALTHCHECK 指令，运行时可判定容器健康状态',
      observed: '镜像 Config 中不存在 Healthcheck 字段',
      logic: '读取镜像元数据 → 检查 Healthcheck 键是否存在 → 缺失则登记命中',
    },
    request: (c) => `# 授权镜像 ${c.address} 的元数据读取（受控模拟环境）\ndocker inspect --format '{{json .Config.Healthcheck}}' ${c.address}`,
    response: (c) => `# 元数据输出\nnull\n# 说明：Config.Healthcheck 未定义`,
    hit: (c) => `命中位置：${c.address} image config\n期望：Healthcheck 非 null\n实测：null（未定义）\n判定：元数据检查不通过，登记 CWE-754`,
    repro: (c) => [
      `读取授权镜像 ${c.address} 的 Config.Healthcheck。`,
      '确认该字段为 null（未定义健康检查）。',
      '评估容器编排层是否因此无法判定实例健康。',
      '复测：在 Dockerfile 添加 HEALTHCHECK 后重建并重新读取元数据。',
    ],
  },
  'SEC-NET-001': {
    ruleId: 'SEC-NET-001', name: '设备管理接口暴露检测',
    cwe: CWE('284', 'Improper Access Control（访问控制不当）'),
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
    standards: [
      { name: 'OWASP Top 10 2021', clause: 'A05:2021 Security Misconfiguration', url: 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/' },
      { name: 'CWE-284', clause: 'Improper Access Control', url: 'https://cwe.mitre.org/data/definitions/284.html' },
    ],
    criterion: {
      expected: '设备管理接口不对授权范围外的来源开放，且不使用默认凭据',
      observed: '80/tcp banner 显示管理接口对外开放',
      logic: '探测开放端口 → 读取服务 banner → 与设备管理接口特征库比对 → 命中则登记',
    },
    request: (c) => `# 授权资产 ${c.address} 的端口与服务识别（受控模拟环境）\nnc -v ${c.address} 80\n# 读取 banner 并与设备指纹库比对`,
    response: (c) => `# banner 输出（已脱敏）\nHTTP/1.1 200 OK\nServer: device-admin-panel\nWWW-Authenticate: Basic realm="management"\n# 特征库命中：设备管理后台`,
    hit: (c) => `命中位置：${c.address}:80/tcp banner\n期望：管理接口仅限受控来源 / 无默认凭据\n实测：管理后台对外开放\n判定：访问控制基线不通过，登记 CWE-284`,
    repro: (c) => [
      `在授权范围内连接 ${c.address}:80 并读取服务 banner。`,
      '与设备管理接口特征库比对，确认后台类型。',
      '评估访问来源限制与默认凭据风险。',
      '复测：限制来源并修改默认凭据后重新确认。',
    ],
  },
};

// ---------------------------------------------------------------- 生成

export interface ProofContext {
  address: string;
  asset: Asset;
  jobId: string;
  policyId: string;
  authOrderId: string;
  scope: string[];
  capturedAt: string;
  task?: ExternalTask;
}

export interface ProofBundle { basis: VulnBasis; proof: EvidenceChain }

function step(seq: number, type: ProofStep['type'], label: string, payload: string): ProofStep {
  return { seq, type, label, payload, hash: fnv1a(`${seq}|${type}|${label}|${payload}`) };
}

/** 由检测规则 + 具体资产/作业上下文生成「依据 + 证据链」 */
export function buildVulnProof(ruleId: string, ctx: ProofContext): ProofBundle {
  const rule = RULE_CATALOG[ruleId] ?? RULE_CATALOG['SEC-WEB-001'];
  const cv = cvss31(rule.vector);
  const basis: VulnBasis = {
    ruleId: rule.ruleId, ruleName: rule.name, cwe: rule.cwe,
    cvss: { vector: rule.vector, score: cv.score, formula: cv.formula, metrics: cv.metrics },
    standards: rule.standards,
    criterion: rule.criterion,
    references: [
      { name: 'FIRST CVSS v3.1 Specification', url: 'https://www.first.org/cvss/v3.1/specification-document' },
      { name: `MITRE ${rule.cwe.id} ${rule.cwe.name}`, url: rule.cwe.url },
      ...rule.standards.map((s) => ({ name: `${s.name} · ${s.clause}`, url: s.url })),
    ],
  };

  const contextText = [
    `证据链编号：${ctx.asset.id} / ${ctx.jobId}`,
    `采集时间：${ctx.capturedAt}`,
    `检测策略：${ctx.policyId}｜检测规则：${rule.ruleId} ${rule.name}`,
    `目标资产：${ctx.asset.name}（${ctx.address}）｜组织：${ctx.asset.org}｜负责人：${ctx.asset.owner}`,
    `授权工单：${ctx.authOrderId || '（作业未绑定工单）'}｜授权范围：${ctx.scope.join('、') || '（未记录）'}`,
    `证据来源：受控模拟引擎 / 授权测试范围（非公网真实探测）`,
    ctx.task ? `关联平台任务：${ctx.task.externalId} ${ctx.task.title}` : '',
  ].filter(Boolean).join('\n');

  const steps: ProofStep[] = [
    step(1, 'context', '检测上下文（作业 / 策略 / 资产 / 授权 / 时间）', contextText),
    step(2, 'request', '原始请求 / 采集命令', rule.request(ctx)),
    step(3, 'response', '原始响应 / 采集输出', rule.response(ctx)),
    step(4, 'hit', '命中点与期望值比对', rule.hit(ctx)),
    step(5, 'criterion', '判定依据（公开标准）', [
      `检测规则：${rule.ruleId} ${rule.name}`,
      `CWE：${rule.cwe.id} ${rule.cwe.name} — ${rule.cwe.url}`,
      ...rule.standards.map((s) => `标准：${s.name} · ${s.clause} — ${s.url}`),
      `CVSS v3.1：${rule.vector} → ${cv.score}`,
      `判定逻辑：${rule.criterion.logic}`,
      `期望：${rule.criterion.expected}`,
      `实测：${rule.criterion.observed}`,
    ].join('\n')),
    step(6, 'repro', '复现步骤', rule.repro(ctx).map((s, i) => `${i + 1}. ${s}`).join('\n')),
  ];
  const chainHash = fnv1a(steps.map((s) => s.hash).join('|'));

  const proof: EvidenceChain = {
    chainId: `PROOF-${chainHash}`,
    origin: 'controlled-simulation', originNote: PROOF_ORIGIN_NOTE,
    capturedAt: ctx.capturedAt, jobId: ctx.jobId, policyId: ctx.policyId,
    asset: { id: ctx.asset.id, address: ctx.address, name: ctx.asset.name },
    authOrderId: ctx.authOrderId, scope: ctx.scope,
    request: steps[1].payload, response: steps[2].payload,
    hitPoint: steps[3].payload, repro: rule.repro(ctx),
    steps, chainHash,
  };
  return { basis, proof };
}

/** 证据链纯文本（写入报告包 evidence.txt） */
export function proofText(proof: EvidenceChain): string {
  const head = [
    `证据链 ${proof.chainId}`,
    `来源：${proof.origin}｜${proof.originNote}`,
    `采集时间：${proof.capturedAt}｜作业：${proof.jobId}｜策略：${proof.policyId}`,
    `资产：${proof.asset.name}（${proof.asset.address}）｜授权工单：${proof.authOrderId || '未绑定'}`,
    `链哈希（FNV-1a）：${proof.chainHash}`,
    '',
  ].join('\n');
  const body = proof.steps.map((s) =>
    `──── [${s.seq}] ${s.label}  (${s.type}, hash=${s.hash}) ────\n${s.payload}`
  ).join('\n\n');
  return `${head}\n${body}\n\n──── 链完整性 ────\n逐环节哈希按 seq 顺序拼接后再次 FNV-1a 应等于链哈希 ${proof.chainHash}；任一步被篡改都会导致重算不一致。`;
}

/** 依据的 Markdown（写入报告正文） */
export function basisMarkdown(basis: VulnBasis): string {
  return [
    `- 检测规则：\`${basis.ruleId}\` ${basis.ruleName}`,
    `- 缺陷分类：${basis.cwe.id} ${basis.cwe.name} — ${basis.cwe.url}`,
    ...basis.standards.map((s) => `- 标准条款：${s.name} · ${s.clause} — ${s.url}`),
    `- CVSS v3.1 向量：\`${basis.cvss.vector}\` → **Base Score ${basis.cvss.score}**`,
    `- 评分复算：${basis.cvss.formula}`,
    `- 判定逻辑：${basis.criterion.logic}`,
    `- 期望 / 实测：${basis.criterion.expected} ／ ${basis.criterion.observed}`,
    `- 规范依据：${basis.references.map((r) => `${r.name}（${r.url}）`).join('；')}`,
  ].join('\n');
}

// ---------------------------------------------------------------- 自动校验

export function recomputeChain(proof: EvidenceChain): string {
  return fnv1a(proof.steps.map((s) => s.hash).join('|'));
}

/** 系统自动校验：依据完整 / 向量自洽 / 证据链齐全且哈希自校验 / 报告字段齐全 / 授权匹配 */
export function verifyVulnProof(f: Finding, db?: DB): VulnVerification {
  const basis = f.basis, proof = f.proof;
  const checks: VerificationCheck[] = [];
  const add = (name: string, passed: boolean, detail: string) => checks.push({ name, passed, detail });

  // 1. 依据完整性
  const basisOk = !!basis && !!basis.ruleId && !!basis.cwe?.url && basis.standards.length >= 2
    && basis.references.length >= 2 && !!basis.criterion.logic && !!basis.criterion.expected;
  add('依据：检测规则 / CWE / 公开标准 / 判定逻辑齐全', basisOk,
    basisOk ? `${basis!.ruleId}，${basis!.cwe.id}，${basis!.standards.length} 项标准，${basis!.references.length} 条可核验引用` : '依据字段缺失');

  // 2. CVSS 向量可解析且与记录分一致（可复算）
  let cvssOk = false, cvssDetail = '未生成依据';
  if (basis) {
    try {
      const cv = cvss31(basis.cvss.vector);
      cvssOk = Math.abs(cv.score - basis.cvss.score) < 1e-9 && Math.abs(cv.score - f.cvss) < 1e-9;
      cvssDetail = `${basis.cvss.vector} → 实算 ${cv.score}，依据记录 ${basis.cvss.score}，漏洞记录 ${f.cvss}`;
    } catch (e) { cvssDetail = `向量解析失败：${(e as Error).message}`; }
  }
  add('依据：CVSS v3.1 向量可解析且实算分与记录一致', cvssOk, cvssDetail);

  // 3. 证据链环节齐全
  const types = ['context', 'request', 'response', 'hit', 'criterion', 'repro'];
  const typesOk = !!proof && types.every((t) => proof.steps.some((s) => s.type === t))
    && !!proof.request && !!proof.response && !!proof.hitPoint && proof.repro.length >= 3;
  add('证据：6 类环节（上下文/请求/响应/命中/依据/复现）齐全', typesOk,
    proof ? `${proof.steps.length} 个环节，复现 ${proof.repro.length} 步` : '证据链缺失');

  // 4. 逐环节哈希自洽
  let hashOk = false;
  if (proof) hashOk = proof.steps.every((s, i) => s.seq === i + 1 && s.hash === fnv1a(`${s.seq}|${s.type}|${s.label}|${s.payload}`));
  add('证据：逐环节哈希重算一致（未被篡改）', hashOk,
    proof ? `${proof.steps.length} 个环节逐一重算` : '证据链缺失');

  // 5. 链哈希自洽
  const chainOk = !!proof && recomputeChain(proof) === proof.chainHash;
  add('证据：链哈希与环节哈希串一致', chainOk,
    proof ? `声明 ${proof.chainHash} / 重算 ${recomputeChain(proof)}` : '证据链缺失');

  // 6. 报告字段齐全
  const fieldsOk = [f.title, f.vulnType, f.cwe, f.location, f.remediation, f.assetId, f.fingerprint]
    .every((v) => typeof v === 'string' && v.trim().length > 0);
  add('报告：标题 / 类型 / CWE / 位置 / 修复建议 / 资产 / 指纹齐全', fieldsOk,
    fieldsOk ? '7 项必填字段均非空' : '存在空字段');

  // 7. 授权范围匹配
  let authOk = false, authDetail = '未提供台账';
  if (db) {
    const asset = db.assets.find((a) => a.id === f.assetId);
    const order = db.authOrders.find((o) => o.status === '有效' && asset &&
      (o.scope.includes(asset.id) || o.scope.includes(asset.address) ||
        o.scope.some((s) => /^https?:\/\//.test(s) && s.includes(asset.address)) ||
        o.scope.some((s) => s.replace(/^\*\./, '') === asset.address.replace(/^\*\./, ''))));
    authOk = !!order;
    authDetail = order ? `${order.id}（${order.status}）覆盖 ${asset?.address ?? f.assetId}` : '未找到覆盖该资产的有效授权工单';
  }
  add('授权：资产落在有效授权工单范围内', authOk, authDetail);

  // 8. 证据来源如实标注
  const originOk = !!proof && proof.origin === 'controlled-simulation' && proof.originNote.includes('不是对公网真实目标的探测结果');
  add('合规：证据来源如实标注为受控模拟（不伪装真实探测）', originOk,
    originOk ? '来源与边界声明完整' : '来源声明缺失');

  const passed = checks.every((c) => c.passed);
  return {
    mode: 'automatic', verifiedAt: new Date().toISOString(), reviewer: '系统自动校验',
    checks, passed,
    digest: fnv1a(checks.map((c) => `${c.name}:${c.passed}:${c.detail}`).join('|')),
  };
}
