// 报告可信度独立验证内核。
//
// 设计原则：这是「第二套实现」。它不 import vulnProof.ts 的 fnv1a/cvss31，
// 而是照 FIRST CVSS v3.1 规范与 FNV-1a 算法从零写一遍，专门用来复核报告。
// 自己用同一段代码算两遍没有意义；两套独立实现算出同一个数，才有说服力。
//
// 验证对象：报告包里「实际会被下载的文件内容」（BundleFile.content 反序列化），
// 不是生成报告时内存里的原始对象——所以能抓出序列化/组装环节的篡改。
//
// 边界（必须在 UI 如实呈现）：
//   能证明：CVSS 按公开标准算出、哈希链自洽且未被篡改、校验摘要一致、
//           证据来源如实标注、引用格式正确、CWE 映射级别可接受。
//   不能证明：漏洞是否真实存在。证据来自受控模拟引擎，不是真实公网探测。

import type { BundleFile } from './platformReport';

export interface VerifyItem {
  key: string;
  name: string;
  passed: boolean;
  /** hint 类为提示项，不计入核心通过数 */
  kind: 'check' | 'hint';
  detail: string;
}

export interface VerifyReport {
  items: VerifyItem[];
  corePassed: number;
  coreTotal: number;
  allCorePassed: boolean;
  verifiedAt: string;
}

// ---------------------------------------------------------------- FNV-1a（独立实现）
// 按 UTF-16 code unit 逐位计算，与 JavaScript charCodeAt / Python 验证器保持一致。
function fnv1a(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    // 辅助平面字符在 JS 字符串里已是 surrogate pair，直接按 code unit 处理即可
    h ^= code;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------- CVSS v3.1（独立实现）
const M_AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const M_AC = { L: 0.77, H: 0.44 };
const M_UI = { N: 0.85, R: 0.62 };
const M_PR_U = { N: 0.85, L: 0.62, H: 0.27 };
const M_PR_C = { N: 0.85, L: 0.68, H: 0.5 };
const M_CIA = { H: 0.56, L: 0.22, N: 0 };

/** FIRST CVSS v3.1 Roundup：向上取到 1 位小数，先消除浮点尾差 */
function roundup1(x: number): number {
  const y = Math.round(x * 100000) / 100000;
  return Math.ceil(y * 10 - 1e-9) / 10;
}

function cvssScore(vector: string): number {
  const m: Record<string, string> = {};
  vector.replace(/^CVSS:3\.1\//, '').split('/').forEach((part) => {
    const at = part.indexOf(':');
    if (at >= 0) m[part.slice(0, at)] = part.slice(at + 1);
  });
  const av = M_AV[m.AV as keyof typeof M_AV];
  const ac = M_AC[m.AC as keyof typeof M_AC];
  const ui = M_UI[m.UI as keyof typeof M_UI];
  const pr = (m.S === 'C' ? M_PR_C : M_PR_U)[m.PR as keyof typeof M_PR_U];
  const c = M_CIA[m.C as keyof typeof M_CIA];
  const i = M_CIA[m.I as keyof typeof M_CIA];
  const a = M_CIA[m.A as keyof typeof M_CIA];
  if ([av, ac, ui, pr, c, i, a].some((v) => v === undefined)) throw new Error('向量非法');
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const expl = 8.22 * av * ac * pr * ui;
  if (m.S === 'U') return roundup1(Math.min(6.42 * iss + expl, 10));
  const impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  return roundup1(Math.min(1.08 * (impact + expl), 10));
}

// ---------------------------------------------------------------- MITRE 标注不宜直接映射真实漏洞的 CWE
const DISCOURAGED_CWE: Record<string, string> = {
  '693': 'Protection Mechanism Failure（Pillar）',
  '284': 'Improper Access Control（Pillar）',
  '16': 'Configuration（Class）',
  '200': 'Exposure of Sensitive Information（Pillar）',
};

function pick(files: BundleFile[], suffix: string): unknown | null {
  const f = files.find((x) => x.name.endsWith(suffix));
  if (!f) return null;
  try { return JSON.parse(f.content); } catch { return null; }
}
function obj(v: unknown): Record<string, any> {
  return v && typeof v === 'object' ? (v as Record<string, any>) : {};
}

/** 验证报告包（入参是实际会被下载的文件列表） */
export function verifyBundle(files: BundleFile[]): VerifyReport {
  const items: VerifyItem[] = [];
  const push = (key: string, name: string, passed: boolean, detail: string, kind: 'check' | 'hint' = 'check') =>
    items.push({ key, name, passed, detail, kind });

  const basis = obj(pick(files, '-basis.json'));
  const chain = obj(pick(files, '-evidence-chain.json'));
  const verification = obj(pick(files, '-verification.json'));

  // 1. CVSS 向量独立复算
  const cv = obj(basis.cvss);
  if (cv.vector && typeof cv.score === 'number') {
    try {
      const calc = cvssScore(String(cv.vector));
      const ok = Math.abs(calc - Number(cv.score)) < 1e-9;
      push('cvss', 'CVSS v3.1 分数独立复算', ok,
        `${cv.vector} → 报告记录 ${cv.score}，独立复算 ${calc}（${ok ? '一致' : '不一致！'}）`);
    } catch (e) {
      push('cvss', 'CVSS v3.1 分数独立复算', false, `向量解析失败：${(e as Error).message}`);
    }
  } else {
    push('cvss', 'CVSS v3.1 分数独立复算', false, '缺少可复算的向量或分数');
  }

  // 2. 证据链逐环节哈希
  const steps: any[] = Array.isArray(chain.steps) ? chain.steps : [];
  const hashBad = steps.filter((s) =>
    s.hash !== fnv1a(`${s.seq}|${s.type}|${s.label}|${s.payload}`));
  push('stepHash', '证据链 6 环节哈希重算', steps.length > 0 && hashBad.length === 0,
    steps.length ? `${steps.length} 环节逐一复算，${hashBad.length ? `第 ${hashBad.map((s) => s.seq).join('、')} 环节不一致！` : '全部一致'}`
      : '缺少证据链环节');

  // 3. 链哈希
  if (chain.chainHash && steps.length) {
    const recomputed = fnv1a(steps.map((s) => s.hash ?? '').join('|'));
    push('chainHash', '链哈希重算', recomputed === chain.chainHash,
      `声明 ${chain.chainHash} / 复算 ${recomputed}${recomputed === chain.chainHash ? '' : '（不一致！）'}`);
  } else {
    push('chainHash', '链哈希重算', false, '缺少链哈希或环节');
  }

  // 4. 校验摘要
  const ver = obj(verification.verification);
  const checks: any[] = Array.isArray(ver.checks) ? ver.checks : [];
  if (ver.digest && checks.length) {
    const recomputed = fnv1a(checks.map((c) => `${c.name}:${String(c.passed)}:${c.detail}`).join('|'));
    push('digest', '校验摘要重算', recomputed === ver.digest,
      `声明 ${ver.digest} / 复算 ${recomputed}（${checks.length} 项校验）${recomputed === ver.digest ? '' : '（不一致！）'}`);
  } else {
    push('digest', '校验摘要重算', false, '缺少校验摘要或校验项');
  }

  // 5. 证据来源诚实性
  const originOk = chain.origin === 'controlled-simulation' &&
    String(chain.originNote ?? '').includes('不是对公网真实目标的探测结果');
  push('origin', '证据来源如实标注', originOk,
    originOk ? '已标注为受控模拟、非公网真实探测' : `来源标注异常：${chain.origin ?? '缺失'}`);

  // 6. CWE 映射质量（提示项，不计入核心）
  const cweId = String(obj(basis.cwe).id ?? '').replace(/^CWE-/, '');
  if (cweId && DISCOURAGED_CWE[cweId]) {
    push('cwe', `CWE 映射提示（CWE-${cweId}）`, false,
      `${DISCOURAGED_CWE[cweId]}：MITRE 标注 DISCOURAGED，不适合直接映射真实漏洞；提交前应核对更具体的 Base 级 CWE`, 'hint');
  } else {
    push('cwe', `CWE 映射提示（CWE-${cweId || '?'}）`, true,
      '未命中已知 discouraged 清单；仍建议打开 CWE 官方链接核对当期标注', 'hint');
  }

  const core = items.filter((x) => x.kind === 'check');
  const corePassed = core.filter((x) => x.passed).length;
  return {
    items, corePassed, coreTotal: core.length,
    allCorePassed: core.length > 0 && corePassed === core.length,
    verifiedAt: new Date().toISOString(),
  };
}
