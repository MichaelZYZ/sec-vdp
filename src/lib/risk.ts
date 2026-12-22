import type { Asset, Exposure, Importance, Weights } from '../types';

export const DEFAULT_WEIGHTS: Weights = {
  cvss: 0.45,
  exposure: 0.20,
  importance: 0.15,
  threat: 0.10,
  reachability: 0.10,
};

export const exposureFactor = (e: Exposure | string): number =>
  e === '互联网' ? 1.0 : e === '内网' ? 0.6 : 0.3;

export const importanceFactor = (i: Importance | string): number =>
  i === '核心' ? 1.0 : i === '重要' ? 0.75 : i === '一般' ? 0.45 : 0.2;

// T：KEV 或公开利用 1.0；EPSS > 0.1 为 0.7；其余 0.4
export const threatFactor = (opts: { kev?: boolean; publicExploit?: boolean; epss?: number }): number => {
  if (opts.kev || opts.publicExploit) return 1.0;
  if ((opts.epss ?? 0) > 0.1) return 0.7;
  return 0.4;
};

// K：实际验证可利用 1.0；仅版本匹配 0.6
export const reachabilityFactor = (verified: boolean): number => (verified ? 1.0 : 0.6);

export interface ScoreInput {
  cvss: number;
  exposure: number;
  importance: number;
  threat: number;
  reachability: number;
}

export function calculateRisk(input: ScoreInput, w: Weights = DEFAULT_WEIGHTS): number {
  const raw = w.cvss * (input.cvss / 10) + w.exposure * input.exposure +
    w.importance * input.importance + w.threat * input.threat + w.reachability * input.reachability;
  return Math.round(10 * raw * 100) / 100;
}

export function riskLevel(score: number): '紧急' | '高危' | '中危' | '低危' {
  if (score >= 8.5) return '紧急';
  if (score >= 7.0) return '高危';
  if (score >= 4.0) return '中危';
  return '低危';
}

export const SLA_DAYS: Record<string, number> = { 紧急: 2, 高危: 7, 中危: 30, 低危: 90 };

export function dueDate(from: string, level: string): string {
  const d = new Date(from);
  d.setDate(d.getDate() + (SLA_DAYS[level] ?? 30));
  return d.toISOString();
}

export function scoreForAsset(
  asset: Asset,
  cvss: number,
  threatOpts: { kev?: boolean; publicExploit?: boolean; epss?: number },
  verified: boolean,
  w: Weights,
) {
  const factors = {
    cvss,
    exposure: exposureFactor(asset.exposure),
    importance: importanceFactor(asset.importance),
    threat: threatFactor(threatOpts),
    reachability: reachabilityFactor(verified),
  };
  const score = calculateRisk(factors, w);
  return { factors, score, level: riskLevel(score) };
}

// 去重指纹：资产 + 漏洞类型 + 位置 + 参数（演示使用稳定哈希）
export function fingerprint(assetId: string, type: string, location: string, param: string): string {
  const s = `${assetId}|${type}|${location}|${param}`;
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0').repeat(8).slice(0, 64);
}
