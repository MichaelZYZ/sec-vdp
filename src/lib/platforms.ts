import type { ExternalTask, PlatformConfig } from '../types';
import { resolveScope, scopeNote } from '../data/scopeMap';

// 仅保留已实测连通的真实公开只读接口，不再内置演示平台。
export const PLATFORM_PRESETS: Omit<PlatformConfig, 'id'>[] = [
  {
    name: '火线 SRC', code: 'huoxian', endpoint: 'POST /fireapi/fireapp/projectList/',
    authType: 'APIKey', credentialRef: '匿名只读列表', enabled: true, autoFetch: false, fetchIntervalMin: 60,
    status: '未配置', live: true, docs: 'https://www.huoxian.cn/',
    fieldMap: { title: 'name', target: 'defaultDomain', reward: 'reward_level', deadline: 'endtime', severity: 'reward_level' },
  },
  {
    name: '漏洞盒子 闪测', code: 'vulbox', endpoint: 'GET /web/project/flash/projects',
    authType: 'APIKey', credentialRef: '匿名只读列表', enabled: true, autoFetch: false, fetchIntervalMin: 60,
    status: '未配置', live: true, docs: 'https://www.vulbox.com/',
    fieldMap: { title: 'task_title', target: '', reward: 'rewards', deadline: '', severity: '' },
  },
  {
    name: '补天 SRC', code: 'butian', endpoint: 'POST /Reward/corps',
    authType: 'APIKey', credentialRef: '匿名只读列表', enabled: true, autoFetch: false, fetchIntervalMin: 60,
    status: '未配置', live: true, docs: 'https://www.butian.net/Reward/corps',
    fieldMap: { title: 'company_name', target: '', reward: 'max_reward', deadline: '', severity: 'max_reward' },
  },
];

interface LiveTask {
  externalId: string; title: string; target: string; severity: string;
  reward: number; deadline: string; scope: string[]; note?: string; url?: string; expired?: boolean;
  // 服务端自动向平台资产接口取回的范围（优先于静态表）
  scopeFrom?: string; scopeExcluded?: string[]; scopeGate?: string | number;
}

export interface AutoScopeStat {
  probed: number; hit: number; gated: number; error: number; loggedIn: boolean; endpoint: string;
}

export interface FetchResult {
  tasks: ExternalTask[];
  total: number;        // 平台原始返回条数
  filteredOut: number;  // 服务端已过滤掉的已结束/过期项目数
  scopeMatched: number; // 自动补全了范围的任务数（平台资产接口 + 官方公开范围兜底）
  autoScope: AutoScopeStat | null; // 系统自动去平台取范围的探测统计
}

// 真实拉取：走本地 Vite 代理，由服务端调用平台公开只读接口（浏览器不直连第三方）。
export async function httpFetchTasks(platform: PlatformConfig): Promise<FetchResult> {
  const res = await fetch(`/api/platform/${platform.code}`);
  const json = await res.json().catch(() => ({}));
  if (!json.ok) throw new Error(json.error || `代理返回 HTTP ${res.status}`);
  let scopeMatched = 0;
  const tasks: ExternalTask[] = (json.tasks as LiveTask[]).map((t) => {
    // 范围来源优先级：① 服务端自动向平台资产接口取回的真实资产（最权威、实时）
    //                ② 企业官方公开公告的 SRC 范围（静态兜底表）
    // 两条通道都由系统自己完成，用户不需要提供任何文件或手工录入。
    const platformScope = t.scopeFrom === 'platform' && t.scope?.length ? t.scope : null;
    const m = platformScope ? null : resolveScope(platform.code, t.externalId, t.title);
    const finalScope = platformScope ?? (m ? m.scope : (t.scope ?? []));
    if (finalScope.length) scopeMatched++;
    let note = t.note;
    if (platformScope) {
      const exc = t.scopeExcluded?.length ? `｜平台明确排除：${t.scopeExcluded.join('、')}` : '';
      note = [note, `范围自动读取（平台资产接口 ${json.autoScope?.endpoint || ''}）${exc}`].filter(Boolean).join('｜');
    } else if (m) {
      note = [note, scopeNote(m)].filter(Boolean).join('｜');
    }
    return {
      id: `ET-${platform.code.toUpperCase().slice(0, 4)}-${t.externalId}`,
      platformId: platform.id,
      externalId: t.externalId,
      title: t.title,
      target: finalScope[0] ?? t.target,
      targetType: 'web',
      severity: t.severity,
      reward: t.reward,
      deadline: t.deadline,
      scope: finalScope,
      status: '待选择',
      receivedAt: new Date().toISOString(),
      findingIds: [],
      authorized: false,
      note,
      url: t.url,
      expired: t.expired,
    };
  });
  return {
    tasks,
    total: Number(json.total ?? tasks.length),
    filteredOut: Number(json.filteredOut ?? 0),
    scopeMatched,
    autoScope: (json.autoScope as AutoScopeStat | undefined) ?? null,
  };
}

export function severityRank(s: string): number {
  const v = s.toLowerCase();
  if (['critical', '紧急', '严重'].includes(v)) return 4;
  if (['high', '高危', '高'].includes(v)) return 3;
  if (['medium', '中危', '中'].includes(v)) return 2;
  return 1;
}
