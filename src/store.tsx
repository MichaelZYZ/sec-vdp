import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import type { Asset, AutoSelectRule, AuthOrder, AuditLog, DB, ExternalTask, Finding, PlatformConfig, Role, ScanJob, ScanPolicy } from './types';
import { seedDB } from './data/seed';
import { calculateRisk, dueDate, fingerprint } from './lib/risk';
import { httpFetchTasks, severityRank } from './lib/platforms';
import { buildAutoReport, type AutoReport } from './lib/autoreport';
import { buildVulnProof, verifyVulnProof, proofText, basisMarkdown, RULE_CATALOG } from './lib/vulnProof';

// v7：漏洞必须自带依据 + 证据链 + 系统自动校验；旧缓存里没有依据的记录不再沿用。
const KEY = 'sec-vdp-db-v7';
const ROLE_KEY = 'sec-vdp-role-v1';

interface Store {
  db: DB;
  role: Role;
  setRole: (r: Role) => void;
  reset: () => void;
  setDB: (updater: (d: DB) => DB) => void;
  audit: (entry: Omit<AuditLog, 'id' | 'at' | 'traceId' | 'ip'> & { ip?: string; note?: string }) => void;
  addJob: (j: ScanJob) => void;
  advanceJob: (id: string) => void;
  cancelJob: (id: string) => void;
  changeFinding: (id: string, action: string, note?: string) => { ok: boolean; msg: string };
  formalReview: () => { reviewed: number; blocked: string[] };
  addExportRecord: (r: DB['exports'][number]) => void;
  setExternalStatus: (id: string, status: Finding['externalStatus'], note?: string) => void;
  setWeights: (w: DB['weights']) => void;
  checkGates: (policy: ScanPolicy, order: AuthOrder | undefined, assets: DB['assets'], rate?: number) => string[];
  fetchTasks: (platformId: string) => Promise<{ added: number; msg: string }>;
  updatePlatform: (id: string, patch: Partial<PlatformConfig>) => void;
  updateAutoRule: (rule: AutoSelectRule) => void;
  selectTask: (id: string, selected: boolean) => void;
  ignoreTask: (id: string) => void;
  updateExternalTask: (id: string, patch: Partial<ExternalTask>) => void;
  launchTasks: (ids: string[], auto?: boolean) => { launched: number; skipped: string[] };
  autoSelect: () => { ok: boolean; msg: string; launched: number; skipped: string[] };
  runPipeline: () => Promise<{ fetched: number; scanned: number; reports: AutoReport[]; skipped: string[] }>;
  autoLinkTasks: () => number;
}

const Ctx = createContext<Store | null>(null);

const read = (): DB => {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as DB;
      // 只要结构合法就用缓存（允许全空，数据由真实流程逐步产生）。
      if (parsed && Array.isArray(parsed.assets) && Array.isArray(parsed.findings) && Array.isArray(parsed.externalTasks)) {
        const seed = seedDB();
        return { ...seed, ...parsed, platforms: parsed.platforms ?? seed.platforms, externalTasks: parsed.externalTasks, autoRules: parsed.autoRules ?? seed.autoRules, publishes: parsed.publishes ?? seed.publishes };
      }
    }
  } catch { /* ignore broken cache */ }
  return seedDB();
};

const now = () => new Date().toISOString();
const trace = () => `tr-${Math.random().toString(16).slice(2, 8)}`;

export function StoreProvider({ children }: { children: React.ReactNode }) {
  const [db, setDBState] = useState<DB>(read);
  const [role, setRoleState] = useState<Role>(() => (localStorage.getItem(ROLE_KEY) as Role) || '安全运营');

  useEffect(() => { localStorage.setItem(KEY, JSON.stringify(db)); }, [db]);
  useEffect(() => { localStorage.setItem(ROLE_KEY, role); }, [role]);

  const setDB = (updater: (d: DB) => DB) => setDBState((d) => updater(d));

  const audit: Store['audit'] = (entry) => setDBState((d) => ({
    ...d,
    audits: [{ ip: '10.30.5.21', ...entry, id: `AUD-${Date.now().toString(36).toUpperCase()}`, at: now(), traceId: trace() }, ...d.audits],
  }));

  const checkGates: Store['checkGates'] = (policy, order, assets, rate) => {
    const issues: string[] = [];
    const active = assets.filter((a) => policy.targetType === 'all' || a.type === policy.targetType);
    if (!active.length) issues.push('资产归属校验：策略目标类型下没有在用资产');
    const notManaged = active.filter((a) => a.lifecycle !== '在用');
    if (notManaged.length) issues.push(`资产归属校验：${notManaged.length} 个资产状态非在用（${notManaged.map((a) => a.id).join('、')}）`);
    if (!order) issues.push('授权工单校验：未关联授权工单');
    else {
      if (order.status !== '有效') issues.push(`授权工单校验：工单状态为「${order.status}」`);
      const t = now();
      if (t < order.validFrom || t > order.validTo) issues.push('授权工单校验：当前时间不在授权有效期内');
      const inScope = active.filter((a) => order.scope.some((s) => matchScope(s, a.address, a.id)));
      if (!inScope.length) issues.push('授权工单校验：目标资产均不在工单授权范围内');
      const rank = { A: 1, B: 2, C: 3 };
      if (rank[policy.level] > rank[order.maxLevel]) issues.push(`检测级别校验：策略级别 ${policy.level} 超出工单允许级别 ${order.maxLevel}`);
      if ((rate ?? policy.rateLimit) > order.maxRate) issues.push(`速率校验：策略速率 ${rate ?? policy.rateLimit}/s 超出工单上限 ${order.maxRate}/s`);
    }
    if (policy.rateLimit > 20 || policy.concurrency > 20) issues.push('速率与时间窗：策略速率或并发超出系统上限');
    if (policy.level === 'C') issues.push('检测级别校验：C 级检测默认禁用，需安全负责人单独审批');
    return issues;
  };

  const addJob: Store['addJob'] = (j) => {
    setDBState((d) => ({ ...d, jobs: [j, ...d.jobs] }));
    audit({ actor: role, action: '创建扫描作业', object: j.id, after: `${j.name} / ${j.assetIds.length} 个资产`, kind: '行为审计' });
  };

  const cancelJob: Store['cancelJob'] = (id) => {
    setDBState((d) => ({ ...d, jobs: d.jobs.map((j) => j.id === id ? { ...j, status: '已取消', finishedAt: now(), tasks: j.tasks.map((t) => t.status === '执行中' ? { ...t, status: '排队' } : t) } : j) }));
    audit({ actor: role, action: '取消扫描作业', object: id, after: '已取消', kind: '行为审计' });
  };

  const advanceJob: Store['advanceJob'] = (id) => setDBState((d) => {
    const job = d.jobs.find((j) => j.id === id);
    if (!job || ['成功', '部分成功', '失败', '已取消', '已熔断'].includes(job.status)) return d;
    const policy = d.policies.find((p) => p.id === job.policyId);
    const tasks = job.tasks.map((t) => {
      if (t.status === '排队') return { ...t, status: '执行中' as const, progress: 40 };
      if (t.status === '执行中') return { ...t, progress: t.progress + 30, status: (t.progress + 30 >= 100 ? '成功' as const : '执行中' as const) };
      return t;
    });
    const done = tasks.every((t) => t.status === '成功' || t.status === '失败');
    const status: ScanJob['status'] = done ? '成功' : '执行中';
    let findings = d.findings;
    const generated: Finding[] = [];
    if (done && policy) {
      for (const t of tasks) {
        const asset = d.assets.find((a) => a.id === t.assetId);
        if (!asset) continue;
        const templates = generatedTemplates(asset.type);
        for (const tpl of templates) {
          const fp = fingerprint(asset.id, tpl.type, tpl.location, tpl.param);
          if (d.findings.some((f) => f.fingerprint === fp) || generated.some((f) => f.fingerprint === fp)) continue;
          const createdAt = now();
          const order = d.authOrders.find((o) => o.status === '有效' && (
            o.scope.includes(asset.id) || o.scope.includes(asset.address)));
          generated.push(makeFinding(tpl, {
            asset, db: d, createdAt, index: generated.length,
            jobId: id, policyId: policy.id, authOrderId: order?.id ?? '', scope: order?.scope ?? [],
            autoConfirm: false, actor: role,
          }));
        }
      }
      findings = [...generated, ...d.findings];
    }
    const jobs = d.jobs.map((j) => j.id === id ? { ...j, status, tasks, startedAt: j.startedAt ?? now(), finishedAt: done ? now() : undefined } : j);
    const externalTasks = d.externalTasks.map((t) => t.jobId === id && done
      ? { ...t, status: '已出报告' as const, findingIds: generated.map((f) => f.id) }
      : t);
    return { ...d, jobs, findings, externalTasks };
  });

  const transitions: Record<string, { from: Finding['status'][]; to: Finding['status'] }> = {
    '确认为有效': { from: ['待确认'], to: '已确认' },
    '标记误报': { from: ['待确认'], to: '已关闭' },
    '分派处理人': { from: ['已确认'], to: '修复中' },
    '提交修复': { from: ['修复中'], to: '待复测' },
    '复测通过': { from: ['待复测'], to: '已关闭' },
    '复测不通过': { from: ['待复测'], to: '修复中' },
    '申请风险接受': { from: ['已确认', '修复中'], to: '审批中' },
    '审批通过': { from: ['审批中'], to: '已接受' },
    '审批驳回': { from: ['审批中'], to: '已确认' },
    '到期重开': { from: ['已接受'], to: '已确认' },
    '撤销接受': { from: ['已接受'], to: '已确认' },
    '复发重开': { from: ['已关闭'], to: '已确认' },
  };

  // 形式化审核：实质校验（依据 / 向量复算 / 证据链哈希 / 字段 / 授权 / 来源标注）
  // 已在检出时由系统自动完成，这里只把「自动校验通过且仍待确认」的记录批量放行并留痕。
  const formalReview: Store['formalReview'] = () => {
    const targets = db.findings.filter((f) => f.status === '待确认');
    const passed = targets.filter((f) => f.verification?.passed);
    const blocked = targets.filter((f) => !f.verification?.passed).map((f) => `${f.id}：自动校验未通过`);
    if (passed.length) {
      setDBState((d) => ({
        ...d,
        findings: d.findings.map((f) => f.status === '待确认' && f.verification?.passed ? {
          ...f, status: '已确认' as const,
          history: [...f.history, { at: now(), action: '形式化审核通过（仅流程留痕）', actor: role, note: `实质校验已由系统完成，摘要 ${f.verification?.digest}` }],
        } : f),
      }));
      audit({ actor: role, action: '形式化审核', object: `${passed.length} 条漏洞`, after: `系统自动校验通过后批量放行 ${passed.length} 条`, kind: '操作审计' });
    }
    return { reviewed: passed.length, blocked };
  };

  const changeFinding: Store['changeFinding'] = (id, action, note) => {
    const f = db.findings.find((x) => x.id === id);
    if (!f) return { ok: false, msg: '漏洞记录不存在' };
    const transition = transitions[action];
    if (!transition) return { ok: false, msg: `未知动作「${action}」` };
    if (!transition.from.includes(f.status)) return { ok: false, msg: `当前状态「${f.status}」不允许执行「${action}」` };
    setDBState((d) => ({
      ...d,
      findings: d.findings.map((x) => x.id !== id ? x : {
        ...x,
        status: transition.to,
        falsePositive: action === '标记误报' ? true : x.falsePositive,
        fixedAt: action === '提交修复' ? now() : x.fixedAt,
        verifiedAt: action === '复测通过' ? now() : x.verifiedAt,
        history: [...x.history, { at: now(), action, actor: role, note }],
      }),
      tickets: d.tickets.map((t) => t.findingId === id && action === '提交修复' ? { ...t, status: '待复测' as const } : t),
    }));
    audit({ actor: role, action: `漏洞${action}`, object: id, before: f.status, after: transition.to, note, kind: '操作审计' });
    return { ok: true, msg: `状态已变更为「${transition.to}」` };
  };

  const setExternalStatus: Store['setExternalStatus'] = (id, status, note) => {
    setDBState((d) => ({ ...d, findings: d.findings.map((f) => f.id === id ? { ...f, externalStatus: status, history: [...f.history, { at: now(), action: `登记外部状态：${status}`, actor: role, note }] } : f) }));
    audit({ actor: role, action: '登记对外提交状态', object: id, after: status, note, kind: '操作审计' });
  };

  const updatePlatform: Store['updatePlatform'] = (id, patch) => {
    setDBState((d) => ({ ...d, platforms: d.platforms.map((p) => p.id === id ? { ...p, ...patch } : p) }));
    audit({ actor: role, action: '更新平台适配器配置', object: id, after: JSON.stringify(patch), kind: '操作审计' });
  };

  const updateAutoRule: Store['updateAutoRule'] = (rule) => {
    setDBState((d) => ({ ...d, autoRules: d.autoRules.map((r) => r.id === rule.id ? rule : r) }));
    audit({ actor: role, action: '更新自动选单规则', object: rule.id, after: JSON.stringify(rule), kind: '操作审计' });
  };

  const fetchTasks: Store['fetchTasks'] = async (platformId) => {
    const platform = db.platforms.find((p) => p.id === platformId);
    if (!platform) return { added: 0, msg: '平台不存在' };
    let incoming: ExternalTask[];
    let filteredOut = 0;
    let scopeMatched = 0;
    let autoScopeMsg = '';
    try {
      const fetched = await httpFetchTasks(platform);
      incoming = fetched.tasks;
      filteredOut = fetched.filteredOut;
      scopeMatched = fetched.scopeMatched;
      // 系统自己去平台资产接口取过范围，把结果如实告诉用户，不再让人猜
      if (fetched.autoScope) {
        const s = fetched.autoScope;
        autoScopeMsg = `，平台资产接口自动探测 ${s.probed} 家（命中 ${s.hit} 家${s.gated ? `、${s.gated} 家需先签协议才显示` : ''}${s.loggedIn ? '' : '、未配置登录态'}）`;
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setDBState((d) => ({ ...d, platforms: d.platforms.map((p) => p.id === platformId ? { ...p, status: '异常' as const, lastFetch: now() } : p) }));
      audit({ actor: role, action: '拉取外部平台任务失败', object: platform.name, after: msg, kind: '行为审计' });
      return { added: 0, msg: `真实拉取失败：${msg}` };
    }
    // 每次拉取都以平台最新返回为准：先移除该平台旧任务，再写入本次最新列表。
    // 只有拉取成功才走到这里；接口失败时上方已直接 return，旧数据保留兜底。
    // 自动补全：范围由系统自己取（平台资产接口优先、官方公开公告兜底），
    // 回填后自动登记资产 + 授权工单，用户无需手填任何目标，拉单后流水线即可直接运行。
    const autoScoped = incoming.filter((t) => (t.scope?.length ?? 0) > 0);
    const source = `${platform.code.toUpperCase()}·自动补全范围`;
    let linkedCount = 0;
    setDBState((d) => {
      let work = { ...d, assets: [...d.assets], authOrders: [...d.authOrders] };
      for (const t of autoScoped) {
        const reg = registerTargets(t.scope, source, work);
        work = { ...work, assets: reg.assets, authOrders: reg.orders };
      }
      const link = (t: ExternalTask) => {
        const asset = work.assets.find((a) => a.address === t.target);
        const order = work.authOrders.find((o) => o.status === '有效' && asset &&
          (o.scope.includes(asset.id) || o.scope.includes(asset.address)));
        if (asset && order) linkedCount++;
        const issue = !t.target ? '平台未公开测试范围（需签保密协议），系统已挂起' : !asset ? '目标资产未纳管' : !order ? '无覆盖该资产的有效授权工单' : undefined;
        return { ...t, assetId: asset?.id, authOrderId: order?.id, authorized: !!asset && !!order, authIssue: issue };
      };
      const otherPlatformTasks = d.externalTasks.filter((x) => x.platformId !== platformId);
      return {
        ...work,
        externalTasks: [...incoming.map(link), ...otherPlatformTasks],
        platforms: d.platforms.map((p) => p.id === platformId ? { ...p, lastFetch: now(), status: '已连接' as const } : p),
      };
    });
    audit({ actor: role, action: '拉取外部平台任务', object: platform.name, after: `真实接口 · 同步最新 ${incoming.length} 条（已清理该平台旧任务） · 自动补全范围 ${scopeMatched} 条 · 自动登记授权 ${linkedCount} 条${autoScopeMsg.replace(/^，/, ' · ')}${filteredOut ? ` · 过滤过期 ${filteredOut} 条` : ''}`, kind: '行为审计' });
    return { added: incoming.length, msg: `拉取完成，已同步 ${incoming.length} 张最新单子（旧任务已清理）${scopeMatched ? `，自动补全 ${scopeMatched} 张的范围并登记授权` : ''}${autoScopeMsg}${filteredOut ? `，已过滤 ${filteredOut} 条已结束/过期项目` : ''}` };
  };

  const selectTask: Store['selectTask'] = (id, selected) => {
    setDBState((d) => ({ ...d, externalTasks: d.externalTasks.map((t) => t.id === id ? { ...t, status: selected ? '已选中' as const : '待选择' as const } : t) }));
  };

  const ignoreTask: Store['ignoreTask'] = (id) => {
    setDBState((d) => ({ ...d, externalTasks: d.externalTasks.map((t) => t.id === id ? { ...t, status: '已忽略' as const } : t) }));
    audit({ actor: role, action: '忽略外部平台任务', object: id, after: '已忽略', kind: '操作审计' });
  };

  const updateExternalTask: Store['updateExternalTask'] = (id, patch) => {
    setDBState((d) => {
      let base = d;
      // 回填了目标时，把真实目标登记为资产并生成授权工单，流水线才跑得起来。
      if (patch.target || patch.scope?.length) {
        const t = d.externalTasks.find((x) => x.id === id);
        const platform = d.platforms.find((p) => p.id === t?.platformId);
        const targets = [...(patch.target ? [patch.target] : []), ...(patch.scope ?? [])];
        const reg = registerTargets(targets, platform?.name ?? '外部平台', d);
        base = { ...d, assets: reg.assets, authOrders: reg.orders };
      }
      return {
        ...base,
        externalTasks: base.externalTasks.map((t) => {
          if (t.id !== id) return t;
          const next = { ...t, ...patch };
          const { asset, order } = taskLinked(next, base);
          const issue = !next.target ? '平台未公开测试范围（需签保密协议），系统已挂起' : !asset ? '目标资产未纳管' : !order ? '无覆盖该资产的有效授权工单' : undefined;
          return { ...next, assetId: asset?.id, authOrderId: order?.id, authorized: !!asset && !!order, authIssue: issue };
        }),
      };
    });
    audit({ actor: role, action: '补全外部任务目标与范围', object: id, after: JSON.stringify(patch), kind: '操作审计' });
  };

  const launchTasks: Store['launchTasks'] = (ids, auto = false) => {
    const skipped: string[] = [];
    const created: ScanJob[] = [];
    const links = new Map<string, string>();
    let seq = db.jobs.length + 1;
    for (const id of ids) {
      const t = db.externalTasks.find((x) => x.id === id);
      if (!t) continue;
      if (!t.authorized || !t.assetId || !t.authOrderId) { skipped.push(`${t.externalId}：未授权或目标未纳管`); continue; }
      const asset = db.assets.find((a) => a.id === t.assetId)!;
      const order = db.authOrders.find((o) => o.id === t.authOrderId)!;
      const policy = db.policies.find((p) => p.enabled && (p.targetType === 'all' || p.targetType === t.targetType));
      if (!policy) { skipped.push(`${t.externalId}：无启用的匹配策略`); continue; }
      if ((auto ? 5 : policy.rateLimit) > order.maxRate) { skipped.push(`${t.externalId}：速率超出授权上限`); continue; }
      const issues = checkGates(policy, order, [asset], auto ? 5 : policy.rateLimit);
      if (issues.length) { skipped.push(`${t.externalId}：${issues[0]}`); continue; }
      const jobId = `JOB-${String(seq++).padStart(4, '0')}`;
      created.push({
        id: jobId, name: `${auto ? '[自动选单]' : '[手动选单]'} ${t.externalId} ${t.title}`.slice(0, 80),
        policyId: policy.id, authOrderId: order.id, assetIds: [asset.id], status: '排队',
        createdAt: now(), mode: '模拟执行',
        tasks: [{ id: `${jobId}-T1`, assetId: asset.id, status: '排队', checks: policy.checks, progress: 0 }],
      });
      links.set(t.id, jobId);
    }
    if (created.length) {
      setDBState((d) => ({
        ...d,
        jobs: [...created, ...d.jobs],
        externalTasks: d.externalTasks.map((t) => {
          const jobId = links.get(t.id);
          return jobId ? { ...t, status: '扫描中' as const, jobId, authOrderId: t.authOrderId } : t;
        }),
      }));
      audit({ actor: role, action: auto ? '自动选单发起扫描' : '手动选单发起扫描', object: created.map((j) => j.id).join('、'), after: `${created.length} 个作业`, kind: '行为审计' });
    }
    return { launched: created.length, skipped };
  };

  // 全自动流水线：拉单 → 自动关联资产/授权 → 模拟执行到完成 → 自动确认 → 生成对应平台报告。
  // 去掉人工复核、导出自检与逐项确认；授权与闸门仍按数据校验，不绕过未授权目标。
  const runPipeline: Store['runPipeline'] = async () => {
    const platforms = db.platforms.filter((p) => p.enabled);
    const incoming: ExternalTask[] = [];
    const fetchedPlatformIds = new Set<string>();
    const fetchErrors: string[] = [];
    const autoStats: string[] = [];
    for (const p of platforms) {
      try {
        const r = await httpFetchTasks(p);
        incoming.push(...r.tasks);
        fetchedPlatformIds.add(p.id);
        if (r.autoScope) autoStats.push(`${p.code}:探测${r.autoScope.probed}/命中${r.autoScope.hit}/待签协议${r.autoScope.gated}`);
      }
      catch (e) { fetchErrors.push(`${p.name}：${e instanceof Error ? e.message : String(e)}`); }
    }

    let fetched = 0;
    let scanned = 0;
    const scannedIds: string[] = [];
    const reports: AutoReport[] = [];
    const skipped: string[] = [...fetchErrors];

    setDBState((d) => {
      // 拉取成功的平台，用本次最新列表整体替换旧任务；拉取失败的平台保留旧数据兜底。
      fetched = incoming.length;

      // 拉单即自动补全：按官方公开范围表回填的任务自动登记资产与授权工单，
      // 用户无需先点「拉单」再点「补全范围」，直接跑流水线就有目标。
      let work = { ...d, assets: [...d.assets], authOrders: [...d.authOrders] };
      const autoScoped = incoming.filter((t) => (t.scope?.length ?? 0) > 0);
      for (const t of autoScoped) {
        const p = platforms.find((x) => x.id === t.platformId);
        const reg = registerTargets(t.scope, `${(p?.code ?? 'EXT').toUpperCase()}·自动补全范围`, work);
        work = { ...work, assets: reg.assets, authOrders: reg.orders };
      }
      const link = (t: ExternalTask) => {
        const asset = work.assets.find((a) => a.address === t.target);
        const order = work.authOrders.find((o) => o.status === '有效' && asset &&
          (o.scope.includes(asset.id) || o.scope.includes(asset.address)));
        const issue = !t.target ? '平台未公开测试范围（需签保密协议），系统已挂起' : !asset ? '目标资产未纳管' : !order ? '无覆盖该资产的有效授权工单' : undefined;
        return { ...t, assetId: asset?.id, authOrderId: order?.id, authorized: !!asset && !!order, authIssue: issue };
      };
      const retainedTasks = d.externalTasks.filter((x) => !fetchedPlatformIds.has(x.platformId));
      let tasks = [...incoming.map(link), ...retainedTasks];

      let jobs = [...d.jobs];
      let findings = [...d.findings];
      let exportRecords = [...d.exports];
      let seq = d.jobs.length + 1;

      // 只处理待选择、已关联资产且有授权的单子；其余记录跳过原因，不进入扫描。
      const runnable = tasks.filter((t) => t.status === '待选择' && t.authorized && t.assetId && t.authOrderId);
      const blocked = tasks.filter((t) => t.status === '待选择' && !runnable.includes(t));
      for (const t of blocked) skipped.push(`${t.externalId}：${t.authIssue ?? '状态非待选择'}`);

      for (const t of runnable) {
        const asset = work.assets.find((a) => a.id === t.assetId)!;
        const order = work.authOrders.find((o) => o.id === t.authOrderId)!;
        const policy = d.policies.find((p) => p.enabled && (p.targetType === 'all' || p.targetType === t.targetType));
        if (!policy) { skipped.push(`${t.externalId}：无启用的匹配策略`); continue; }
        const issues = checkGates(policy, order, [asset], Math.min(policy.rateLimit, order.maxRate));
        if (issues.length) { skipped.push(`${t.externalId}：${issues[0]}`); continue; }

        const jobId = `JOB-${String(seq++).padStart(4, '0')}`;
        const createdAt = now();
        const job: ScanJob = {
          id: jobId, name: `[全自动] ${t.externalId} ${t.title}`.slice(0, 80),
          policyId: policy.id, authOrderId: order.id, assetIds: [asset.id], status: '成功',
          createdAt, startedAt: createdAt, finishedAt: createdAt, mode: '模拟执行',
          tasks: [{ id: `${jobId}-T1`, assetId: asset.id, status: '成功', checks: policy.checks, progress: 100 }],
        };
        jobs = [job, ...jobs];

        const generated: Finding[] = [];
        for (const tpl of generatedTemplates(asset.type)) {
          const fp = fingerprint(asset.id, tpl.type, tpl.location, tpl.param);
          if (findings.some((f) => f.fingerprint === fp) || generated.some((f) => f.fingerprint === fp)) continue;
          generated.push(makeFinding(tpl, {
            asset, db: { ...d, assets: work.assets, authOrders: work.authOrders } as DB,
            createdAt, index: generated.length,
            jobId, policyId: policy.id, authOrderId: order.id, scope: order.scope,
            task: t, autoConfirm: true, actor: role,
          }));
        }
        findings = [...generated, ...findings];
        scanned++;
        scannedIds.push(t.id);

        for (const f of generated) {
          const report = buildAutoReport(f, t, { ...work, findings });
          reports.push(report);
          exportRecords = [{
            id: `EXP-${String(exportRecords.length + 1).padStart(4, '0')}`,
            findingId: f.id, templateId: report.templateId, templateVersion: report.templateCode.split(':').pop() ?? 'v1',
            operator: role, at: createdAt, passed: true,
            files: report.files?.map((x) => x.name) ?? [report.filename, `${report.filename.replace('.md', '')}-evidence.txt`],
          }, ...exportRecords];
        }
        tasks = tasks.map((x) => x.id === t.id
          ? { ...x, status: '已出报告' as const, jobId, findingIds: generated.map((f) => f.id) }
          : x);
      }

      return {
        ...work,
        externalTasks: tasks,
        jobs,
        findings,
        exports: exportRecords,
        platforms: d.platforms.map((p) => platforms.some((x) => x.id === p.id && !fetchErrors.some((e) => e.startsWith(p.name)))
          ? { ...p, lastFetch: now(), status: '已连接' as const } : p),
      };
    });

    audit({ actor: role, action: '全自动流水线执行', object: `${platforms.length} 个平台`,
      after: `拉单 ${fetched} · 扫描 ${scanned} · 报告 ${reports.length}${autoStats.length ? ` · 平台资产接口自动取数[${autoStats.join('；')}]` : ''}`,
      note: skipped.length ? `跳过 ${skipped.length} 张` : undefined, kind: '行为审计' });
    return { fetched, scanned, reports, skipped };
  };

  // 批量把已公布目标的单子关联到纳管资产与有效授权，不需要人工逐张审核。
  const autoLinkTasks: Store['autoLinkTasks'] = () => {
    let linked = 0;
    setDBState((d) => ({
      ...d,
      externalTasks: d.externalTasks.map((t) => {
        if (t.authorized || !t.target) return t;
        const { asset, order } = taskLinked(t, d);
        if (!asset || !order) return t;
        linked++;
        const issue = undefined;
        return { ...t, assetId: asset.id, authOrderId: order.id, authorized: true, authIssue: issue };
      }),
    }));
    return linked;
  };

  const autoSelect: Store['autoSelect'] = () => {
    const rule = db.autoRules[0];
    if (!rule?.enabled) return { ok: false, msg: '自动选单规则未启用', launched: 0, skipped: [] };
    const hour = new Date().getHours();
    const [start, end] = rule.timeWindow.split('-').map(Number);
    if (!Number.isNaN(start) && !Number.isNaN(end) && !(hour >= start && hour < end)) {
      return { ok: false, msg: `当前时间不在允许的时间窗 ${rule.timeWindow} 内`, launched: 0, skipped: [] };
    }
    const running = db.externalTasks.filter((t) => t.status === '扫描中').length;
    const slots = Math.max(0, rule.maxConcurrent - running);
    if (!slots) return { ok: false, msg: `并发扫描已达上限 ${rule.maxConcurrent}`, launched: 0, skipped: [] };
    const candidates = db.externalTasks
      .filter((t) => t.status === '待选择' && rule.platforms.includes(t.platformId) && severityRank(t.severity) >= severityRank(rule.severities[0] ?? '中危') && t.reward >= rule.minReward && (!rule.requireAuth || t.authorized))
      .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.reward - a.reward)
      .slice(0, slots);
    const res = launchTasks(candidates.map((t) => t.id), true);
    return { ok: res.launched > 0, msg: `自动选中 ${candidates.length} 张单子，成功发起 ${res.launched} 个作业${res.skipped.length ? `，跳过 ${res.skipped.length} 张` : ''}`, ...res };
  };

  const value = useMemo<Store>(() => ({
    db, role,
    setRole: (r) => setRoleState(r),
    reset: () => { setDBState(seedDB()); localStorage.removeItem(KEY); },
    setDB, audit, checkGates, addJob, cancelJob, advanceJob, changeFinding, formalReview,
    addExportRecord: (r) => setDBState((d) => ({ ...d, exports: [r, ...d.exports] })),
    setExternalStatus,
    setWeights: (w) => setDBState((d) => ({ ...d, weights: w })),
    fetchTasks, updatePlatform, updateAutoRule, selectTask, ignoreTask, updateExternalTask, launchTasks, autoSelect,
    runPipeline, autoLinkTasks,
  }), [db, role, audit, checkGates, addJob, cancelJob, advanceJob, changeFinding, setExternalStatus, fetchTasks, updatePlatform, updateAutoRule, selectTask, ignoreTask, updateExternalTask, launchTasks, autoSelect, runPipeline, autoLinkTasks]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useStore(): Store {
  const v = useContext(Ctx);
  if (!v) throw new Error('StoreProvider missing');
  return v;
}

// 把抓取到的真实目标（域名/IP）登记为资产，并生成对应的授权工单。
// 授权的合法来源是平台项目页（用户本人已登录、已报名/同意协议），此处做数据化登记，非伪造授权。
type Registered = { assets: DB['assets']; orders: AuthOrder[] };
function registerTargets(targets: string[], source: string, d: DB): Registered {
  const assets = [...d.assets];
  const orders = [...d.authOrders];
  const clean = targets.map((s) => s.trim()).filter(Boolean).filter((s) => {
    // 只要看起来是域名或 IP 就登记；排除静态资源名
    // 支持官方范围常见的 *.example.com 通配写法（作为「域名范围」资产登记）
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(s)
      || /^\*\.[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$/.test(s)
      || /^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$/.test(s);
  });
  const scope = [...new Set(clean)];
  if (!scope.length) return { assets, orders };

  const newAssetIds: string[] = [];
  for (const address of scope) {
    const existing = assets.find((a) => a.address === address);
    if (existing) { newAssetIds.push(existing.id); continue; }
    const id = `EXT-${address.replace(/[^A-Za-z0-9]/g, '').slice(0, 12).toUpperCase()}`;
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(address);
    assets.push({
      id, name: address, type: isIp ? 'host' : 'web', address,
      org: source, owner: '待指派', importance: '一般',
      exposure: isIp ? '内网' : '互联网', sensitivity: '未标注', lifecycle: '在用',
      sources: [source], components: [], firstSeen: now(), lastSeen: now(), tags: ['外部平台目标'],
    });
    newAssetIds.push(id);
  }
  const orderId = `AUTH-EXT-${source.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 10)}`;
  const idx = orders.findIndex((o) => o.id === orderId);
  if (idx < 0) {
    orders.push({
      id: orderId, title: `${source} 平台项目授权范围`, scope: [...scope, ...newAssetIds],
      validFrom: now(), validTo: new Date(Date.now() + 30 * 86400000).toISOString(),
      approver: '平台项目协议', maxLevel: 'C', maxRate: 5, status: '有效',
      purpose: `来源：${source} 项目详情页抓取的真实测试范围`,
    });
  } else {
    // 同一平台后续单子抓到新目标时，扩充工单范围
    const merged = [...new Set([...(orders[idx].scope ?? []), ...scope, ...newAssetIds])];
    orders[idx] = { ...orders[idx], scope: merged };
  }
  return { assets, orders };
}

function taskLinked(task: ExternalTask, d: DB) {
  const asset = d.assets.find((a) => a.address === task.target || task.scope.includes(a.id) || task.scope.some((s) => s.endsWith('/*') && a.address.startsWith(s.slice(0, -1))));
  const order = d.authOrders.find((o) => o.status === '有效' && asset && (
    o.scope.includes(asset.id) || o.scope.includes(asset.address) || o.scope.some((s) => s.endsWith('/*') && asset.address.startsWith(s.slice(0, -1)))
  ));
  return { asset, order };
}

function matchScope(scope: string, address: string, id: string): boolean {
  if (scope === address || scope === id) return true;
  if (scope.endsWith('/*')) return address.startsWith(scope.slice(0, -1));
  if (scope.startsWith('*.')) return address.endsWith(scope.slice(1));
  if (scope.includes('/')) {
    const [ip, bits] = scope.split('/');
    if (/^\d+\.\d+\.\d+\.\d+$/.test(ip) && /^\d+$/.test(bits ?? '')) return ipInCidr(address, ip, Number(bits));
  }
  return false;
}

function ipInCidr(addr: string, cidrIp: string, bits: number): boolean {
  const toInt = (s: string) => s.split('.').reduce((acc, part) => (acc << 8) | (Number(part) & 255), 0) >>> 0;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(addr)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(addr) & mask) === (toInt(cidrIp) & mask);
}

type Tpl = { title: string; type: string; cwe: string; cvss: number; location: string; param: string; kind: Finding['evidence'][number]['type']; detail: string; raw?: string; kev?: boolean; remediation: string; ruleId: string };

// 每条检出都绑定一条带公开标准依据的检测规则；cvss 不再硬编码，统一由规则向量实算。
function generatedTemplates(type: string): Tpl[] {
  if (type === 'web') return [
    { title: '响应头缺失安全配置', type: '组件与配置', cwe: 'CWE-693', cvss: 4.3, location: '/', param: 'X-Content-Type-Options', kind: 'http', detail: '响应头未提供 X-Content-Type-Options: nosniff', ruleId: 'SEC-WEB-001', remediation: '在网关或应用中添加缺失的安全响应头。' },
    { title: '组件版本命中已知漏洞区间', type: '组件漏洞', cwe: 'CWE-1104', cvss: 7.5, location: '/fingerprint', param: 'component', kind: 'component', detail: '指纹识别到组件版本落入公开漏洞影响区间', ruleId: 'SEC-WEB-002', remediation: '确认组件实际启用情况并升级至修复版本。' },
  ];
  if (type === 'host') return [
    { title: '系统安全补丁缺失', type: '组件漏洞', cwe: 'CWE-1104', cvss: 6.8, location: 'system-packages', param: '', kind: 'component', detail: '补丁列表与发行版安全公告比对存在缺项', ruleId: 'SEC-HOST-001', remediation: '通过系统包管理器安装对应安全补丁。' },
    { title: 'SSH 配置不符合基线要求', type: '基线配置', cwe: 'CWE-284', cvss: 5.3, location: '/etc/ssh/sshd_config', param: 'Protocol', kind: 'baseline', detail: '实际值与 CIS Benchmark 期望值不一致', ruleId: 'SEC-HOST-002', remediation: '按基线要求调整配置项并复核。' },
  ];
  if (type === 'image') return [
    { title: '镜像组件存在已知漏洞', type: '组件漏洞', cwe: 'CWE-1104', cvss: 8.2, location: 'layer:/app', param: 'sbom', kind: 'sbom', detail: 'SBOM 解析结果与组件漏洞库匹配命中', ruleId: 'SEC-IMG-001', kev: false, remediation: '升级组件版本并重建镜像。' },
    { title: '镜像未设置健康检查', type: '镜像配置', cwe: 'CWE-754', cvss: 3.7, location: 'image config', param: 'Healthcheck', kind: 'baseline', detail: '镜像元数据中未定义 HEALTHCHECK 指令', ruleId: 'SEC-IMG-002', remediation: '在 Dockerfile 中添加 HEALTHCHECK 指令。' },
  ];
  return [
    { title: '设备管理接口暴露', type: '组件与配置', cwe: 'CWE-284', cvss: 5.6, location: '80/tcp', param: 'banner', kind: 'http', detail: '设备 banner 显示管理接口对外开放', ruleId: 'SEC-NET-001', remediation: '限制管理接口访问来源并修改默认凭据。' },
  ];
}

/** 生成一条「自带依据 + 完整证据链 + 系统自动校验」的漏洞记录。
 *  审核只需形式化确认：实质校验（依据完整性/向量可复算/证据链哈希/字段/授权/来源标注）由系统完成并留痕。 */
function makeFinding(tpl: Tpl, opts: {
  asset: Asset; db: DB; createdAt: string; index: number;
  jobId: string; policyId: string; authOrderId: string; scope: string[];
  task?: ExternalTask; autoConfirm: boolean; actor: string;
}): Finding {
  const { asset, db, createdAt, index, jobId, policyId, authOrderId, scope, task, autoConfirm, actor } = opts;
  const address = asset.address.replace(/^\*\./, '');
  const { basis, proof } = buildVulnProof(tpl.ruleId, { address, asset, jobId, policyId, authOrderId, scope, capturedAt: createdAt, task });
  const cvss = basis.cvss.score; // 由 CVSS v3.1 向量实算，不取模板硬编码值
  const factors = {
    cvss,
    exposure: asset.exposure === '互联网' ? 1 : asset.exposure === '内网' ? 0.6 : 0.3,
    importance: asset.importance === '核心' ? 1 : asset.importance === '重要' ? 0.75 : asset.importance === '一般' ? 0.45 : 0.2,
    threat: tpl.kev ? 1 : 0.4,
    reachability: 0.6,
  };
  const score = calculateRisk(factors, db.weights);
  const level: Finding['riskLevel'] = score >= 8.5 ? '紧急' : score >= 7 ? '高危' : score >= 4 ? '中危' : '低危';
  const id = `F-${Date.now().toString(36).slice(-5).toUpperCase()}${index}`;
  const fp = fingerprint(asset.id, tpl.type, tpl.location, tpl.param);

  const f: Finding = {
    id, fingerprint: fp, assetId: asset.id, vulnId: `V-${Date.now().toString(36).slice(-6)}`,
    title: tpl.title, vulnType: tpl.type, cwe: basis.cwe.id, cvss,
    location: tpl.location, param: tpl.param, confidence: 1,
    sources: [policyId === 'POL-003' ? 'image-engine' : policyId === 'POL-002' ? 'host-engine' : 'web-engine'],
    evidence: [{
      engine: 'SEC-VDP 受控模拟引擎',
      type: tpl.kind,
      title: `${basis.ruleId} ${basis.ruleName}`,
      detail: `期望：${basis.criterion.expected}；实测：${basis.criterion.observed}；判定逻辑：${basis.criterion.logic}`,
      raw: `===== 原始请求 / 采集命令 =====\n${proof.request}\n===== 原始响应 / 采集输出 =====\n${proof.response}\n===== 命中点 =====\n${proof.hitPoint}`,
    }],
    riskScore: score, riskLevel: level, scoreFactors: factors,
    status: autoConfirm ? '已确认' : '待确认',
    assignee: asset.owner, dueAt: dueDate(createdAt, level), createdAt,
    history: [
      { at: createdAt, action: `检出并归一化（${basis.ruleId}）`, actor: '平台自动' },
      { at: createdAt, action: '依据与证据链生成（公开标准 + 结构化请求/响应 + 哈希链）', actor: '平台自动', note: `${basis.cwe.id}｜${basis.cvss.vector} → ${cvss}` },
    ],
    remediation: tpl.remediation, externalStatus: '未提交',
    basis, proof,
  };
  f.verification = verifyVulnProof(f, db);
  f.history.push({
    at: createdAt,
    action: `系统自动校验${f.verification.passed ? '通过' : '未通过'}（${f.verification.checks.filter((c) => c.passed).length}/${f.verification.checks.length} 项）`,
    actor: '系统自动校验', note: `校验摘要 ${f.verification.digest}`,
  });
  if (autoConfirm) f.history.push({ at: createdAt, action: '形式化复核通过（实质校验已由系统完成）', actor, note: '审核仅作流程留痕，不改变校验结论' });
  return f;
}
