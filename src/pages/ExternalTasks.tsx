import { useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Drawer, Input, Modal, Popconfirm, Select, Space, Spin, Switch, Table, Tag, message } from 'antd';
import { CameraOutlined } from '@ant-design/icons';
import { PlayCircleOutlined } from '@ant-design/icons';
import { useStore } from '../store';
import type { ExternalTask, Finding, PlatformConfig, PublishRecord } from '../types';
import { buildAutoReport, type AutoReport } from '../lib/autoreport';
import { buildPlatformReport, bundleToZipEntries, SUBMIT_FIELD_LABELS, ROUTE_LABELS, type PlatformReportBundle, type BundleFile } from '../lib/platformReport';
import { verifyBundle, type VerifyReport } from '../lib/reportVerifier';
import { download } from '../lib/report';
import { downloadZip } from '../lib/zip';
import { buildReproPlan, buildReproScreens } from '../lib/reproStudio';
import { deriveRealPlan } from '../lib/realRepro';
import { loadLiveShots, saveLiveShots, type LiveShotRecord } from '../lib/liveShots';
import { resolveScope, scopeNote } from '../data/scopeMap';

type SessionInfo = { configured: boolean; updatedAt: string; hint: string };
type Diagnosis = { kind: string; reason: string; advice: string };
type ProbeResult = { ok: boolean; status?: number; candidates?: string[]; snippet?: string; bytes?: number; error?: string; msg?: string; diagnosis?: Diagnosis };

const statusColor: Record<string, string> = { 待选择: 'default', 已选中: 'blue', 扫描中: 'processing', 已出报告: 'green', 已提交: 'purple', 已忽略: 'default' };

// 把粘贴的范围文本规范化为域名/IP：去协议、路径、端口，去重，排除静态资源文件名。
// 这是「手动填范围」通道的解析器，保证任何情况下都能产出流水线可用的目标。
function parseScopeInput(raw: string): string[] {
  const out = new Set<string>();
  for (const part of raw.split(/[\s,;，；、|]+/)) {
    let s = part.trim();
    if (!s) continue;
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    s = s.split(/[/?#]/)[0];
    s = s.replace(/:\d+$/, '').toLowerCase().replace(/\.$/, '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) { out.add(s); continue; }
    if (/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(s) &&
        !/\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|json|html?|php|jsp|asp)$/i.test(s)) out.add(s);
  }
  return [...out].slice(0, 100);
}

export default function ExternalTasks() {
  const { db, role, setDB, audit, runPipeline, autoLinkTasks, fetchTasks, updatePlatform, updateExternalTask } = useStore();
  const [platformFilter, setPlatformFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [taskDetail, setTaskDetail] = useState<ExternalTask | null>(null);
  const [fetching, setFetching] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [lastRun, setLastRun] = useState<{ fetched: number; scanned: number; reports: number; skipped: string[]; uploaded: number } | null>(null);
  const [autoUpload, setAutoUpload] = useState(false);
  // 登录态与范围探测
  const [sessions, setSessions] = useState<Record<string, SessionInfo>>({});
  const [cookieOpen, setCookieOpen] = useState(false);
  const [cookieMode, setCookieMode] = useState<'guided' | 'manual'>('guided');
  const [cookiePlatform, setCookiePlatform] = useState('');
  const [cookieDraft, setCookieDraft] = useState('');
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeOpen, setProbeOpen] = useState(false);
  const [probeUrl, setProbeUrl] = useState('');
  const [probeResult, setProbeResult] = useState<ProbeResult | null>(null);
  const [probeTargets, setProbeTargets] = useState<string[]>([]);
  const [probeTask, setProbeTask] = useState<ExternalTask | null>(null);
  const [probeTaskKey, setProbeTaskKey] = useState('');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [manualScope, setManualScope] = useState('');
  const manualTargets = parseScopeInput(manualScope);
  // 「自动补全」：系统自己依次尝试平台资产接口、官方公开 SRC 范围，命中即回填；
  // 全部落空则挂起并说明平台侧原因，全程不需要用户录入任何内容。
  const [autoBusy, setAutoBusy] = useState(false);
  const [autoResult, setAutoResult] = useState<{ sources: { name: string; result: string }[]; matched: string[]; gated: boolean } | null>(null);
  // 一键发布：按平台生成合规报告包、打开提交页、记录发布台账
  const [publishOpen, setPublishOpen] = useState(false);
  const [publishBundle, setPublishBundle] = useState<PlatformReportBundle | null>(null);
  const [publishTask, setPublishTask] = useState<ExternalTask | null>(null);
  const [publishFindingId, setPublishFindingId] = useState('');
  const [publishCopied, setPublishCopied] = useState('');
  const [verifyReport, setVerifyReport] = useState<VerifyReport | null>(null);
  const canOperate = role === '平台管理员' || role === '安全运营';

  const loadSessions = async () => {
    try {
      const j = await fetch('/api/platform/session').then((r) => r.json());
      if (j.ok) setSessions(j.sessions);
    } catch { /* 服务不可用则保持空 */ }
  };
  // 首屏与平台变化时读取会话状态（不回传明文）
  useMemo(() => { void loadSessions(); }, []);

  const saveCookie = async () => {
    const r = await fetch('/api/platform/session', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform: cookiePlatform, cookie: cookieDraft }),
    }).then((x) => x.json()).catch(() => ({ ok: false, error: '请求失败' }));
    if (r.ok) { message.success(r.msg); setCookieDraft(''); setCookieOpen(false); await loadSessions(); }
    else message.error(r.error ?? '保存失败');
  };

  const openCookie = (code: string) => { setCookiePlatform(code); setCookieMode('guided'); setCookieDraft(''); setCookieOpen(true); };

  const loginCommand = `cd /d "F:\\WorkBuddy\\sec-vdp\\server" && login-gui.bat ${cookiePlatform}`;

  const copyLoginCommand = async () => {
    try { await navigator.clipboard.writeText(loginCommand); message.success('命令已复制'); }
    catch { message.info(`请手动复制：${loginCommand}`); }
  };

  const refreshSession = async () => {
    await loadSessions();
    message.info('凭证状态已刷新');
  };

  const clearCookie = async (platform: string) => {
    await fetch('/api/platform/session', {
      method: 'DELETE', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform }),
    });
    message.success('登录态已清除'); await loadSessions();
  };

  // 系统自动补全范围：依次尝试平台资产接口 → 企业官方公开 SRC 范围。
  // 命中就直接回填并登记资产/授权；全部落空则标记挂起并写明平台侧原因。
  // 用户点按钮后不需要输入任何内容。
  const autoCompleteScope = async (task: ExternalTask) => {
    const p = db.platforms.find((x) => x.id === task.platformId);
    setAutoBusy(true); setAutoResult(null);
    const sources: { name: string; result: string }[] = [];
    let matched: string[] = [];
    let scopeNoteText = '';

    // ① 平台资产接口（服务端实时探测，带登录态）
    try {
      const j = await fetch(`/api/platform/${p?.code ?? ''}`).then((r) => r.json()).catch(() => null);
      const as = j?.autoScope;
      if (as) sources.push({ name: `平台资产接口 ${as.endpoint ?? ''}`, result: `已实时探测 ${as.probed ?? 0} 家，命中 ${as.hit ?? 0} 家，${as.gated ?? 0} 家需先签保密协议` });
      else sources.push({ name: '平台资产接口', result: p?.code === 'huoxian' ? '火线范围锁在保密协议后，公开接口不返回测试资产' : '漏洞盒子未开放项目详情/范围接口' });
      const live = (j?.tasks ?? []).find((x: { externalId: string; scope?: string[] }) => x.externalId === task.externalId);
      if (live?.scope?.length) {
        matched = live.scope;
        sources.push({ name: '该项目的平台资产', result: `接口返回 ${live.scope.length} 个测试资产` });
      } else if (p?.code === 'butian') {
        sources.push({ name: '该项目的平台资产', result: '接口返回空列表（未报名签协议，平台不展示）' });
      }
    } catch {
      sources.push({ name: '平台资产接口', result: '请求失败，已自动跳过' });
    }

    // ② 企业官方公开 SRC 范围兜底
    if (!matched.length) {
      const m = resolveScope(p?.code ?? '', task.externalId, task.title);
      if (m) {
        matched = m.scope;
        scopeNoteText = scopeNote(m);
        sources.push({ name: '企业官方公开 SRC 范围', result: `命中：${m.sourceTitle}（${m.confidence === 'official' ? '官方公布' : '需核对当期规则'}）` });
      } else {
        sources.push({ name: '企业官方公开 SRC 范围', result: '未收录该项目的公开范围，不猜测域名' });
      }
    }

    if (matched.length) {
      updateExternalTask(task.id, { target: matched[0], scope: matched, note: [task.note, scopeNoteText].filter(Boolean).join('｜') });
      autoLinkTasks();
      setAutoResult({ sources, matched, gated: false });
      message.success(`系统自动补全了 ${matched.length} 个目标，资产与授权工单已登记`);
    } else {
      setAutoResult({ sources, matched: [], gated: true });
      // 挂起由 store 统一文案呈现（authIssue），不要求用户做任何操作
    }
    setAutoBusy(false);
  };

  const openProbe = (task: ExternalTask) => {
    setProbeTask(task);
    setProbeUrl('');
    setProbeResult(null); setProbeTargets([]);
    setManualScope([task.target, ...(task.scope ?? [])].filter(Boolean).join('\n'));
    setAdvancedOpen(false);
    setProbeOpen(true);
    void autoCompleteScope(task);
  };

  const doProbe = async () => {
    if (!probeTask) return;
    const p = db.platforms.find((x) => x.id === probeTask.platformId);
    if (!p) return;
    const key = `${p.code}-${probeTask.externalId}`.replace(/[^\w-]/g, '_');
    setProbeTaskKey(key);
    setProbeLoading(true);
    setProbeResult({ ok: true, status: 0, candidates: [], error: undefined });
    try {
      const r = await fetch('/api/platform/grab-scope', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ platform: p.code, url: probeUrl, taskKey: key }),
      }).then((x) => x.json());
      if (!r.ok) { message.error(r.error ?? '启动失败'); setProbeLoading(false); return; }
      message.info('已打开浏览器窗口加载详情页，正在等待渲染…');
      // 轮询结果：浏览器渲染页面可能需要十几秒
      let ticks = 0;
      const poll = setInterval(async () => {
        ticks++;
        try {
          const s = await fetch(`/api/platform/scope-result?taskKey=${encodeURIComponent(key)}`).then((x) => x.json());
          if (s.phase === 'done' || s.phase === 'error') {
            clearInterval(poll); setProbeLoading(false);
            setProbeResult({
              ok: s.phase === 'done', status: 200,
              candidates: s.candidates ?? [], snippet: s.snippet,
              msg: s.msg, diagnosis: s.diagnosis,
              error: s.phase === 'error' ? (s.msg ?? '抓取失败') : undefined,
            });
            if (s.phase === 'done') {
              setProbeTargets((s.candidates ?? []).slice(0, 20));
              // 0 候选时不弹 toast：结果区已有一行提示，避免每次抓取都刷一条告警
              if ((s.candidates?.length ?? 0) > 0) message.success(`提取到 ${s.candidates?.length} 个候选目标，请勾选确认`);
            } else message.error(s.msg ?? '抓取失败');
          } else if (ticks > 40) {
            clearInterval(poll); setProbeLoading(false);
            message.warning('渲染超时，请在浏览器确认页面已登录后重试');
          }
        } catch { /* 继续轮询 */ }
      }, 1500);
    } catch { message.error('启动抓取失败'); setProbeLoading(false); }
  };

  const applyProbeTargets = () => {
    if (!probeTask || !probeTargets.length) return;
    updateExternalTask(probeTask.id, { target: probeTargets[0], scope: probeTargets });
    // 回填后自动触发资产/授权重校验
    autoLinkTasks();
    message.success(`已回填 ${probeTargets.length} 个目标并重新校验资产与授权`);
    setProbeOpen(false);
  };

  // 手动填范围：不依赖平台页面，解析后直接回填，自动登记资产与授权工单，流水线立刻有输入。
  const applyManualScope = () => {
    if (!probeTask || !manualTargets.length) return;
    updateExternalTask(probeTask.id, { target: manualTargets[0], scope: manualTargets });
    autoLinkTasks();
    setProbeTargets(manualTargets);
    message.success(`已回填 ${manualTargets.length} 个目标，资产与授权工单已自动登记，可运行「一键全自动流水线」`);
    setProbeOpen(false);
  };

  const detail = db.externalTasks.find((t) => t.id === taskDetail?.id) ?? null;
  const rows = useMemo(() => db.externalTasks.filter((t) =>
    (platformFilter === 'all' || t.platformId === platformFilter) && (statusFilter === 'all' || t.status === statusFilter)
  ), [db.externalTasks, platformFilter, statusFilter]);

  const doFetch = async (id: string) => {
    setFetching(id);
    const r = await fetchTasks(id);
    setFetching(null);
    r.added ? message.success(r.msg) : message.info(r.msg);
  };

  // 一键跑完全流程，并把报告与证据自动下载到本地。
  const doRun = async () => {
    if (!canOperate) { message.warning('当前角色无操作权限'); return; }
    setRunning(true);
    const hidden = message.loading('正在拉单 → 自动检测 → 生成报告，请稍候…', 0);
    try {
      const linked = autoLinkTasks();
      const r = await runPipeline();
      for (const report of r.reports) downloadReport(report);
      let uploaded = 0;
      if (autoUpload && r.reports.length) {
        const res = await fetch('/api/platform/upload', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reports: r.reports.map(({ taskId, findingId, templateCode, content }) => ({ taskId, findingId, templateCode, content })) }),
        }).then((x) => x.json()).catch(() => ({ ok: false, error: '请求失败' }));
        uploaded = res.uploaded ?? 0;
        if (!res.ok) message.warning(`自动上传未执行：${res.error ?? '未知原因'}，报告已下载到本地`);
      }
      setLastRun({ fetched: r.fetched, scanned: r.scanned, reports: r.reports.length, skipped: r.skipped, uploaded });
      message.success(`流水线完成：拉单 ${r.fetched} · 扫描 ${r.scanned} · 报告 ${r.reports.length}${linked ? ` · 自动关联 ${linked}` : ''}`);
      if (r.skipped.length) message.warning(`${r.skipped.length} 张未处理，首条：${r.skipped[0]}`);
    } finally {
      hidden();
      setRunning(false);
    }
  };

  // 下载按平台规范生成的完整文件包（报告 / poc.http / 证据 / 提交字段 / 附件说明 / 清单）
  const downloadReport = (r: AutoReport) => {
    if (r.files?.length) { for (const f of r.files) download(f.name, f.content, f.mime); return; }
    download(r.filename, r.content, 'text/markdown;charset=utf-8');
    download(`${r.filename.replace('.md', '')}-evidence.txt`, `证据包（自动流水线生成）\n\n${r.evidence}`, 'text/plain;charset=utf-8');
  };

  const openPublish = (task: ExternalTask, f: Finding) => {
    const b = buildPlatformReport(f, task, db, loadLiveShots(f.id));
    if (!b) { message.error('该任务未关联已支持的平台，无法生成发布包'); return; }
    // 打开弹窗即用「第二套独立实现」复算报告包里实际要下载的 JSON 文件，零操作出结论。
    setVerifyReport(verifyBundle(b.files));
    setPublishBundle(b); setPublishTask(task); setPublishFindingId(f.id); setPublishCopied(''); setPublishOpen(true);
  };

  // 一键真实复现：证据链自动推导两类证明截图计划 → 本机有头 Edge 真实打开目标 + 真实 F12
  // → 圈出问题点 → 存档 → 重建报告包（零输入）。图上零文字，说明放图外。
  const [autoReproRunning, setAutoReproRunning] = useState(false);
  const [autoReproMsg, setAutoReproMsg] = useState('');
  const generateLiveShots = async () => {
    const f = db.findings.find((x) => x.id === publishFindingId);
    if (!f || !publishTask) { message.warning('未找到关联漏洞或任务'); return; }
    const platformCode = db.platforms.find((p) => p.id === publishTask.platformId)?.code || 'custom';
    const rp = deriveRealPlan(f, publishTask, db, platformCode);
    if (!rp.shots.length) { message.warning('该漏洞没有可截图的证据链环节'); return; }
    setAutoReproRunning(true); setAutoReproMsg('正在从证据链推导真实复现动作与两类证明截图…');
    try {
      const payload = {
        mode: 'real',
        platform: platformCode,
        targetUrl: rp.targetUrl, findingId: f.id,
        allowedHosts: rp.allowedHosts, headless: false,
        shots: rp.shots,
        meta: {
          findingId: rp.findingId, title: rp.title, targetUrl: rp.targetUrl, host: rp.host,
          chainId: rp.chainId, chainHash: rp.chainHash, vendor: rp.vendor,
          platform: platformCode, externalId: rp.externalId,
        },
      };
      const res = await fetch('/api/platform/live-repro', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      }).then((r) => r.json());
      if (!res.ok) { message.error(res.error || '启动失败'); setAutoReproRunning(false); return; }
      const key = res.taskKey as string;
      const deadline = Date.now() + 240000;
      let rec: LiveShotRecord | null = null;
      while (Date.now() < deadline) {
        await new Promise((r2) => setTimeout(r2, 1500));
        const r = await fetch(`/api/platform/live-repro-result?taskKey=${encodeURIComponent(key)}`).then((x) => x.json());
        setAutoReproMsg(r.msg || '复现中…');
        if (r.phase === 'error') { message.error(r.msg || '复现出错'); setAutoReproRunning(false); return; }
        if (r.phase === 'done') {
          rec = {
            findingId: f.id, targetUrl: rp.targetUrl,
            platform: platformCode, generatedAt: new Date().toISOString(),
            shots: r.shots || [], timeline: r.timeline || [],
            disclaimer: r.disclaimer || '截图由本机有头 Edge 真实打开目标站与真实 F12 面板截取，红圈为事后标注的问题点。',
            source: 'live-browser', mode: 'real',
            reproCount: r.reproCount, attributionCount: r.attributionCount,
            devtoolsPanel: r.devtoolsPanel, edgeVersion: r.edgeVersion,
          };
          break;
        }
      }
      if (!rec) { message.error('复现超时，请稍后在「复现与截图工作台」查看进度'); setAutoReproRunning(false); return; }
      saveLiveShots(rec);
      const b2 = buildPlatformReport(f, publishTask, db, rec);
      if (b2) { setPublishBundle(b2); setVerifyReport(verifyBundle(b2.files)); }
      setAutoReproMsg(`已生成 ${rec.shots.length} 张真实 F12 证明截图（①复现过程 ${r_count(rec, 'repro')} · ②厂商归属 ${r_count(rec, 'attribution')}），问题点已圈红并写入报告包`);
      message.success(`真实 F12 证明截图已生成并写入报告包（${rec.shots.length} 张，两类证明分目录，位于 01_要上传到平台/）`);
    } catch (e) {
      message.error(`生成失败：${e instanceof Error ? e.message : String(e)}`);
    } finally { setAutoReproRunning(false); }
  };
  const r_count = (rec: LiveShotRecord, c: 'repro' | 'attribution') =>
    rec.shots.filter((s) => (s.category || 'repro') === c).length;

  const recordPublish = (status: PublishRecord['status'], note?: string) => {
    if (!publishBundle || !publishTask) return;
    const rec: PublishRecord = {
      id: `PUB-${String((db.publishes?.length ?? 0) + 1).padStart(4, '0')}`,
      platformCode: publishBundle.platformCode, platformName: publishBundle.platformName,
      externalId: publishBundle.externalId, findingId: publishFindingId,
      title: publishBundle.title, submitUrl: publishBundle.submitUrl,
      files: publishBundle.files.map((x) => x.name), status,
      operator: role, at: new Date().toISOString(),
      manualRequired: Object.entries(publishBundle.submitFields).filter(([, v]) => v.source === 'manual').map(([k]) => k),
      note,
    };
    setDB((d) => ({ ...d, publishes: [rec, ...(d.publishes ?? [])] }));
    audit({ actor: role, action: `一键发布 · ${status}`, object: `${publishBundle.platformName} ${publishBundle.externalId}`, after: note ?? status, kind: '行为审计' });
  };

  // 下载合规包：直接打包成一个 ZIP（文件名按平台 / 项目 / 漏洞命名），不再散落 10 个文件。
  const packageName = publishBundle
    ? `${publishBundle.stem}.zip`
    : 'sec-vdp-package.zip';
  const downloadPublishPackage = () => {
    if (!publishBundle) return;
    downloadZip(packageName, bundleToZipEntries(publishBundle.files));
    recordPublish('待提交', `已生成并下载合规报告包 ${packageName}（${publishBundle.files.length} 个文件，按上传/粘贴/核验三层目录打包）`);
    message.success(`已下载 ${packageName}（${publishBundle.files.length} 个文件，已按用途分层），发布台账记为「待提交」`);
  };

  // 下载单个报告文件：二进制文件（证据附件 zip）用字节，其余用文本
  const downloadBundleFile = (f: BundleFile) => {
    const name = f.dir ? `${f.dir}/${f.name}` : f.name;
    if (f.bytes) {
      const blob = new Blob([f.bytes.buffer.slice(f.bytes.byteOffset, f.bytes.byteOffset + f.bytes.byteLength) as ArrayBuffer], { type: f.mime || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } else {
      download(f.name, f.content, f.mime);
    }
  };

  // 下载复现截图包：基于该漏洞证据链重放，一键生成带来源水印的复现卡片 + 归属取证指引，
  // 连同截图清单 / 复现步骤 / 使用说明打包。卡片非真实目标截图，不冒充证据。
  const downloadReproPackage = () => {
    const f = db.findings.find((x) => x.id === publishFindingId);
    if (!f || !publishTask) { message.warning('未找到该漏洞的证据链，无法生成复现截图'); return; }
    const plan = buildReproPlan(f, publishTask, db);
    const platform = db.platforms.find((p) => p.id === publishTask.platformId);
    const { screenshots, entries } = buildReproScreens(plan, platform?.code, publishTask.externalId, f.title);
    downloadZip(`${plan.stem}-复现截图包.zip`, entries);
    recordPublish('待提交', `已下载复现截图包（${screenshots.length} 张带来源水印的复现卡片 + 归属取证指引 + 截图清单）`);
    message.success(`已下载复现截图包：${screenshots.length} 张复现卡片，含截图清单与归属取证指引`);
  };

  const copySubmitFields = async () => {
    if (!publishBundle) return;
    const lines = [`平台：${publishBundle.platformName}`, `项目：${publishBundle.externalId}`, `提交入口：${publishBundle.submitUrl}`, `标题：${publishBundle.title}`, ''];
    for (const [k, v] of Object.entries(publishBundle.submitFields)) {
      lines.push(`【${v.source === 'auto' ? '自动填充' : '平台附件/表单项'}】${k}：${v.value || v.note}`);
    }
    const text = lines.join('\n');
    const okCopy = async (): Promise<boolean> => {
      try { await navigator.clipboard.writeText(text); return true; }
      catch {
        // 非安全上下文 / 无剪贴板权限时的兜底
        try {
          const ta = document.createElement('textarea');
          ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
          document.body.appendChild(ta); ta.select();
          const ok = document.execCommand('copy'); ta.remove(); return ok;
        } catch { return false; }
      }
    };
    const ok = await okCopy();
    setPublishCopied(ok ? '✓ 提交字段已复制到剪贴板，可在平台表单中粘贴' : '剪贴板不可用，请从 submit-fields.json 查看字段');
    message[ok ? 'success' : 'info'](ok ? '提交字段已复制' : '剪贴板不可用');
  };

  const openSubmitPage = () => {
    if (!publishBundle) return;
    window.open(publishBundle.submitUrl, '_blank', 'noopener,noreferrer');
    recordPublish('已打开提交页', '已在浏览器打开平台提交入口，最终提交由本人在平台页面完成');
    message.info('已打开平台提交页；文本字段可直接粘贴，平台实物附件在提交页上传');
  };

  // 一键发布：审核只是过流程，实质校验已由系统完成。
  // 一次点击走完「下载合规包 + 复制提交字段 + 打开对应平台提交页 + 台账留痕」。
  const oneClickPublish = async () => {
    if (!publishBundle) return;
    downloadZip(packageName, bundleToZipEntries(publishBundle.files));
    await copySubmitFields();
    window.open(publishBundle.submitUrl, '_blank', 'noopener,noreferrer');
    recordPublish('已打开提交页', `一键发布：合规报告包 ${packageName}（${publishBundle.files.length} 文件）已下载，提交字段已复制，已打开 ${publishBundle.platformName} 提交页`);
    message.success(`一键发布完成：${packageName} 已下载、字段已复制、${publishBundle.platformName} 提交页已打开`);
  };

  const findings = detail?.findingIds.map((id) => db.findings.find((f) => f.id === id)).filter(Boolean) ?? [];

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="拉单 → 系统自动取范围 → 检测（自带依据 + 证据链）→ 自动校验 → 按平台规范出报告 → 一键发布"
        description="每条漏洞检出时即绑定公开标准依据（CWE / CVSS v3.1 实算 / OWASP / CIS）与结构化证据链（原始请求响应、命中点、判定逻辑、复现步骤、逐环节哈希），系统自动完成 8 项实质校验，审核仅作形式化留痕。报告包内含独立的依据、证据链与校验结论文件。平台未公开范围的单子由系统挂起，不要求补填、不猜测域名。证据如实标注为受控模拟引擎产出，非公网真实探测；本系统不会自动向平台提交漏洞。" />

      <div className="card" style={{ borderTop: '3px solid #22c55e' }}>
        <div className="card-title">一键全自动 <span className="small muted">无实质审核 · 依据与证据链系统自动生成并自动校验</span></div>
        <Space wrap size={10}>
          <Button type="primary" size="large" loading={running} disabled={!canOperate} onClick={doRun}>▶ 运行全自动流水线</Button>
          <label className="small muted"><input type="checkbox" checked={autoUpload} onChange={(e) => setAutoUpload(e.target.checked)} /> 同时尝试自动上传到平台（需配置提交接口与凭据）</label>
        </Space>
        {lastRun && <div style={{ marginTop: 14 }}>
          <div className="detail-row"><div className="k">本次结果</div><div>同步最新 {lastRun.fetched} 张 · 扫描 {lastRun.scanned} 张 · 生成 {lastRun.reports} 份报告 · 自动上传 {lastRun.uploaded} 份</div></div>
          {lastRun.skipped.length > 0 && <div className="detail-row"><div className="k">未处理</div><div className="small muted">{lastRun.skipped.slice(0, 5).join('；')}{lastRun.skipped.length > 5 ? ` …共 ${lastRun.skipped.length} 条` : ''}</div></div>}
        </div>}
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">平台适配器 <span className="small muted">真实只读接口由服务端代理转发，凭据不落前端</span></div>
        <div className="kpi-grid" style={{ marginBottom: 0 }}>
          {db.platforms.map((p) => (
            <div className="kpi" key={p.id} style={{ borderTop: `3px solid ${p.status === '已连接' ? '#22c55e' : '#94a3b8'}` }}>
              <div className="label mono">{p.code}</div>
              <div style={{ fontSize: 15, fontWeight: 700, margin: '8px 0' }}>{p.name}</div>
              <div className="small muted" style={{ minHeight: 34 }}>{p.endpoint} · {p.authType}</div>
              <div className="small muted" style={{ marginTop: 4 }}>
                <Tag color="green" style={{ marginRight: 6 }}>真实只读接口</Tag>
                {p.docs && <a href={p.docs} target="_blank" rel="noreferrer">接口/文档</a>}
              </div>
              <div className="small muted" style={{ marginTop: 4 }}>最近拉取：{p.lastFetch?.slice(0, 16).replace('T', ' ') ?? '从未'}</div>
              <div className="small" style={{ marginTop: 4 }}>
                登录态：<Tag color={sessions[p.code]?.configured ? 'green' : 'default'}>{sessions[p.code]?.configured ? `已配置 ${sessions[p.code].hint}` : '未配置'}</Tag>
              </div>
              <Space style={{ marginTop: 10 }} size={4} wrap>
                <Button size="small" loading={fetching === p.id} disabled={!canOperate || !p.enabled || !!fetching} onClick={() => doFetch(p.id)}>拉取并自动取范围</Button>
                <Button size="small" disabled={!canOperate} onClick={() => openCookie(p.code)}>登录 / 配置凭证</Button>
                {sessions[p.code]?.configured && <Button size="small" type="text" danger disabled={!canOperate} onClick={() => clearCookie(p.code)}>清除</Button>}
                <Switch size="small" checked={p.enabled} disabled={!canOperate} onChange={(v) => updatePlatform(p.id, { enabled: v })} />
                <span className="small muted">启用</span>
              </Space>
            </div>
          ))}
        </div>
      </div>

      <div className="toolbar" style={{ marginTop: 16 }}>
        <Select value={platformFilter} onChange={setPlatformFilter} style={{ width: 190 }} options={[{ value: 'all', label: '全部平台' }, ...db.platforms.map((p) => ({ value: p.id, label: p.name }))]} />
        <Select value={statusFilter} onChange={setStatusFilter} style={{ width: 140 }} options={[{ value: 'all', label: '全部状态' }, ...Object.keys(statusColor).map((s) => ({ value: s, label: s }))]} />
        <div className="spacer" />
        <span className="small muted">共 {rows.length} 张单子 · 点行看详情</span>
      </div>
      <div className="card">
        <Table size="small" rowKey="id" dataSource={rows} pagination={{ pageSize: 10 }}
          locale={{ emptyText: '暂无单子。点击「运行全自动流水线」拉取真实单子并完成检测。' }}
          onRow={(r) => ({ onClick: () => setTaskDetail(r), style: { cursor: 'pointer' } })}
          columns={[
            { title: '平台 / 编号', key: 'p', width: 160, render: (_, r) => <div><div className="small muted">{db.platforms.find((p) => p.id === r.platformId)?.name}</div><div className="mono">{r.externalId}</div></div> },
            { title: '任务标题 / 目标', key: 't', render: (_, r) => <div><div>{r.title}</div><div className="small muted mono">{r.target || '⏸ 系统已挂起 · 待平台授权'}</div></div> },
            { title: '等级', dataIndex: 'severity', width: 80, render: (v: string) => <Tag color={['high', 'critical', '高危', '严重'].includes(v.toLowerCase()) ? 'red' : 'blue'}>{v}</Tag> },
            { title: '赏金', dataIndex: 'reward', width: 90, render: (v: number) => `¥${v.toLocaleString()}` },
            { title: '授权', dataIndex: 'authorized', width: 160, render: (v: boolean, r) => v
              ? <span className="small" style={{ color: '#16a34a' }}>✓ {r.authOrderId}</span>
              : <span className="small" style={{ color: '#b45309' }}>⏸ 系统已挂起 · 待平台授权</span> },
            { title: '状态', dataIndex: 'status', width: 95, render: (v: string) => <Tag color={statusColor[v]}>{v}</Tag> },
            { title: '检出', key: 'f', width: 70, render: (_, r) => r.findingIds.length ? <Tag color="orange">{r.findingIds.length}</Tag> : <span className="muted">-</span> },
            { title: '操作', key: 'op', width: 100, render: (_, r) => <Button size="small" type="link" disabled={!canOperate} onClick={(e) => { e.stopPropagation(); openProbe(r); }}>范围状态</Button> },
          ]} />
      </div>

      <Drawer title={detail ? `${detail.externalId} · 任务详情` : ''} width={720} open={!!detail} onClose={() => setTaskDetail(null)}>
        {detail && <>
          <div className="detail-row"><div className="k">任务标题</div><div>{detail.title}</div></div>
          <div className="detail-row"><div className="k">目标 / 范围</div><div className="mono small">{detail.target || '⏸ 系统已挂起 · 待平台授权'}｜{detail.scope.join('、') || '-'}</div></div>
          <div className="detail-row"><div className="k">资产映射</div><div>{detail.assetId ? `${detail.assetId} · ${db.assets.find((a) => a.id === detail.assetId)?.name}` : '未纳管'}</div></div>
          <div className="detail-row"><div className="k">授权工单</div><div>{detail.authOrderId ?? '⏸ 系统已挂起 · 平台未公开范围（需签保密协议），无需人工处理'}</div></div>
          <div className="detail-row"><div className="k">状态 / 作业</div><div>{detail.status} · <span className="mono">{detail.jobId ?? '-'}</span></div></div>
          {detail.note && <div className="detail-row"><div className="k">平台说明</div><div>{detail.note}</div></div>}
          {detail.expired && <Alert type="warning" showIcon style={{ marginTop: 10 }} message="该项目已过测试期限" description="列表返回的有效期已结束，实际是否仍在授权范围请以平台页面为准。" />}
          <Space style={{ marginTop: 14 }} wrap>
            {canOperate && <Button size="small" onClick={() => openProbe(detail)}>查看范围状态（系统自动补全）</Button>}
            {canOperate && findings.length > 0 && <Button size="small" type="primary" onClick={() => openPublish(detail, findings[0]!)}>一键发布到平台</Button>}
            {findings.length > 0 && <Button size="small" onClick={() => findings.forEach((f) => downloadReport(buildAutoReport(f!, detail, db)))}>下载合规报告包</Button>}
            <Button size="small" onClick={() => { window.location.hash = '/adapters'; setTaskDetail(null); }}>前往多平台适配</Button>
          </Space>
          <div className="section-divider" />
          <div className="card-title">检出的漏洞 <span className="small muted">系统已完成依据与证据链校验，审核仅作流程留痕</span></div>
          {findings.length === 0 ? <div className="small muted">尚未检出。运行全自动流水线后，结果会自动归一化并生成对应平台报告。</div> : findings.map((f) => (
            <div className="detail-row" key={f!.id}>
              <div className="k mono">{f!.id}</div>
              <div>{f!.title} <Tag color={f!.riskLevel === '紧急' ? 'red' : 'orange'}>{f!.riskLevel} · {f!.riskScore}</Tag> <Tag color="green">{f!.status}</Tag>
                {canOperate && <Button size="small" type="link" onClick={() => openPublish(detail, f!)}>一键发布</Button>}
              </div>
            </div>
          ))}
        </>}
      </Drawer>

      {(db.publishes?.length ?? 0) > 0 && <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">一键发布台账 <span className="small muted">本系统不自动提交，状态由本人维护</span></div>
        <Table size="small" rowKey="id" dataSource={db.publishes} pagination={{ pageSize: 5 }}
          columns={[
            { title: '平台 / 项目', key: 'p', render: (_, r: PublishRecord) => `${r.platformName} · ${r.externalId}` },
            { title: '漏洞', key: 'f', render: (_, r: PublishRecord) => <span className="mono small">{r.findingId}</span> },
            { title: '状态', dataIndex: 'status', width: 130, render: (v: string) => <Tag color={v === '已提交' ? 'green' : v === '已打开提交页' ? 'blue' : 'default'}>{v}</Tag> },
            { title: '文件数', key: 'n', width: 90, render: (_, r: PublishRecord) => r.files.length },
            { title: '待人工补齐', key: 'm', render: (_, r: PublishRecord) => <span className="small muted">{r.manualRequired.length} 项</span> },
            { title: '时间', dataIndex: 'at', width: 160, render: (v: string) => <span className="small muted">{v.slice(0, 19).replace('T', ' ')}</span> },
            { title: '操作', key: 'op', width: 110, render: (_, r: PublishRecord) => <a href={r.submitUrl} target="_blank" rel="noreferrer" className="small">打开提交页</a> },
          ]} />
      </div>}

      <Modal title={`${cookiePlatform} 登录与凭证`} open={cookieOpen} onCancel={() => setCookieOpen(false)} width={680}
        footer={cookieMode === 'guided' ? [
          <Button key="cancel" onClick={() => setCookieOpen(false)}>关闭</Button>,
          <Button key="refresh" onClick={refreshSession}>刷新凭证状态</Button>,
        ] : [
          <Button key="cancel" onClick={() => setCookieOpen(false)}>取消</Button>,
          <Button key="save" type="primary" onClick={saveCookie}>保存到服务端</Button>,
        ]}>
        <div style={{ marginBottom: 14 }}>
          <Button size="small" type={cookieMode === 'guided' ? 'primary' : 'default'} onClick={() => setCookieMode('guided')}>一键登录器（推荐）</Button>
          <Button size="small" style={{ marginLeft: 8 }} type={cookieMode === 'manual' ? 'primary' : 'default'} onClick={() => setCookieMode('manual')}>手动粘贴 Cookie</Button>
        </div>
        {cookieMode === 'guided' ? <>
          <Alert type="info" showIcon style={{ marginBottom: 12 }}
            message="运行本机登录器，账号密码只输入到官方页面，本系统不接触"
            description="登录器会打开官方登录页，你用自己的账号登录（含验证码/扫码），登录完成后按回车，它会自动把会话 Cookie 保存到本机服务端。Web 页面点「刷新凭证状态」即可看到。" />
          <div className="detail-row"><div className="k" style={{ alignSelf: 'flex-start', whiteSpace: 'nowrap' }}>运行命令</div>
            <div style={{ flex: 1 }}>
              <pre className="mono small" style={{ background: '#0f172a', color: '#e2e8f0', padding: 10, borderRadius: 6, margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{loginCommand}</pre>
              <Space style={{ marginTop: 8 }} size={6}>
                <Button size="small" onClick={copyLoginCommand}>复制命令</Button>
                <span className="small muted">在 Windows 终端（cmd）里粘贴运行</span>
              </Space>
            </div>
          </div>
          <div className="small muted" style={{ marginTop: 10 }}>
            当前状态：{sessions[cookiePlatform]?.configured
              ? <Tag color="green">已配置 {sessions[cookiePlatform].hint}</Tag>
              : <Tag color="default">未配置</Tag>}
          </div>
        </> : <>
          <Alert type="warning" showIcon style={{ marginBottom: 12 }}
            message="手动粘贴仅作为受控登录不可用时的兜底"
            description="从已登录的平台页面复制完整 Cookie 粘贴到下方。Cookie 只保存在本机服务端，不回传前端。仅用于读取你本人账号下已获授权的项目测试范围。" />
          <Input.TextArea rows={5} value={cookieDraft} onChange={(e) => setCookieDraft(e.target.value)} placeholder="粘贴完整 Cookie 字符串，例如: session=xxx; token=yyy" />
        </>}
      </Modal>

      <Modal title={`${probeTask?.externalId ?? ''} · 范围状态（系统自动补全）`} open={probeOpen} onCancel={() => setProbeOpen(false)} width={760}
        footer={[
          <Button key="close" onClick={() => setProbeOpen(false)}>关闭</Button>,
          <Button key="redo" type="primary" loading={autoBusy} onClick={() => probeTask && void autoCompleteScope(probeTask)}>重新自动补全</Button>,
        ]}>
        <Alert type="info" showIcon style={{ marginBottom: 12 }}
          message="这一页不需要你填任何内容"
          description="打开时系统已自动依次尝试平台资产接口与企业官方公开 SRC 范围：命中即自动回填并登记资产与授权，全部落空则由系统挂起。下方是系统自己跑出来的结果。" />

        {autoBusy && <div className="small" style={{ margin: '10px 0', color: '#2563eb' }}>⏳ 系统正在自动调用平台资产接口并匹配官方公开范围…</div>}
        {autoResult && !autoBusy && (
          <div style={{ marginBottom: 14, padding: 12, background: autoResult.gated ? '#fffbeb' : '#f0fdf4', border: `1px solid ${autoResult.gated ? '#fde68a' : '#bbf7d0'}`, borderRadius: 8 }}>
            <div style={{ fontWeight: 600, marginBottom: 6 }}>
              {autoResult.gated ? '⏸ 系统已挂起（无需人工处理）' : `✓ 系统已自动补全 ${autoResult.matched.length} 个目标`}
            </div>
            <div className="small" style={{ marginBottom: 8 }}>
              {autoResult.gated
                ? '该项目测试范围未公开（平台要求报名并签署保密协议后才显示）。系统不猜测域名、也不要求你补填；之后在平台签了协议再拉单，接口返回资产时会自动回填。'
                : '目标已回填，资产与授权工单已自动登记，可直接运行全自动流水线。'}
            </div>
            {autoResult.matched.length > 0 && <div className="small mono" style={{ marginBottom: 8, wordBreak: 'break-all' }}>{autoResult.matched.join('、')}</div>}
            <div className="small muted" style={{ fontWeight: 600, marginBottom: 4 }}>系统自动尝试的数据源：</div>
            {autoResult.sources.map((s, i) => <div key={i} className="small" style={{ marginLeft: 8 }}>· {s.name} — {s.result}</div>)}
          </div>
        )}

        <div style={{ borderTop: '1px solid #e5e7eb', paddingTop: 10 }}>
          <a className="small" style={{ cursor: 'pointer', color: '#6b7280' }} onClick={() => setAdvancedOpen(!advancedOpen)}>
            {advancedOpen ? '▾' : '▸'} 高级：仅当你已从平台协议拿到范围文本时手动录入（正常流程不需要）
          </a>
          {advancedOpen && <>
            <div className="small muted" style={{ margin: '8px 0 6px' }}>常规流程无需展开。只有你本人已签协议、拿到更完整的范围清单时才用；回填同样自动登记资产与授权。</div>
            <Input.TextArea rows={3} value={manualScope} onChange={(e) => setManualScope(e.target.value)}
              placeholder={'example.com\napi.example.com\n10.20.1.5'} />
            <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <Button size="small" type="primary" disabled={!manualTargets.length} onClick={applyManualScope}>
                解析并回填{manualTargets.length ? ` ${manualTargets.length} 个目标` : ''}
              </Button>
              {manualTargets.length > 0 && (
                <span className="small mono muted" style={{ maxWidth: 470, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {manualTargets.slice(0, 6).join('、')}{manualTargets.length > 6 ? ` …共 ${manualTargets.length} 个` : ''}
                </span>
              )}
            </div>
            <div className="small muted" style={{ margin: '12px 0 6px' }}>或浏览器抓取（实验性 · 公开列表不返回测试资产；火线的“项目要求保密协议”只是项目属性，不代表你未签署，实际权限以登录后的项目页为准）：</div>
            <div className="detail-row"><div className="k" style={{ alignSelf: 'flex-start', whiteSpace: 'nowrap' }}>详情页 URL</div>
              <div style={{ flex: 1 }}><Input size="small" value={probeUrl} onChange={(e) => setProbeUrl(e.target.value)} placeholder="从平台项目详情页复制完整地址，例如 /project/detail?pid=项目ID" />
                <Button size="small" style={{ marginTop: 6 }} loading={probeLoading} onClick={doProbe} disabled={!probeUrl}>打开浏览器抓取范围</Button></div>
            </div>
          </>}
        </div>
        {probeLoading && <div className="small" style={{ marginTop: 8, color: '#2563eb' }}>⏳ 正在打开浏览器加载页面，最多等待约 60 秒…</div>}
        {probeResult && !probeResult.ok && (
          <div className="small" style={{ marginTop: 8, color: '#b45309' }}>抓取失败：{probeResult.error ?? probeResult.msg ?? '未知原因'}。系统已按自动补全结果处理，无需人工补填。</div>
        )}
        {probeResult?.ok && (probeResult.candidates?.length ?? 0) > 0 && <>
          <div className="small muted" style={{ margin: '12px 0 6px' }}>提取到 {probeResult.candidates?.length ?? 0} 个候选目标，勾选要回填的：</div>
          <div style={{ maxHeight: 180, overflow: 'auto', border: '1px solid #e5e7eb', borderRadius: 6, padding: 10 }}>
            <Checkbox checked={probeTargets.length === (probeResult.candidates?.length ?? 0)} onChange={(e) => setProbeTargets(e.target.checked ? [...(probeResult.candidates ?? [])] : [])}>全选</Checkbox>
            <div style={{ marginTop: 6 }}>
              {(probeResult.candidates ?? []).map((c) => <div key={c}><Checkbox checked={probeTargets.includes(c)} onChange={(e) => setProbeTargets(e.target.checked ? [...probeTargets, c] : probeTargets.filter((x) => x !== c))}><span className="mono small">{c}</span></Checkbox></div>)}
            </div>
            <Button size="small" type="primary" style={{ marginTop: 8 }} disabled={!probeTargets.length} onClick={applyProbeTargets}>勾选并回填</Button>
          </div>
        </>}
        {probeResult?.ok && (probeResult.candidates?.length ?? 0) === 0 && (
          <div className="small" style={{ marginTop: 8, color: '#b45309' }}>
            未抓到候选目标（{probeResult.diagnosis?.reason ?? probeResult.msg ?? '页面未显示范围'}）——这是平台侧限制，系统已挂起该单，无需人工补填。
          </div>
        )}
        {probeResult && (
          <details style={{ marginTop: 8 }}>
            <summary className="small muted">查看抓到的页面片段（诊断依据）</summary>
            <pre className="small mono" style={{ maxHeight: 160, overflow: 'auto', background: '#f8fafc', padding: 10, whiteSpace: 'pre-wrap' }}>{probeResult.snippet || '(无页面文本)'}</pre>
          </details>
        )}
      </Modal>

      <Modal
        title={publishBundle ? `一键发布 · ${publishBundle.platformName}` : '一键发布'}
        open={publishOpen} onCancel={() => setPublishOpen(false)} width={880}
        footer={[
          <Button key="close" onClick={() => setPublishOpen(false)}>关闭</Button>,
          <Button key="copy" onClick={copySubmitFields}>复制提交字段</Button>,
          <Button key="repro" icon={<CameraOutlined />} onClick={downloadReproPackage}>下载复现截图包</Button>,
          <Button key="autoshot" icon={<PlayCircleOutlined />} loading={autoReproRunning} onClick={generateLiveShots}>
            {autoReproRunning ? '正在真实 F12 复现…' : '⚡ 一键真实复现并圈出问题点'}
          </Button>,
          <Button key="dl" onClick={downloadPublishPackage}>下载合规包 ZIP</Button>,
          <Popconfirm key="done" title="确认已在平台完成提交？" description="仅在你本人在平台页面完成最终提交后标记。本系统不代为提交。"
            okText="确认已提交" cancelText="取消"
            onConfirm={() => { recordPublish('已提交', '本人确认已在平台完成提交'); message.success('发布台账已标记为「已提交」'); }}>
            <Button>标记已提交</Button>
          </Popconfirm>,
          <Button key="open" onClick={openSubmitPage}>打开平台提交页</Button>,
          <Button key="one" type="primary" onClick={oneClickPublish}>▶ 一键发布</Button>,
        ]}>
        {publishBundle && <>
          <Alert type="success" showIcon style={{ marginBottom: 12 }}
            message="依据与证据链已随包生成，系统自动校验完成，审核仅作流程留痕"
            description="报告包内含独立依据文件（basis.json）、结构化证据链（evidence-chain.json）与自动校验结论（verification.json）。CVSS 由标准向量实算、证据链逐环节带哈希可重算；提交字段中的文本类内容全部自动生成，无需人工补齐。" />
          <Alert type="info" showIcon style={{ marginBottom: 12 }}
            message="证据来源声明 / 提交边界"
            description={publishBundle.warnings[0]} />
          <Alert type={publishBundle.files.some((x) => x.dir?.includes('证明截图')) ? 'success' : 'warning'} showIcon style={{ marginBottom: 12 }}
            message={publishBundle.files.some((x) => x.dir?.includes('证明截图'))
              ? `两类证明截图已随包（${publishBundle.files.filter((x) => x.name.endsWith('.png') && x.dir?.includes('证明截图')).length} 张 PNG + 图外文字说明，位于 01_要上传到平台/ 两个分目录）`
              : '报告包暂无证明截图：点底部「⚡ 一键真实复现并圈出问题点」，系统用本机 Edge 真实打开目标站与真实 F12，按复现要求逐步截图、把问题点圈红，出齐平台要求的两类证明（零输入）'}
            description={autoReproMsg || (publishBundle.files.some((x) => x.dir?.includes('证明截图'))
              ? '①漏洞完整复现过程截图（真实 F12 Network/Headers，红圈圈出请求网址/状态代码/远程地址/响应头缺失项）②厂商归属证明截图（目标站主体信息 + 工信部备案查询入口）。图上零说明文字，逐图文字说明见随包「截图说明.txt」与报告正文；用平台编辑器「图片」按钮逐张本地上传（勿复制粘贴）。'
              : undefined)} />

          {verifyReport && <>
            <div className="section-divider" />
            <div className="card-title">
              报告可信度 · 独立验证
              <span className="small muted">　第二套实现复算实际下载文件 · {verifyReport.verifiedAt.slice(11, 19)}</span>
              <Button size="small" style={{ marginLeft: 10 }} onClick={() => { setVerifyReport(verifyBundle(publishBundle.files)); message.success('已重新验证'); }}>重新验证</Button>
            </div>
            <Alert type={verifyReport.allCorePassed ? 'success' : 'error'} showIcon style={{ marginBottom: 10 }}
              message={verifyReport.allCorePassed
                ? `独立复算 ${verifyReport.corePassed}/${verifyReport.coreTotal} 项全部通过：报告未被篡改、算法复算一致`
                : `独立复算 ${verifyReport.corePassed}/${verifyReport.coreTotal} 项，存在不一致——报告可能已被篡改，请勿提交`}
              description="验证内核不调用生成报告的 CVSS / 哈希函数，而是照 FIRST CVSS v3.1 与 FNV-1a 公开标准另写一套实现，对随包 basis.json / evidence-chain.json / verification.json 的实际内容现场复算。" />
            <div style={{ maxHeight: 178, overflow: 'auto' }}>
              {verifyReport.items.map((it) => (
                <div className="small" key={it.key} style={{ margin: '4px 0', color: it.kind === 'hint' ? '#b45309' : (it.passed ? '#16a34a' : '#dc2626') }}>
                  {it.kind === 'hint' ? 'ⓘ' : (it.passed ? '✓' : '✗')} {it.name}
                  <span className="muted"> — {it.detail}</span>
                </div>
              ))}
            </div>
            <div className="small muted" style={{ margin: '8px 0 2px', padding: 8, background: '#f8fafc', borderRadius: 6 }}>
              <b>能证明：</b>CVSS 按公开标准算出、证据链与摘要未被篡改、来源如实标注、引用格式正确。
              <b style={{ marginLeft: 8 }}>不能证明：</b>漏洞真实存在——证据来自受控模拟引擎，非公网真实探测；对外提交前须用你本人真实复现的材料替换。
            </div>
          </>}
          {publishCopied && <div className="small" style={{ marginBottom: 12, padding: 8, background: '#f0fdf4', border: '1px solid #bbf7d0', borderRadius: 6, color: '#15803d' }}>{publishCopied}</div>}
          <div className="detail-row"><div className="k">目标平台 / 项目</div><div>{publishBundle.platformName} · {publishBundle.externalId}（{publishBundle.officialTemplate ? '已按官方公开模板' : '官方未公开模板，按项目制通用结构'}）</div></div>
          {!publishBundle.officialTemplate && <Alert type="warning" showIcon style={{ margin: '8px 0' }}
            message="该平台未查到官方明文提交模板"
            description="本报告按项目制 SRC 通用结构生成，必填项与每项「怎么填」见 form-guide.md 和下方清单；提交前请在项目详情页核对当期字段与范围，本系统不猜测平台下拉枚举。" />}
          <div className="detail-row"><div className="k">漏洞标题</div><div className="mono small">{publishBundle.title}</div></div>
          <div className="detail-row"><div className="k">提交入口</div><div className="mono small">{publishBundle.submitUrl}<div className="muted small">{publishBundle.submitUrlNote}</div></div></div>
          <div className="detail-row"><div className="k">模板 / 文件</div><div>{publishBundle.templateId} · {publishBundle.files.length} 个文件 · {publishBundle.checklist.length} 项检查</div></div>
          {db.findings.find((f) => f.id === publishFindingId)?.basis && <div className="detail-row"><div className="k">依据</div><div className="small mono">{(() => { const b = db.findings.find((f) => f.id === publishFindingId)!.basis!; return `${b.ruleId} · ${b.cwe.id} · ${b.cvss.vector} → ${b.cvss.score}`; })()}</div></div>}
          {db.findings.find((f) => f.id === publishFindingId)?.proof && <div className="detail-row"><div className="k">证据链</div><div className="small mono">{(() => { const p = db.findings.find((f) => f.id === publishFindingId)!.proof!; return `${p.steps.length} 环节 · 链哈希 ${p.chainHash}`; })()}</div></div>}

          <Alert type="info" showIcon style={{ margin: '12px 0' }}
            message="证明截图：点「⚡ 一键真实复现并圈出问题点」由本机 Edge 真实出图"
            description={
              <div>
                点底部「⚡ 一键真实复现并圈出问题点」即可用<b>本机有头 Edge 真实打开目标站、真实 F12 Network 选中请求、展开 Headers</b>，按复现要求逐步截图并把问题点圈红，
                一次出齐平台要求的两类证明：①漏洞完整复现过程截图、②厂商归属证明截图。<b>图上零说明文字</b>，逐图文字说明见随包「截图说明.txt」与报告正文。
                <br />「下载复现截图包」是备用的证据链重放卡片（带水印 / 链哈希，<b>不作为真实证据</b>）；正式提交请用一键真实复现产出的 PNG，在平台编辑器用「图片」按钮逐张本地上传（勿复制粘贴）。
              </div>
            } />

          <div className="section-divider" />
          <div className="card-title">提交表单填写清单 <span className="small muted">逐项确认后提交 · 完整版随包 form-guide.md，或点「复制提交字段」</span></div>
          {Object.entries(publishBundle.submitFields).map(([k, v]) => (
            <div className="small" key={k} style={{ margin: '6px 0' }}>
              <Tag color={v.source === 'auto' ? 'green' : 'orange'} style={{ marginRight: 6 }}>{v.source === 'auto' ? '自动填充' : '平台操作'}</Tag>
              <b>{SUBMIT_FIELD_LABELS[k] ?? k}</b> <span className="muted mono">（{k}）</span>
              {publishBundle.fieldHints[k] && <div className="small muted" style={{ marginTop: 2 }}>怎么填：{publishBundle.fieldHints[k]}</div>}
              {v.source === 'auto'
                ? <div className="mono small" style={{ whiteSpace: 'pre-wrap', maxHeight: 96, overflow: 'auto', background: '#f8fafc', padding: 6, borderRadius: 4, marginTop: 2 }}>{v.value.length > 500 ? v.value.slice(0, 500) + '\n…（完整内容见 form-guide.md）' : v.value}</div>
                : <div className="muted small" style={{ marginTop: 2 }}>{v.note}</div>}
            </div>
          ))}
          {publishBundle.optionalFields.length > 0 && <>
            <div className="section-divider" />
            <div className="card-title">选填 / 页面操作项 <span className="small muted">非必填但影响奖励 / 评级 / 能否提交，本系统不代填</span></div>
            {publishBundle.optionalFields.map((o) => (
              <div className="small" key={o.key} style={{ margin: '5px 0' }}>
                <Tag color="default" style={{ marginRight: 6 }}>页面操作</Tag><b>{o.label}</b>
                <div className="muted small" style={{ marginTop: 2 }}>{o.hint}</div>
              </div>
            ))}
          </>}

          <div className="section-divider" />
          <div className="card-title">系统自动校验 / 提交前检查清单</div>
          {publishBundle.checklist.map((c, i) => (
            <div className="small" key={i} style={{ margin: '4px 0', color: c.ok ? '#16a34a' : '#b45309' }}>
              {c.ok ? '✓' : '✗'} {c.item} — <span className="muted">{c.note}</span>
            </div>
          ))}

          <div className="section-divider" />
          <div className="card-title">合规报告包文件清单
            <span className="small muted">按用途分三层 · 点文件名可单独下载 · 完整包用「下载合规包 ZIP」</span>
          </div>
          <Alert type="warning" showIcon style={{ marginBottom: 12 }}
            message="不是所有文件都能上传到平台"
            description="平台提交页只有「图片」按钮（传截图）和「附件」入口（只收 zip/rar ≤50M）。下面按用途分三层：要上传的、复制到表单的、本地核验勿上传的。打开 ZIP 先看根目录的「★提交说明_先读我.md」。" />
          {([['upload', '① 要上传到平台', '用编辑器图片按钮 / 附件入口上传'], ['paste', '② 复制到表单（不上传）', '内容粘贴到对应文本框'], ['local', '③ 本地核验（勿上传）', '离线复算存证，平台无上传框']] as const).map(([route, title, hint]) => {
            const group = publishBundle.files.filter((f) => (f.route ?? 'local') === route);
            if (!group.length) return null;
            const color = route === 'upload' ? 'green' : route === 'paste' ? 'blue' : 'default';
            return (
              <div key={route} style={{ marginBottom: 12 }}>
                <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
                  <Tag color={color}>{title}</Tag>
                  <span className="muted" style={{ fontWeight: 400 }}>{hint}</span>
                </div>
                {group.map((f) => (
                  <div key={f.name} className="small mono" style={{ margin: '3px 0 3px 12px' }}>
                    <a onClick={() => downloadBundleFile(f)} style={{ cursor: 'pointer' }}>{f.dir ? `${f.dir}/` : ''}{f.name}</a>
                    <span className="muted"> · {(f.bytes ? f.bytes.length : f.content.length).toLocaleString()} 字节</span>
                  </div>
                ))}
              </div>
            );
          })}

          <div className="section-divider" />
          <div className="card-title">官方依据</div>
          {publishBundle.sources.map((s) => <div className="small" key={s.url} style={{ margin: '4px 0' }}><a href={s.url} target="_blank" rel="noreferrer">{s.title}</a></div>)}
        </>}
      </Modal>
    </div>
  );
}
