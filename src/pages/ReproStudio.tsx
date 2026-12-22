import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Button, Image, Input, Select, Space, Spin, Table, Tabs, Tag, Timeline, Tooltip, message,
} from 'antd';
import {
  CameraOutlined, DownloadOutlined, CopyOutlined, LinkOutlined, ReloadOutlined,
  PlayCircleOutlined, PlusOutlined, DeleteOutlined, SafetyCertificateOutlined,
} from '@ant-design/icons';
import { useStore } from '../store';
import type { ExternalTask, Finding } from '../types';
import { downloadZip, type ZipEntry } from '../lib/zip';
import {
  buildReproPlan, renderReproCard, buildReproScreens, screenshotManifest, reproStepsMarkdown,
  type ReproPlan, type ReproScreenshot,
} from '../lib/reproStudio';
import { deriveRealPlan, realShotsCaption, type RealReproPlan } from '../lib/realRepro';
import { saveLiveShots, loadLiveShots, dataUrlToBytes, type LiveShot, type LiveShotRecord } from '../lib/liveShots';

/** 触发浏览器下载一个 dataUrl 文件 */
function downloadDataUrl(dataUrl: string, filename: string): void {
  const a = document.createElement('a');
  a.href = dataUrl; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
}

async function copyText(text: string): Promise<void> {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch { /* ignore */ }
    ta.remove();
  }
}

const levelColor: Record<string, string> = { 紧急: '#dc2626', 高危: '#f97316', 中危: '#eab308', 低危: '#22c55e' };

// ---- 真实浏览器复现步骤（可编辑）----
type ReproAction = 'goto' | 'wait' | 'click' | 'type' | 'scroll' | 'screenshot';
interface LiveStep {
  key: string;
  action: ReproAction;
  url?: string;
  selector?: string;
  value?: string;
  ms?: number;
  y?: number;
  note?: string;
}
interface LiveResult {
  phase: 'idle' | 'launching' | 'running' | 'done' | 'error';
  msg: string; done?: number; total?: number;
  shots: LiveShot[]; timeline: { index: number; action: string; ok: boolean; error?: string; url: string; pageText?: string }[];
  disclaimer?: string;
  mode?: 'real' | 'steps';
  reproCount?: number; attributionCount?: number; devtoolsPanel?: boolean; edgeVersion?: string;
}
const ACTION_LABEL: Record<ReproAction, string> = {
  goto: '打开网址', wait: '等待', click: '点击', type: '输入', scroll: '滚动', screenshot: '截图',
};
const newStep = (action: ReproAction = 'screenshot'): LiveStep => ({
  key: Math.random().toString(36).slice(2, 9), action,
});

export default function ReproStudio() {
  const { db } = useStore();
  const candidates = useMemo(() => db.findings.filter((f) =>
    db.externalTasks.some((t) => t.findingIds.includes(f.id))), [db.findings, db.externalTasks]);

  const [findingId, setFindingId] = useState<string | null>(() => candidates[0]?.id ?? null);
  const taskOf = (f: Finding): ExternalTask | undefined =>
    db.externalTasks.find((t) => t.findingIds.includes(f.id));
  const finding = db.findings.find((f) => f.id === findingId) ?? null;
  const task = finding ? taskOf(finding) : undefined;
  const platform = task ? db.platforms.find((p) => p.id === task.platformId) : undefined;

  const plan: ReproPlan | null = useMemo(() =>
    finding && task ? buildReproPlan(finding, task, db) : null,
  [finding, task, db]);

  // ===== 旧模式：证据链重放卡片 =====
  const [activeStep, setActiveStep] = useState(0);
  const [preview, setPreview] = useState<ReproScreenshot | null>(null);
  const [generating, setGenerating] = useState(false);
  const chooseFinding = (id: string) => { setFindingId(id); setActiveStep(0); setPreview(null); };
  const renderActive = () => {
    if (!plan) return;
    const step = plan.steps[Math.min(activeStep, plan.steps.length - 1)];
    setPreview(renderReproCard({ plan, step }));
  };
  const generateAll = () => {
    if (!plan) return;
    setGenerating(true);
    try {
      const { screenshots, entries } = buildReproScreens(plan, platform?.code, task?.externalId, finding?.title);
      downloadZip(`${plan.stem}-复现截图包.zip`, entries);
      setPreview(screenshots[0] ?? null);
      message.success(`已生成并下载 ${screenshots.length} 张复现截图卡片（含清单 / 复现步骤 / 使用说明）`);
    } catch (e) { message.error(`生成失败：${e instanceof Error ? e.message : String(e)}`); }
    finally { setGenerating(false); }
  };
  const downloadCurrent = () => {
    if (!preview) { message.info('请先点「生成当前步骤截图」'); return; }
    downloadDataUrl(preview.dataUrl, preview.name);
    message.success(`已下载 ${preview.name}`);
  };
  const copySteps = async () => { if (plan) { await copyText(reproStepsMarkdown(plan)); message.success('复现步骤已复制'); } };
  const copyManifest = async () => { if (plan) { await copyText(screenshotManifest(plan)); message.success('截图清单已复制'); } };

  // ===== 新模式：真实浏览器复现 =====
  const [targetUrl, setTargetUrl] = useState('');
  const [liveSteps, setLiveSteps] = useState<LiveStep[]>([
    { key: newStep().key, action: 'goto', note: '打开目标页面' },
    { key: newStep().key, action: 'screenshot', note: '截取当前画面' },
  ]);
  const [allowedHosts, setAllowedHosts] = useState('');
  const [liveResult, setLiveResult] = useState<LiveResult | null>(null);
  const [liveRunning, setLiveRunning] = useState(false);
  const [livePreview, setLivePreview] = useState<number>(0);
  const pollRef = useRef<number | null>(null);

  // 切漏洞时，把目标 URL 带入（若证据链里有可用地址）
  useEffect(() => {
    if (plan?.address && !plan.address.includes('待确认')) setTargetUrl(plan.address.startsWith('http') ? plan.address : 'https://' + plan.address);
  }, [plan?.address]);

  useEffect(() => () => { if (pollRef.current) window.clearInterval(pollRef.current); }, []);

  const updateStep = (key: string, patch: Partial<LiveStep>) =>
    setLiveSteps((prev) => prev.map((s) => s.key === key ? { ...s, ...patch } : s));
  const addStep = () => setLiveSteps((prev) => [...prev, newStep()]);
  const removeStep = (key: string) => setLiveSteps((prev) => prev.filter((s) => s.key !== key));

  const platformCode = platform?.code || 'custom';

  // 复现完成后自动存入库（供报告包读取）；供手动与一键两种模式共用
  const archiveResult = (r: LiveResult, targetUrl: string, source: 'live-browser' | 'replay-card', mode?: 'real' | 'steps') => {
    if (!finding || r.phase !== 'done' || !r.shots?.length) return;
    const shots: LiveShot[] = r.shots.map((s) => ({
      index: s.index, name: s.name, title: s.title, note: s.note,
      dataUrl: s.dataUrl, bytes: s.bytes, url: s.url,
      seq: s.seq, stepType: s.stepType, requirement: s.requirement, label: s.label,
      category: s.category, problemNote: s.problemNote, circleHit: s.circleHit,
      circled: s.circled, realRequests: s.realRequests, devtoolsPanel: s.devtoolsPanel,
    }));
    const requirements = shots.filter((s) => s.requirement).map((s) => ({
      seq: s.seq ?? s.index, type: s.stepType ?? '', label: s.label ?? s.title, requirement: s.requirement!,
    }));
    const rec: LiveShotRecord = {
      findingId: finding.id, targetUrl, platform: platformCode,
      generatedAt: new Date().toISOString(), shots, timeline: r.timeline || [],
      disclaimer: r.disclaimer || '截图由本机浏览器真实操作产生，系统不对漏洞真实性背书。',
      source, mode: mode ?? 'steps',
      requirements: requirements.length ? requirements : undefined,
      reproCount: r.reproCount, attributionCount: r.attributionCount,
      devtoolsPanel: r.devtoolsPanel, edgeVersion: r.edgeVersion,
    };
    saveLiveShots(rec);
    message.success(mode === 'real'
      ? `已生成 ${shots.length} 张真实 F12 证明截图（①复现过程 ${r.reproCount ?? 0} · ②厂商归属 ${r.attributionCount ?? 0}），问题点已圈红，报告包自动随包`
      : `真实截图已自动存入，生成报告包时会随包附上（${shots.length} 张）`);
  };

  const startLive = async (opts?: {
    auto?: boolean; autoUrl?: string; autoHosts?: string[]; autoSteps?: LiveStep[];
    real?: RealReproPlan;
  }) => {
    const rp = opts?.real;
    const stepsToUse = opts?.autoSteps ?? liveSteps;
    const count = rp ? rp.shots.length : stepsToUse.length;
    if (!count) { message.warning(rp ? '该证据链没有可截图的环节' : '请至少添加一个复现步骤'); return; }
    const gotoStep = stepsToUse.find((s) => s.action === 'goto');
    const url = rp ? rp.targetUrl : (opts?.autoUrl || targetUrl || gotoStep?.url || '');
    if (!url && gotoStep) { message.warning('请填写要打开的网址'); return; }
    const hosts = rp ? rp.allowedHosts
      : (opts?.autoHosts ?? allowedHosts.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean));
    // real 模式：本机有头 Edge 真实打开目标 + 真实 F12 Network + 红圈圈出问题点，
    // 图上零文字；文字说明放图外。两类证明截图（漏洞复现过程 / 厂商归属证明）一次出齐。
    const payload = rp ? {
      mode: 'real',
      platform: platformCode,
      targetUrl: rp.targetUrl,
      findingId: finding?.id || '',
      allowedHosts: rp.allowedHosts,
      headless: false,
      shots: rp.shots,
      meta: {
        findingId: rp.findingId, title: rp.title, targetUrl: rp.targetUrl, host: rp.host,
        chainId: rp.chainId, chainHash: rp.chainHash, vendor: rp.vendor,
        platform: platformCode, externalId: rp.externalId,
      },
    } : {
      platform: platformCode,
      targetUrl: url,
      findingId: finding?.id || '',
      allowedHosts: hosts,
      headless: true,
      steps: stepsToUse.map((s) => ({
        action: s.action,
        url: s.action === 'goto' ? (s.url || url) : undefined,
        selector: s.selector, value: s.value, ms: s.ms, y: s.y,
        shotTitle: s.note || ACTION_LABEL[s.action],
        note: s.note,
        settleMs: 900,
      })),
    };
    setLiveResult(null); setLiveRunning(true); setLivePreview(0);
    try {
      const res = await fetch('/api/platform/live-repro', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      }).then((r) => r.json());
      if (!res.ok) { message.error(res.error || '启动失败'); setLiveRunning(false); return; }
      const key = res.taskKey as string;
      message.success(rp
        ? '正在启动本机 Edge 打开目标站与真实 F12，按复现要求逐步截图并圈出问题点…'
        : '已启动本机浏览器，正在按步骤真实复现…');
      if (pollRef.current) window.clearInterval(pollRef.current);
      pollRef.current = window.setInterval(async () => {
        try {
          const r = await fetch(`/api/platform/live-repro-result?taskKey=${encodeURIComponent(key)}`).then((x) => x.json());
          setLiveResult(r);
          if (r.phase === 'done' || r.phase === 'error') {
            if (pollRef.current) window.clearInterval(pollRef.current);
            pollRef.current = null;
            setLiveRunning(false);
            if (r.phase === 'error') message.error(r.msg || '复现出错');
            else {
              message.success(r.msg || '复现完成');
              archiveResult(r, url, 'live-browser', rp ? 'real' : 'steps');
            }
          }
        } catch { /* 轮询失败继续重试 */ }
      }, 1200);
    } catch (e) { message.error(`启动失败：${e instanceof Error ? e.message : String(e)}`); setLiveRunning(false); }
  };

  // 一键真实复现：从证据链自动推导两类证明截图计划（零输入），
  // 驱动本机有头 Edge 真实打开目标 + 真实 F12，逐步截图并把问题点圈红。
  const autoRepro = () => {
    if (!finding || !task) { message.warning('请先在「选择漏洞」里选一条已关联任务的漏洞'); return; }
    const rp = deriveRealPlan(finding, task, db, platformCode);
    if (!rp.shots.length) { message.warning('该漏洞没有可截图的证据链环节'); return; }
    setTargetUrl(rp.targetUrl);
    setAllowedHosts(rp.allowedHosts.join(', '));
    const reproN = rp.shots.filter((s) => s.category === 'repro').length;
    const attrN = rp.shots.filter((s) => s.category === 'attribution').length;
    message.info(`已从证据链推导 ${rp.shots.length} 张真实证明截图：①复现过程 ${reproN} 张 · ②厂商归属 ${attrN} 张；${rp.basis}`);
    startLive({ auto: true, real: rp });
  };

  const downloadAllLive = () => {
    const shots = liveResult?.shots || [];
    if (!shots.length) { message.info('还没有真实截图'); return; }
    const isReal = liveResult?.mode === 'real';
    const DIR_REPRO = '01_①漏洞完整复现过程截图';
    const DIR_ATTR = '02_②厂商归属证明截图';
    const shotEntries: ZipEntry[] = shots.map((s) => {
      const bin = atob(s.dataUrl.slice(s.dataUrl.indexOf(',') + 1));
      const bytes = new Uint8Array(bin.length);
      for (let j = 0; j < bin.length; j++) bytes[j] = bin.charCodeAt(j);
      const dir = isReal ? (s.category === 'attribution' ? DIR_ATTR : DIR_REPRO) : '01_图片按钮上传的PNG';
      return { name: `${dir}/${s.name}`, content: '', bytes, mime: 'image/png' };
    });
    const caption = isReal ? [
      '# 证明截图说明（图外文字，勿印到截图上）', '',
      '本包 PNG 均为本机 Edge 真实浏览器 / 真实 F12 Network 面板截图；图上只有红色圈注与箭头，没有步骤编号、图例、系统标识或说明文字。',
      '平台要求：①漏洞完整复现过程截图 ②厂商归属证明截图，请用编辑器「图片」按钮逐张本地上传（勿复制粘贴）。', '',
      `① 漏洞完整复现过程截图（${shots.filter((s) => s.category === 'repro').length} 张）`,
      `② 厂商归属证明截图（${shots.filter((s) => s.category === 'attribution').length} 张）`, '',
      ...shots.map((s, i) => [
        `### ${i + 1}. ${s.name}`,
        `分类：${s.category === 'attribution' ? '②厂商归属证明' : '①漏洞完整复现过程'}`,
        s.devtoolsPanel ? '画面：本机 Edge 真实 F12 Network / Headers 面板' : '画面：本机 Edge 真实页面渲染',
        s.circled ? `红圈圈出的问题点：${s.circleHit || '见截图'}` : '本图未圈注（页面未找到可圈字段）',
        `完整 URL：${s.url}`,
        '', s.problemNote || s.note || '', '',
      ].join('\n')),
      '---', '', `来源：${liveResult?.disclaimer || ''}`,
    ].join('\n') : [
      '本目录 PNG 由本机浏览器按复现步骤真实操作截取，含页面实际渲染画面。',
      '请用平台编辑器的「图片」按钮逐张本地上传（勿复制粘贴）。',
      `来源：${liveResult?.disclaimer || ''}`,
    ].join('\n');
    const entries: ZipEntry[] = [
      { name: '★先读我_截图上传说明.txt', mime: 'text/plain;charset=utf-8', content: caption },
      ...shotEntries,
      { name: '03_本地留档_勿上传/复现过程记录.txt', mime: 'text/plain;charset=utf-8', content: (liveResult?.timeline || []).map((t) =>
        `步骤 ${t.index} [${t.action}] ${t.ok ? '成功' : '失败 ' + (t.error || '')}\nURL: ${t.url}\n${(t.pageText || '').slice(0, 800)}\n`).join('\n---\n') },
    ];
    downloadZip(isReal ? '真实F12证明截图包.zip' : '真实复现截图包.zip', entries);
    message.success(`已下载 ${shots.length} 张真实浏览器截图（${isReal ? '两类证明分目录' : '单目录'}）`);
  };

  const stepColumns = [
    { title: '#', dataIndex: 'key', width: 40, render: (_: string, __: LiveStep, i: number) => i + 1 },
    {
      title: '操作', dataIndex: 'action', width: 120,
      render: (v: ReproAction, row: LiveStep) => (
        <Select value={v} size="small" style={{ width: 110 }}
          onChange={(a) => updateStep(row.key, { action: a })}
          options={(Object.keys(ACTION_LABEL) as ReproAction[]).map((a) => ({ value: a, label: ACTION_LABEL[a] }))} />
      ),
    },
    {
      title: '参数（网址 / 选择器 / 输入值 / 毫秒 / 滚动Y）', dataIndex: 'url',
      render: (_: string, row: LiveStep) => {
        if (row.action === 'goto') return <Input size="small" placeholder="https://目标/路径" value={row.url || ''} onChange={(e) => updateStep(row.key, { url: e.target.value })} />;
        if (row.action === 'click' || row.action === 'type') return (
          <Space.Compact>
            <Input size="small" placeholder="CSS 选择器" value={row.selector || ''} onChange={(e) => updateStep(row.key, { selector: e.target.value })} />
            {row.action === 'type' && <Input size="small" placeholder="输入值" value={row.value || ''} onChange={(e) => updateStep(row.key, { value: e.target.value })} />}
          </Space.Compact>
        );
        if (row.action === 'wait') return <Input size="small" type="number" placeholder="毫秒（默认 1500）" value={row.ms ?? ''} onChange={(e) => updateStep(row.key, { ms: Number(e.target.value) })} />;
        if (row.action === 'scroll') return <Input size="small" type="number" placeholder="滚动 Y 像素" value={row.y ?? ''} onChange={(e) => updateStep(row.key, { y: Number(e.target.value) })} />;
        return <span className="small muted">截取当前画面</span>;
      },
    },
    {
      title: '截图说明', dataIndex: 'note',
      render: (_: string, row: LiveStep) => <Input size="small" placeholder="这张图证明什么" value={row.note || ''} onChange={(e) => updateStep(row.key, { note: e.target.value })} />,
    },
    { title: '', dataIndex: 'key2', width: 44, render: (_: string, row: LiveStep) => <Button size="small" type="text" danger icon={<DeleteOutlined />} onClick={() => removeStep(row.key)} /> },
  ];

  const officialLinks = [
    { label: '工信部 ICP / 域名备案', url: 'https://beian.miit.gov.cn' },
    { label: '国家企业信用信息公示系统', url: 'https://www.gsxt.gov.cn' },
    { label: '爱企查（工商 / 行业）', url: 'https://aiqicha.baidu.com' },
    { label: '企查查（工商 / 行业）', url: 'https://www.qcc.com' },
  ];

  const curShot = liveResult?.shots?.[Math.min(livePreview, (liveResult?.shots?.length ?? 1) - 1)];

  const liveTab = (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="真实浏览器复现：本机 Edge 真实打开目标、真实 F12 看请求、把问题点圈红，文字说明放图外"
        description={
          <div>
            点「⚡ 一键真实复现并圈出问题点」后，系统从证据链自动推导目标与复现动作，用你的<b>本机有头 Edge 真实打开目标站、自动打开真实 F12、切到 Network 面板、选中本次真实请求并展开 Headers</b>，
            把问题点用<b>红圈圈出来</b>再截图。<b>图上没有任何步骤编号、图例、系统标识或说明文字</b>——文字说明（这张图证明什么、问题是什么、完整 URL）全部放在随包「截图说明.txt」和报告正文里。
            <br />一次出齐平台要求的两类证明：①漏洞完整复现过程截图 ②厂商归属证明截图；<b>不是 Canvas 画的假 DevTools，也不是拼接的合成图</b>。
            下方手动步骤序列是高级模式，可自定义 goto / click / type。仅做只读浏览与截图，<b>不提交表单、不修改平台数据</b>，系统不对漏洞真实性背书。
          </div>
        } />
      <div className="card">
        <div className="card-title"><span>复现目标</span><span className="small muted">目标域名白名单（逗号分隔，如 example.com, www.butian.net）</span></div>
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <Input style={{ flex: '1 1 360px' }} placeholder="目标网址，如 https://example.com/vuln?x=1"
            value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} />
          <Input style={{ flex: '1 1 260px' }} placeholder="allowedHosts：example.com, www.butian.net"
            value={allowedHosts} onChange={(e) => setAllowedHosts(e.target.value)} />
          <Button type="primary" icon={<PlayCircleOutlined />} loading={liveRunning} onClick={() => startLive()}>
            {liveRunning ? '正在真实复现…' : '启动真实浏览器复现'}
          </Button>
        </div>
        <div className="small muted" style={{ marginTop: 10 }}>
          平台会话：{platform?.code || 'custom（自定义目标，必须填 allowedHosts）'}｜
          {finding ? `关联漏洞 ${finding.id} · ${finding.title}` : '未关联漏洞（可独立复现）'}
        </div>
        <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid #f0f0f0' }}>
          <Space wrap>
            <Button type="primary" ghost icon={<SafetyCertificateOutlined />} loading={liveRunning} onClick={autoRepro} disabled={!finding}>
              ⚡ 一键真实复现并圈出问题点（真实 F12 · 零输入）
            </Button>
            {finding && loadLiveShots(finding.id) && (
              <Tag color="green">{loadLiveShots(finding.id)!.shots.length} 张真实 F12 截图已存档，报告包自动附带</Tag>
            )}
          </Space>
          <div className="small muted" style={{ marginTop: 6 }}>
            系统从证据链自动推导目标 URL、白名单与复现动作：真实打开目标站 → 真实 F12 Network 选中请求 → 展开 Headers → 圈出「请求网址 / 状态代码 / 远程地址 / 响应头缺失项」等问题点 → 逐张截图；
            另出厂商归属证明（目标站主体信息 + 工信部备案查询入口）。完成后自动存档、报告包按两类分目录随包附上；无需手动填任何内容。
          </div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">
          <span>复现步骤序列</span>
          <Button size="small" icon={<PlusOutlined />} onClick={addStep}>添加步骤</Button>
        </div>
        <Table size="small" rowKey="key" pagination={false} columns={stepColumns} dataSource={liveSteps}
          locale={{ emptyText: '暂无步骤' }} />
        <div className="small muted" style={{ marginTop: 10 }}>
          提示：goto 填完整网址；click / type 用 CSS 选择器（如 <code>#id</code>、<code>.btn</code>、<code>button[type=submit]</code>）；
          wait 填毫秒数；每步都会在操作后自动截一张真实图。步骤会按顺序在同一浏览器会话里执行。
        </div>
      </div>

      {liveResult && (
        <div className="card" style={{ marginTop: 16 }}>
          <div className="card-title">
            <span>{liveResult.mode === 'real' ? '真实 F12 证明截图结果（两类分目录 · 问题点已圈红）' : '真实截图结果'}</span>
            <Space size={4}>
              <Tag color={liveResult.phase === 'done' ? 'green' : liveResult.phase === 'error' ? 'red' : 'blue'}>{liveResult.msg}</Tag>
              {liveResult.phase === 'done' && <Button size="small" type="primary" icon={<DownloadOutlined />} onClick={downloadAllLive}>打包下载全部真实截图</Button>}
            </Space>
          </div>
          {liveResult.mode === 'real' && liveResult.phase === 'done' && (
            <Alert type="success" showIcon style={{ marginBottom: 12 }}
              message={`平台要求的两类证明截图已出齐：①漏洞完整复现过程 ${liveResult.reproCount ?? 0} 张 · ②厂商归属证明 ${liveResult.attributionCount ?? 0} 张${liveResult.devtoolsPanel ? ' · 真实 F12 Network/Headers 面板' : ''}${liveResult.edgeVersion ? ` · ${liveResult.edgeVersion}` : ''}`}
              description="图上只有红圈与箭头，零说明文字；逐图文字说明见随包「★先读我_截图上传说明.txt」与报告正文「详细细节」。请用平台编辑器「图片」按钮本地上传（勿复制粘贴）。" />
          )}
          {liveRunning && <div style={{ marginBottom: 12 }}><Spin size="small" /> <span className="small muted"> 已完成 {liveResult.done ?? 0}/{liveResult.total ?? liveSteps.length} 步…</span></div>}
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(240px, 0.7fr) minmax(420px, 1.3fr)', gap: 20 }}>
            <div>
              <div className="small muted" style={{ marginBottom: 8 }}>步骤时间线（{liveResult.timeline.length} 步）</div>
              <Timeline items={liveResult.timeline.map((t) => ({
                color: t.ok ? '#52c41a' : '#ff4d4f',
                children: (
                  <div>
                    <div className="small"><b>{t.index}. {ACTION_LABEL[t.action as ReproAction] || t.action}</b>{' '}
                      <Tag color={t.ok ? 'green' : 'red'}>{t.ok ? '成功' : '失败'}</Tag></div>
                    <div className="small muted mono" style={{ wordBreak: 'break-all' }}>{t.url}</div>
                    {t.error && <div className="small" style={{ color: '#ff4d4f' }}>{t.error}</div>}
                    {t.pageText && <div className="small muted" style={{ maxHeight: 40, overflow: 'hidden' }}>{t.pageText.slice(0, 80).replace(/\n/g, ' ')}…</div>}
                  </div>
                ),
              }))} />
            </div>
            <div>
              {liveResult.shots.length ? (
                <>
                  <div className="small muted" style={{ marginBottom: 8 }}>
                    真实截图 {liveResult.shots.length} 张 · 点击缩略图切换 ·
                    <Tooltip title="下载当前这张"><Button type="link" size="small" icon={<DownloadOutlined />}
                      onClick={() => downloadDataUrl(liveResult.shots[Math.min(livePreview, liveResult.shots.length - 1)].dataUrl, liveResult.shots[Math.min(livePreview, liveResult.shots.length - 1)].name)}>下载当前</Button></Tooltip>
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
                    {liveResult.shots.map((s, i) => (
                      <Tag key={s.index} color={i === livePreview ? 'blue' : s.category === 'attribution' ? 'gold' : undefined} style={{ cursor: 'pointer' }}
                        onClick={() => setLivePreview(i)}>{s.index}. {s.category === 'attribution' ? '②' : '①'} {s.title.slice(0, 14)}</Tag>
                    ))}
                  </div>
                  <Image src={liveResult.shots[Math.min(livePreview, liveResult.shots.length - 1)]?.dataUrl}
                    alt="真实浏览器截图" style={{ maxWidth: '100%', border: '1px solid #e2e8f0', borderRadius: 8 }} />
                  <div className="small muted" style={{ marginTop: 8 }}>
                    {liveResult.shots[Math.min(livePreview, liveResult.shots.length - 1)]?.url}
                  </div>
                  {curShot?.problemNote && (
                    <div style={{ marginTop: 10, background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: 6, padding: '10px 12px' }}>
                      <Space size={4} wrap>
                        <Tag color={curShot.category === 'attribution' ? 'gold' : 'blue'}>
                          {curShot.category === 'attribution' ? '② 厂商归属证明' : '① 漏洞复现过程'}
                        </Tag>
                        {curShot.devtoolsPanel && <Tag color="geekblue">真实 F12 面板</Tag>}
                        {curShot.circled && <Tag color="red">问题点已圈红</Tag>}
                        <b className="small">{curShot.label}</b>
                      </Space>
                      <div className="small" style={{ marginTop: 6, whiteSpace: 'pre-wrap', lineHeight: 1.7, color: '#334155' }}>
                        {curShot.problemNote}
                      </div>
                      {curShot.circleHit && <div className="small muted" style={{ marginTop: 6 }}>圈注命中：{curShot.circleHit}</div>}
                      {Array.isArray(curShot.realRequests) && curShot.realRequests.length > 0 && (
                        <div className="small muted" style={{ marginTop: 6 }}>
                          本次会话真实请求 {curShot.realRequests.length} 条：{curShot.realRequests.slice(0, 2).map((q) => `${q.status} ${q.url}`).join(' · ')}
                        </div>
                      )}
                      <div className="small muted" style={{ marginTop: 6 }}>以上文字说明在图外，未印到截图上。</div>
                    </div>
                  )}
                  {curShot?.requirement && !curShot.problemNote && (
                    <div style={{ marginTop: 10, background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: 6, padding: '10px 12px' }}>
                      <div className="small" style={{ color: '#9a6b00' }}>{curShot.requirement}</div>
                    </div>
                  )}
                </>
              ) : (
                <div className="card" style={{ background: '#f8fafc', textAlign: 'center', padding: 40 }}>
                  <CameraOutlined style={{ fontSize: 32, color: '#94a3b8' }} />
                  <div className="small muted" style={{ marginTop: 10 }}>启动后，每一步的真实浏览器截图会显示在这里</div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title"><span>厂商归属证明</span><span className="small muted">真实查询入口（本系统不伪造查询结果）</span></div>
        <Alert type="info" showIcon style={{ marginBottom: 12 }} message="归属证明也可真实截图"
          description="你也可以在上面的步骤序列里，用 goto 打开下列官方查询页、输入厂商名，引擎会真实截取查询结果的画面。截图须含地址栏与主体名称。" />
        <Space wrap>
          {officialLinks.map((l) => (
            <Button key={l.url} size="small" icon={<LinkOutlined />} onClick={() => window.open(l.url, '_blank', 'noopener,noreferrer')}>{l.label}</Button>
          ))}
        </Space>
      </div>
    </div>
  );

  const cardTab = (
    <div>
      <Alert type="warning" showIcon style={{ marginBottom: 16 }}
        message="证据链重放卡片：根据已有证据链可视化的复现步骤图"
        description="此模式不需要真实目标，把证据链 6 环节重放成带水印与链哈希的 PNG 卡片。它不是对公网真实目标的截图，不作为漏洞真实性证据。要真实截图请用「真实浏览器复现」标签。" />
      <div className="toolbar">
        <span className="small muted">选择漏洞</span>
        <Select value={findingId} onChange={chooseFinding} placeholder="选择要复现的漏洞" style={{ width: 460 }}
          options={candidates.map((f) => ({ value: f.id, label: `${f.id} · ${f.title}（${f.riskLevel}）` }))} />
        {finding && <Tag color={levelColor[finding.riskLevel]}>{finding.riskLevel} · CVSS {finding.cvss}</Tag>}
        <div className="spacer" />
        <Button size="small" icon={<ReloadOutlined />} onClick={() => { setPreview(null); setActiveStep(0); }} disabled={!plan}>重置预览</Button>
      </div>
      {!plan ? (
        <div className="card"><div className="small muted">
          {candidates.length ? '请选择一个漏洞以生成复现计划。' : '暂无关联外部任务的漏洞。请先在「任务广场」拉单并跑流水线生成漏洞后，再来复现与截图。'}
        </div></div>
      ) : (
        <>
          <div className="card">
            <div className="card-title">
              <span>复现计划 · {plan.title}</span>
              <Space size={4}>
                <Button size="small" icon={<CopyOutlined />} onClick={copySteps}>复制复现步骤</Button>
                <Button size="small" icon={<CopyOutlined />} onClick={copyManifest}>复制截图清单</Button>
                <Button size="small" type="primary" icon={<DownloadOutlined />} loading={generating} onClick={generateAll}>
                  一键生成全部截图并下载 ZIP（{plan.steps.length} 张）
                </Button>
              </Space>
            </div>
            <div className="detail-row"><div className="k">证据链</div><div className="mono">{plan.chainId} · 链哈希 {plan.chainHash}</div></div>
            <div className="detail-row"><div className="k">目标 / 厂商</div><div>{plan.address} · {plan.vendor}</div></div>
            <div className="detail-row"><div className="k">采集时间</div><div className="small">{plan.capturedAt.slice(0, 19).replace('T', ' ')}</div></div>
            <div className="detail-row"><div className="k">来源声明</div><div className="small muted">{plan.originNote}</div></div>
          </div>
          <div className="card" style={{ marginTop: 16 }}>
            <div className="card-title"><span>逐步复现与截图</span><span className="small muted">点步骤查看证据内容 → 生成当前步骤截图卡片</span></div>
            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(320px, 0.9fr) minmax(420px, 1.1fr)', gap: 20 }}>
              <div>
                <Timeline items={plan.steps.map((s, i) => ({
                  color: i === activeStep ? '#1677ff' : s.type === 'attribution' ? '#faad14' : '#91caff',
                  children: (
                    <div onClick={() => { setActiveStep(i); setPreview(null); }}
                      style={{ cursor: 'pointer', padding: '6px 8px', borderRadius: 6, background: i === activeStep ? '#f0f7ff' : 'transparent' }}>
                      <div style={{ fontWeight: i === activeStep ? 700 : 500 }}><Tag>{s.seq}</Tag>{s.label}
                        {s.type === 'attribution' && <Tag color="gold" style={{ marginLeft: 6 }}>指引</Tag>}</div>
                      <div className="small muted">{s.shotTitle}.png</div>
                    </div>
                  ),
                }))} />
              </div>
              <div>
                <div className="small muted" style={{ marginBottom: 8 }}>当前步骤：{plan.steps[Math.min(activeStep, plan.steps.length - 1)]?.label}</div>
                <div style={{ display: 'flex', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
                  <Button size="small" type="primary" ghost icon={<CameraOutlined />} onClick={renderActive}>生成当前步骤截图</Button>
                  <Button size="small" icon={<DownloadOutlined />} onClick={downloadCurrent} disabled={!preview}>下载当前 PNG</Button>
                </div>
                {preview ? (
                  <>
                    <Image src={preview.dataUrl} alt={preview.title} style={{ maxWidth: '100%', border: '1px solid #e2e8f0', borderRadius: 8 }} />
                    <div className="small muted" style={{ marginTop: 8 }}>{preview.name} · 带来源水印与链哈希，非公网真实目标截图</div>
                  </>
                ) : (
                  <div className="card" style={{ background: '#f8fafc', textAlign: 'center', padding: 40 }}>
                    <CameraOutlined style={{ fontSize: 32, color: '#94a3b8' }} />
                    <div className="small muted" style={{ marginTop: 10 }}>点「生成当前步骤截图」预览该步骤的复现卡片</div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );

  return (
    <div>
      <Tabs defaultActiveKey="live" items={[
        { key: 'live', label: <span><SafetyCertificateOutlined /> 真实浏览器复现</span>, children: liveTab },
        { key: 'card', label: <span><CameraOutlined /> 证据链重放卡片</span>, children: cardTab },
      ]} />
    </div>
  );
}
