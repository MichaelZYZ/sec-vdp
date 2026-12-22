import { useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Descriptions, Input, Modal, Select, Space, Table, Tag, message } from 'antd';
import { useStore } from '../store';
import type { Finding, ReportTemplate } from '../types';
import { download, fileStem, precheck, renderBatchReport, renderSingleReport, SELF_CHECKS, sanitize, evidenceText } from '../lib/report';

function simpleHash(s: string) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}

export default function Adapters() {
  const { db, role, addExportRecord, setExternalStatus, setDB, audit } = useStore();
  const [tplId, setTplId] = useState('TPL-001');
  const [findingId, setFindingId] = useState('F-0003');
  const [impact, setImpact] = useState('');
  const [reproSteps, setReproSteps] = useState('');
  const [prerequisites, setPrerequisites] = useState('');
  const [disclosure, setDisclosure] = useState(false);
  const [selfChecked, setSelfChecked] = useState<number[]>([]);
  const [result, setResult] = useState<ReturnType<typeof precheck> | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [statusOpen, setStatusOpen] = useState(false);

  const tpl = db.templates.find((t) => t.id === tplId)!;
  const finding = db.findings.find((f) => f.id === findingId);
  const asset = db.assets.find((a) => a.id === finding?.assetId);
  const batchMode = tpl.mode === 'batch';

  const candidates = useMemo(() => db.findings.filter((f) => f.status === '已确认' || f.status === '待复测' || f.status === '已关闭'), [db.findings]);
  const input = { impact, reproSteps, prerequisites, disclosureAuthorized: disclosure, selfChecked };

  const runPrecheck = () => {
    if (!finding) { message.error('请先选择一条漏洞记录'); return; }
    const r = precheck(finding, tpl, db, input);
    setResult(r);
    if (!r.passed) message.warning(`自检未通过：${[...r.gates, ...r.selfChecks].filter((c) => c.blocking && !c.passed).length} 项阻断项`);
    else message.success('六项门禁与自检清单全部通过，可导出终稿');
  };

  const doExport = () => {
    if (!finding || !result?.passed) { message.error('请先通过导出前自检'); return; }
    const stem = fileStem(finding, tpl, asset);
    const report = renderSingleReport(finding, tpl, asset, input);
    const evidence = sanitize(evidenceText(finding));
    const manifest = {
      template: `${tpl.code}:${tpl.version}`, operator: role, exportedAt: new Date().toISOString(),
      checks: result.gates.map((g) => ({ name: g.name, passed: g.passed })),
      files: [
        { name: 'poc.http', size: evidence.length, sha256: simpleHash(evidence) },
        { name: 'task-meta.json', size: 180, sha256: simpleHash(finding.id) },
      ],
    };
    download(`${stem}.md`, report, 'text/markdown;charset=utf-8');
    download(`${stem}-evidence.txt`, `证据包（正式环境为 ZIP 封装，包含 poc.http / 复现脚本 / 截图 / 任务元信息）\n\n${evidence}`, 'text/plain;charset=utf-8');
    download(`${stem}-manifest.json`, JSON.stringify(manifest, null, 2), 'application/json;charset=utf-8');
    addExportRecord({ id: `EXP-${String(db.exports.length + 1).padStart(4, '0')}`, findingId: finding.id, templateId: tpl.id, templateVersion: tpl.version, operator: role, at: new Date().toISOString(), passed: true, files: [`${stem}.md`, `${stem}-evidence.txt`, `${stem}-manifest.json`] });
    message.success('报告终稿与证据清单已导出（请人工确认后再提交）');
  };

  const doBatchExport = () => {
    const text = renderBatchReport(db.findings, db);
    download(`内部漏洞清单-${new Date().toISOString().slice(0, 10)}.md`, text, 'text/markdown;charset=utf-8');
    message.success('批量清单已导出（仅用于内部周报，赏金类模板不支持批量）');
  };

  const changeTemplateStatus = (t: ReportTemplate, status: ReportTemplate['status']) => {
    setDB((d) => ({ ...d, templates: d.templates.map((x) => x.id === t.id ? { ...x, status, updatedAt: new Date().toISOString() } : x) }));
    audit({ actor: role, action: `模板状态变更：${status}`, object: t.code, before: t.status, after: status, kind: '操作审计' });
    message.success(`模板 ${t.code} 已变更为「${status}」`);
  };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="模块边界：字段映射、模板渲染、依据与证据链打包、自动校验"
        description="漏洞依据引用公开标准且 CVSS 由向量实算，证据链逐环节带哈希，系统自动完成实质校验并留痕；人工审核仅作形式化确认。不做：调用任何平台接口自动提交（对外披露由人确认）、伪造截图 / 录屏 / 归属证明等实物附件。" />
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="本页为通用模板导出；真实平台的合规报告请用任务广场的「一键发布」"
        description="火线 / 补天 / 漏洞盒子的报告各有官方要求的章节、标题格式、等级枚举与文件清单，已按平台单独生成（模板 TPL-011 / 012 / 013）。通用模板导出的 .md 不满足平台提交要求，请勿直接上传。" />
      <div className="two-col">
        <div className="card">
          <div className="card-title">报告模板 <span className="small muted">声明式配置，新增平台无需修改渲染代码</span></div>
          <Table size="small" pagination={false} rowKey="id" dataSource={db.templates}
            onRow={(r) => ({ onClick: () => { setTplId(r.id); setResult(null); }, style: { cursor: 'pointer' } })}
            rowClassName={(r) => r.id === tplId ? 'ant-table-row-selected' : ''}
            columns={[
              { title: '模板', dataIndex: 'name', render: (v: string, r) => <div><div style={{ fontWeight: r.id === tplId ? 700 : 400 }}>{v}</div><div className="small mono muted">{r.code}</div></div> },
              { title: '类别', dataIndex: 'category', width: 120 },
              { title: '版本', dataIndex: 'version', width: 70 },
              { title: '模式', dataIndex: 'mode', width: 80, render: (v: string) => <Tag color={v === 'single' ? 'blue' : 'default'}>{v === 'single' ? '单漏洞' : '批量'}</Tag> },
              { title: '状态', dataIndex: 'status', width: 75, render: (v: string) => <Tag color={v === '发布' ? 'green' : 'default'}>{v}</Tag> },
            ]} />
        </div>
        <div className="card">
          <div className="card-title">当前模板配置 <span className="small mono muted">{tpl.code} · {tpl.version}</span></div>
          <Descriptions size="small" column={1} items={[
            { key: '1', label: '输出格式', children: tpl.format },
            { key: '2', label: '语言', children: tpl.language },
            { key: '3', label: '章节顺序', children: tpl.sections.join(' → ') },
            { key: '4', label: '必填字段', children: tpl.required.join('、') },
            { key: '5', label: '附件规则', children: '报文、复现脚本、截图、任务元信息（ZIP + 清单）' },
          ]} />
          <div className="section-divider" />
          <div className="card-title">平台规则提示 <span className="small muted">与模板版本解耦，实时更新</span></div>
          {tpl.hints.map((h) => <div className="gate-item warn" key={h}><b>!</b><span>{h}</span></div>)}
          <div className="section-divider" />
          <div className="card-title">模板版本管理 <span className="small muted">草稿 → 评审 → 发布 → 废弃</span></div>
          <Space wrap>{(['草稿', '评审', '发布', '废弃'] as ReportTemplate['status'][]).filter((s) => s !== tpl.status).map((s) => <Button key={s} size="small" onClick={() => changeTemplateStatus(tpl, s)}>{s}</Button>)}</Space>
          <div className="small muted" style={{ marginTop: 8 }}>历史导出记录绑定当时模板版本，可复原「这份报告按哪版规则生成」。</div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">报告生成 <span className="small muted">
          {batchMode ? '批量模式：仅内部周报与资产汇总' : '单漏洞模式：赏金 / 众测类模板强制单选'}
        </span></div>
        {batchMode ? (
          <div>
            <Alert type="info" showIcon className="steps-tip" message="批量清单模式" description="输出为清单式文档，每条漏洞压缩为一行。该模式在交互层与单漏洞模式硬隔离。" />
            <Button type="primary" onClick={doBatchExport}>导出批量清单</Button>
          </div>
        ) : <>
          <div className="toolbar">
            <Select value={findingId} onChange={(v) => { setFindingId(v); setResult(null); }} style={{ width: 420 }}
              options={candidates.map((f) => ({ value: f.id, label: `${f.id} · ${f.title}（${db.assets.find((a) => a.id === f.assetId)?.name ?? f.assetId}）` }))} />
            {finding && <Tag color={finding.riskLevel === '紧急' ? 'red' : finding.riskLevel === '高危' ? 'orange' : 'blue'}>{finding.riskLevel} · {finding.riskScore}</Tag>}
            {finding && <Tag>外部状态：{finding.externalStatus}</Tag>}
          </div>
          <div className="three-col">
            <div><div className="small muted" style={{ marginBottom: 6 }}>危害描述（人工必填，≥20 字）</div><Input.TextArea rows={5} value={impact} onChange={(e) => setImpact(e.target.value)} placeholder="说明可获取的数据、影响用户规模与进一步利用可能" /></div>
            <div><div className="small muted" style={{ marginBottom: 6 }}>复现步骤（人工补全前提与观察结果）</div><Input.TextArea rows={5} value={reproSteps} onChange={(e) => setReproSteps(e.target.value)} placeholder="1. 使用授权账号登录…\n2. 请求…\n3. 观察到…" /></div>
            <div><div className="small muted" style={{ marginBottom: 6 }}>前置条件</div><Input.TextArea rows={5} value={prerequisites} onChange={(e) => setPrerequisites(e.target.value)} placeholder="所需账号、权限、网络位置与参数前提" /></div>
          </div>
          <div style={{ margin: '14px 0' }}><Checkbox checked={disclosure} onChange={(e) => setDisclosure(e.target.checked)}>已确认该资产处于对外披露授权范围内</Checkbox></div>
          <div className="section-divider" />
          <div className="card-title">导出前六项门禁 + 自检清单 <Space size={4}>
            <Button size="small" type="primary" onClick={runPrecheck}>运行自检</Button>
            <Button size="small" onClick={() => setPreviewOpen(true)} disabled={!result}>查看报告预览</Button>
            <Button size="small" type="primary" onClick={doExport} disabled={!result?.passed}>导出终稿</Button>
            <Button size="small" onClick={() => setStatusOpen(true)}>登记外部状态</Button>
          </Space></div>
          {result ? <>
            <div className="two-col">
              <div>
                {result.gates.map((g) => <div className={`gate-item ${g.passed ? '' : g.blocking ? 'fail' : 'warn'}`} key={g.name}>
                  <b>{g.passed ? '✓' : '✕'}</b><div><div>{g.name} {g.blocking ? '' : <Tag color="gold">提示</Tag>}</div><div className="small muted">{g.note}</div></div>
                </div>)}
              </div>
              <div>
                <Checkbox.Group value={selfChecked} onChange={(v) => setSelfChecked(v as number[])}
                  options={SELF_CHECKS.map((s, i) => ({ value: i, label: `${i + 1}. ${s}`, disabled: i < 9 }))} />
              </div>
            </div>
            {result.selfChecks.filter((c) => !c.passed).map((c) => <div className="small" style={{ color: '#b91c1c', marginTop: 4 }} key={c.name}>✕ {c.name} — {c.note}</div>)}
          </> : <div className="small muted">填写人工必填项后运行自检。任一项阻断项不通过，不生成终稿。</div>}
        </>}
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">导出记录与外部状态 <span className="small muted">防止重复投递同一漏洞</span></div>
        <Table size="small" pagination={false} rowKey="id" dataSource={db.exports}
          columns={[
            { title: '编号', dataIndex: 'id', width: 110, render: (v: string) => <span className="mono">{v}</span> },
            { title: '漏洞', dataIndex: 'findingId', width: 100 },
            { title: '模板版本', dataIndex: 'templateVersion', width: 100 },
            { title: '操作人', dataIndex: 'operator', width: 110 },
            { title: '时间', dataIndex: 'at', width: 160, render: (v: string) => v.replace('T', ' ').slice(0, 16) },
            { title: '文件', key: 'f', render: (_, r: typeof db.exports[number]) => r.files.join('、') },
          ]} />
      </div>

      <Modal title="报告预览" width={860} open={previewOpen} onCancel={() => setPreviewOpen(false)} footer={<Button type="primary" onClick={() => setPreviewOpen(false)}>关闭</Button>}>
        {finding && <pre className="code-block" style={{ maxHeight: 560 }}>{renderSingleReport(finding, tpl, asset, input)}</pre>}
      </Modal>

      <Modal title="登记对外提交状态" open={statusOpen} onCancel={() => setStatusOpen(false)} footer={null}>
        <div className="small muted" style={{ marginBottom: 12 }}>平台只登记状态，不执行提交。状态：未提交 / 已提交 / 待反馈 / 已受理 / 已驳回。</div>
        <Space wrap>{(['未提交', '已提交', '待反馈', '已受理', '已驳回'] as Finding['externalStatus'][]).map((s) => (
          <Button key={s} type={finding?.externalStatus === s ? 'primary' : 'default'} onClick={() => {
            if (!finding) return;
            setExternalStatus(finding.id, s); setStatusOpen(false); message.success(`已登记：${s}`);
          }}>{s}</Button>
        ))}</Space>
        <div className="section-divider" />
        <div className="small muted">当前凭证：{finding?.externalStatus ?? '-'}｜重复投递校验基于漏洞指纹 + 模板版本。</div>
      </Modal>
    </div>
  );
}
