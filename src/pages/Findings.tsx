import { useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Drawer, Input, Modal, Progress, Select, Space, Table, Tag, Timeline, message } from 'antd';
import { useStore } from '../store';
import type { Finding } from '../types';
import { DEFAULT_WEIGHTS } from '../lib/risk';
import { basisMarkdown, recomputeChain } from '../lib/vulnProof';

const levelColor: Record<string, string> = { 紧急: '#dc2626', 高危: '#f97316', 中危: '#eab308', 低危: '#22c55e' };
const statusColor: Record<string, string> = { 待确认: 'default', 已确认: 'blue', 修复中: 'processing', 待复测: 'orange', 审批中: 'purple', 已接受: 'gold', 已关闭: 'success' };

const ACTIONS: Record<string, { label: string; action: string; danger?: boolean }[]> = {
  待确认: [{ label: '确认为有效', action: '确认为有效' }, { label: '标记误报', action: '标记误报', danger: true }],
  已确认: [{ label: '分派并进入修复', action: '分派处理人' }, { label: '申请风险接受', action: '申请风险接受' }],
  修复中: [{ label: '提交修复', action: '提交修复' }, { label: '申请风险接受', action: '申请风险接受' }],
  待复测: [{ label: '复测通过', action: '复测通过' }, { label: '复测不通过', action: '复测不通过', danger: true }],
  审批中: [{ label: '审批通过', action: '审批通过' }, { label: '审批驳回', action: '审批驳回', danger: true }],
  已接受: [{ label: '到期重开', action: '到期重开' }],
  已关闭: [{ label: '复发重开', action: '复发重开' }],
};

export default function Findings() {
  const { db, role, changeFinding, formalReview } = useStore();
  const [level, setLevel] = useState('all');
  const [status, setStatus] = useState('all');
  const [q, setQ] = useState('');
  const [detailId, setDetailId] = useState<string | null>(null);
  const detail = db.findings.find((f) => f.id === detailId) ?? null;
  const [acceptOpen, setAcceptOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [signs, setSigns] = useState<string[]>([]);

  const rows = useMemo(() => db.findings.filter((f) => {
    const hit = !q || [f.title, f.id, f.location, f.vulnType, f.component ?? ''].some((v) => v.toLowerCase().includes(q.toLowerCase()));
    return hit && (level === 'all' || f.riskLevel === level) && (status === 'all' || f.status === status);
  }), [db.findings, level, status, q]);

  const doAction = (f: Finding, action: string) => {
    if (action === '申请风险接受') { setAcceptOpen(true); setReason(''); setSigns([]); return; }
    const res = changeFinding(f.id, action);
    if (res.ok) message.success(res.msg);
    else message.error(res.msg);
  };

  const submitAccept = () => {
    if (!detail) return;
    if (reason.trim().length < 10) { message.error('请说明无法修复的原因、补偿措施与接受期限（不少于 10 字）'); return; }
    if (signs.length < 2) { message.error('风险接受需安全负责人与业务负责人双签'); return; }
    const res = changeFinding(detail.id, '申请风险接受', `${reason}｜双签：${signs.join('、')}`);
    if (res.ok) { message.success('已进入审批中，双签记录留痕'); setAcceptOpen(false); }
    else message.error(res.msg);
  };

  const w = db.weights ?? DEFAULT_WEIGHTS;
  const factors = detail ? [
    { name: 'S · CVSS 基础分', value: detail.scoreFactors.cvss, weight: w.cvss, contribution: w.cvss * (detail.scoreFactors.cvss / 10) * 10 },
    { name: 'E · 暴露因子', value: detail.scoreFactors.exposure, weight: w.exposure, contribution: w.exposure * detail.scoreFactors.exposure * 10 },
    { name: 'I · 资产重要性', value: detail.scoreFactors.importance, weight: w.importance, contribution: w.importance * detail.scoreFactors.importance * 10 },
    { name: 'T · 威胁因子', value: detail.scoreFactors.threat, weight: w.threat, contribution: w.threat * detail.scoreFactors.threat * 10 },
    { name: 'K · 可达性因子', value: detail.scoreFactors.reachability, weight: w.reachability, contribution: w.reachability * detail.scoreFactors.reachability * 10 },
  ] : [];

  return (
    <div>
      <Alert type="success" showIcon style={{ marginBottom: 16 }}
        message="每条漏洞自带依据与证据链，审核只是走流程"
        description="依据引用 CWE / CVSS v3.1 / OWASP / CIS 等公开标准，CVSS 分数由向量实算可复算；证据链含原始请求响应、命中点、判定逻辑、复现步骤与逐环节哈希。系统已在检出时自动完成 8 项实质校验并留痕，审核只需一键形式化确认，不必逐条判断真伪。" />
      <div className="toolbar">
        <Input.Search allowClear placeholder="搜索漏洞 / 位置 / 组件" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 280 }} />
        <Select value={level} onChange={setLevel} style={{ width: 130 }} options={[{ value: 'all', label: '全部等级' }, '紧急', '高危', '中危', '低危'].map((v) => ({ value: v, label: v === 'all' ? '全部等级' : v }))} />
        <Select value={status} onChange={setStatus} style={{ width: 140 }} options={[{ value: 'all', label: '全部状态' }, ...Object.keys(statusColor).map((v) => ({ value: v, label: v }))]} />
        <div className="spacer" />
        <Button size="small" type="primary" ghost disabled={!db.findings.some((f) => f.status === '待确认' && f.verification?.passed)}
          onClick={() => {
            const r = formalReview();
            r.reviewed ? message.success(`形式化审核通过 ${r.reviewed} 条（实质校验已由系统完成）`)
              : message.info('没有待确认且自动校验通过的漏洞');
            if (r.blocked.length) message.warning(`${r.blocked.length} 条自动校验未通过，未放行`);
          }}>一键形式化审核（{db.findings.filter((f) => f.status === '待确认' && f.verification?.passed).length}）</Button>
        <span className="small muted">共 {rows.length} 条，自动校验通过 {db.findings.filter((f) => f.verification?.passed).length} 条</span>
      </div>
      <div className="card">
        <Table size="small" rowKey="id" dataSource={rows} pagination={{ pageSize: 10, showSizeChanger: false }}
          onRow={(r) => ({ onClick: () => setDetailId(r.id), style: { cursor: 'pointer' } })}
          columns={[
            { title: '编号', dataIndex: 'id', width: 90, render: (v: string) => <span className="mono">{v}</span> },
            { title: '漏洞标题', dataIndex: 'title', width: 280, render: (v: string, r) => <div><div>{v}</div><div className="small muted mono">{r.location}{r.param ? ` · ${r.param}` : ''}</div></div> },
            { title: '资产', key: 'a', width: 130, render: (_, r) => db.assets.find((a) => a.id === r.assetId)?.name ?? r.assetId },
            { title: '类型', dataIndex: 'vulnType', width: 110, render: (v: string) => <Tag>{v}</Tag> },
            { title: '风险分', dataIndex: 'riskScore', width: 90, sorter: (a, b) => a.riskScore - b.riskScore, render: (v: number, r) => <b style={{ color: levelColor[r.riskLevel] }}>{v.toFixed(2)}</b> },
            { title: '等级', dataIndex: 'riskLevel', width: 75, render: (v: string) => <Tag color={levelColor[v]}>{v}</Tag> },
            { title: '置信度', dataIndex: 'confidence', width: 80, render: (v: number) => <span className="small">{v === 1 ? '确定' : v === 2 ? '较高' : '待复核'}</span> },
            { title: '状态', dataIndex: 'status', width: 90, render: (v: string) => <Tag color={statusColor[v]}>{v}</Tag> },
            { title: '责任人', dataIndex: 'assignee', width: 85 },
            { title: 'SLA', dataIndex: 'dueAt', width: 105, render: (v: string, r) => <span className="small" style={{ color: new Date(v) < new Date() && !['已关闭', '已接受'].includes(r.status) ? '#dc2626' : undefined }}>{v.slice(0, 10)}</span> },
          ]} />
      </div>

      <Drawer title={detail ? `${detail.id} · ${detail.title}` : ''} width={760} open={!!detail} onClose={() => setDetailId(null)}>
        {detail && <>
          <div className="three-col">
            <div><div className="small muted">风险等级</div><div style={{ fontSize: 20, fontWeight: 700, color: levelColor[detail.riskLevel] }}>{detail.riskLevel} · {detail.riskScore}</div></div>
            <div><div className="small muted">CVSS 基础分</div><div style={{ fontSize: 20, fontWeight: 700 }}>{detail.cvss}</div></div>
            <div><div className="small muted">当前状态</div><div style={{ fontSize: 20, fontWeight: 700 }}>{detail.status}</div></div>
          </div>
          <div className="section-divider" />
          <div className="card-title">基础信息 <span className="small muted">指纹 {detail.fingerprint.slice(0, 16)}…</span></div>
          {Object.entries({
            '漏洞类型': `${detail.vulnType} / ${detail.cwe}`, '所属资产': `${db.assets.find((a) => a.id === detail.assetId)?.name}（${detail.assetId}）`,
            '位置 / 参数': `${detail.location}${detail.param ? ` · ${detail.param}` : ''}`, '受影响组件': detail.component ?? '-',
            '来源引擎': detail.sources.join(' + '), '责任人 / 截止': `${detail.assignee} / ${detail.dueAt.slice(0, 10)}`,
            '对外状态': detail.externalStatus,
          }).map(([k, v]) => <div className="detail-row" key={k}><div className="k">{k}</div><div>{v}</div></div>)}

          <div className="section-divider" />
          <div className="card-title">风险评分详情 <span className="small muted">R = 10 × (Σ 权重 × 因子)，可逐项质疑与解释</span></div>
          <Table size="small" pagination={false} rowKey="name" dataSource={factors}
            columns={[
              { title: '因子', dataIndex: 'name', width: 170 },
              { title: '取值', dataIndex: 'value', width: 80, render: (v: number) => v.toFixed(2) },
              { title: '权重', dataIndex: 'weight', width: 80, render: (v: number) => v.toFixed(2) },
              { title: '贡献分', dataIndex: 'contribution', width: 90, render: (v: number) => <b>{v.toFixed(2)}</b> },
              { title: '占比', key: 'p', render: (_, r) => <Progress percent={Math.round(r.contribution / Math.max(detail.riskScore, 0.01) * 100)} size="small" showInfo={false} /> },
            ]} />
          <div className="small muted" style={{ marginTop: 8 }}>SLA：{detail.riskLevel === '紧急' ? '48 小时' : detail.riskLevel === '高危' ? '7 日' : detail.riskLevel === '中危' ? '30 日' : '90 日'}。历史评分按当时权重留存快照，不随权重变更重算。</div>

          <div className="section-divider" />
          <div className="card-title">漏洞依据 <span className="small muted">公开标准，可核验、可复算</span></div>
          {detail.basis ? <>
            <div className="detail-row"><div className="k">检测规则</div><div className="mono small">{detail.basis.ruleId} · {detail.basis.ruleName}</div></div>
            <div className="detail-row"><div className="k">缺陷分类</div><div>{detail.basis.cwe.id} {detail.basis.cwe.name} · <a href={detail.basis.cwe.url} target="_blank" rel="noreferrer">MITRE 官方条目</a></div></div>
            <div className="detail-row"><div className="k">CVSS v3.1</div><div className="mono small">{detail.basis.cvss.vector} → <b>{detail.basis.cvss.score}</b><div className="muted">{detail.basis.cvss.formula}</div></div></div>
            <div className="detail-row"><div className="k">判定逻辑</div><div className="small">{detail.basis.criterion.logic}<div className="muted">期望：{detail.basis.criterion.expected}<br />实测：{detail.basis.criterion.observed}</div></div></div>
            <div className="detail-row"><div className="k">标准条款</div><div className="small">{detail.basis.standards.map((s) => <div key={s.url}><a href={s.url} target="_blank" rel="noreferrer">{s.name} · {s.clause}</a></div>)}</div></div>
            <div className="small muted" style={{ marginTop: 8 }}>{basisMarkdown(detail.basis)}</div>
          </> : <div className="small muted">该记录生成于依据体系启用前，未附带结构化依据。</div>}

          <div className="section-divider" />
          <div className="card-title">证据链 <span className="small muted">逐环节哈希，可重算校验</span></div>
          {detail.proof ? <>
            <div className="detail-row"><div className="k">链编号 / 哈希</div><div className="mono small">{detail.proof.chainId} · {detail.proof.chainHash} <Tag color={recomputeChain(detail.proof) === detail.proof.chainHash ? 'green' : 'red'}>{recomputeChain(detail.proof) === detail.proof.chainHash ? '完整性校验通过' : '哈希不一致'}</Tag></div></div>
            <div className="detail-row"><div className="k">采集上下文</div><div className="small">作业 {detail.proof.jobId} · 策略 {detail.proof.policyId} · 授权 {detail.proof.authOrderId || '未绑定'} · {detail.proof.capturedAt.slice(0, 19).replace('T', ' ')}</div></div>
            {detail.proof.steps.map((s) => <div key={s.seq} style={{ margin: '8px 0' }}>
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 4 }}><Tag>{s.seq}</Tag>{s.label} <span className="small muted mono">hash={s.hash}</span></div>
              <pre className="code-block" style={{ maxHeight: 180, overflow: 'auto' }}>{s.payload}</pre>
            </div>)}
            <Alert type="info" showIcon style={{ marginTop: 8 }} message="证据来源声明" description={detail.proof.originNote} />
          </> : <div className="small muted">该记录生成于证据链体系启用前。{detail.evidence.map((e, i) => <div key={i} style={{ marginTop: 10 }}><Tag>{e.engine}</Tag>{e.title}<pre className="code-block">{e.raw || e.detail}</pre></div>)}</div>}

          <div className="section-divider" />
          <div className="card-title">系统自动校验 <span className="small muted">实质校验由系统完成，审核仅作流程留痕</span></div>
          {detail.verification ? <>
            <Alert type={detail.verification.passed ? 'success' : 'error'} showIcon style={{ marginBottom: 10 }}
              message={detail.verification.passed ? `自动校验通过 ${detail.verification.checks.filter((x) => x.passed).length}/${detail.verification.checks.length} 项` : '自动校验存在未通过项'}
              description={`执行者 ${detail.verification.reviewer} · ${detail.verification.verifiedAt.slice(0, 19).replace('T', ' ')} · 摘要 ${detail.verification.digest}`} />
            {detail.verification.checks.map((x, i) => <div className="small" key={i} style={{ margin: '3px 0', color: x.passed ? '#16a34a' : '#dc2626' }}>{x.passed ? '✓' : '✗'} {x.name} — <span className="muted">{x.detail}</span></div>)}
          </> : <div className="small muted">未执行自动校验。</div>}

          <div className="section-divider" />
          <div className="card-title">处置动作 <span className="small muted">当前状态「{detail.status}」允许的动作</span></div>
          <Space wrap>
            {(ACTIONS[detail.status] ?? []).map((a) => <Button key={a.action} size="small" danger={a.danger} type={a.danger ? 'default' : 'primary'} ghost={a.danger} onClick={() => doAction(detail, a.action)}>{a.label}</Button>)}
            {!ACTIONS[detail.status]?.length && <span className="small muted">无可用动作</span>}
          </Space>
          <div className="small muted" style={{ marginTop: 10 }}>修复建议：{detail.remediation}</div>

          <div className="section-divider" />
          <div className="card-title">状态流转记录</div>
          <Timeline items={detail.history.map((h) => ({ children: <span><b>{h.action}</b> · {h.actor} · {h.at.slice(0, 16).replace('T', ' ')}{h.note ? ` · ${h.note}` : ''}</span> }))} />
        </>}
      </Drawer>

      <Modal title="风险接受申请" open={acceptOpen} onOk={submitAccept} onCancel={() => setAcceptOpen(false)} okText="提交审批" cancelText="取消">
        <Alert type="warning" showIcon className="steps-tip" message="风险接受不是「关闭」的替代说法" description="需说明无法修复原因、补偿措施与接受期限，经安全负责人与业务负责人双签后生效，到期自动重新打开为待处置。" />
        <div className="small muted" style={{ marginBottom: 6 }}>原因、补偿措施与期限</div>
        <Input.TextArea rows={4} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="例如：该接口下线排期至 2027-01，已限制访问来源并启用 WAF 虚拟补丁，接受至 2027-02-01。" />
        <div style={{ marginTop: 14 }}><Checkbox.Group value={signs} onChange={(v) => setSigns(v as string[])} options={['安全负责人已签', '业务负责人已签']} /></div>
        <div className="small muted" style={{ marginTop: 8 }}>当前操作角色：{role}</div>
      </Modal>
    </div>
  );
}
