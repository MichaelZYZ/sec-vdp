import { useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Drawer, Form, Input, Modal, Progress, Select, Space, Table, Tag, Timeline, message } from 'antd';
import { useStore } from '../store';
import type { ScanJob } from '../types';

const statusColor: Record<string, string> = { 成功: 'green', 部分成功: 'orange', 失败: 'red', 已熔断: 'red', 执行中: 'blue', 排队: 'default', 待授权: 'default', 已取消: 'default' };

export default function Jobs() {
  const { db, role, checkGates, addJob, cancelJob, advanceJob } = useStore();
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<ScanJob | null>(null);
  const [form] = Form.useForm();
  const [policyId, setPolicyId] = useState('');
  const [assetIds, setAssetIds] = useState<string[]>([]);
  const [orderId, setOrderId] = useState('');

  const policy = db.policies.find((p) => p.id === policyId);
  const order = db.authOrders.find((o) => o.id === orderId);
  const candidates = useMemo(() => db.assets.filter((a) => !policy || policy.targetType === 'all' || a.type === policy.targetType), [db.assets, policy]);
  const selectedAssets = db.assets.filter((a) => assetIds.includes(a.id));
  const issues = policy ? checkGates(policy, order, selectedAssets) : [];

  const submit = async () => {
    const v = await form.validateFields();
    if (issues.length) { message.error(`执行前闸门校验未通过：${issues[0]}`); return; }
    const job: ScanJob = {
      id: `JOB-${String(db.jobs.length + 1).padStart(4, '0')}`,
      name: v.name, policyId, authOrderId: orderId, assetIds,
      status: '排队', createdAt: new Date().toISOString(),
      tasks: assetIds.map((id, i) => ({ id: `JOB-${String(db.jobs.length + 1).padStart(4, '0')}-T${i + 1}`, assetId: id, status: '排队', checks: policy?.checks ?? [], progress: 0 })),
      mode: '模拟执行',
    };
    addJob(job); setOpen(false); form.resetFields(); setPolicyId(''); setAssetIds([]); setOrderId('');
    message.success('作业已创建并通过五道闸门校验，可在列表中推进模拟执行');
  };

  const run = (j: ScanJob) => { advanceJob(j.id); message.info(`${j.id} 已推进一步（模拟引擎）`); };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="扫描行为五道闸门（串联，任一不通过即终止执行）"
        description="资产归属校验 → 授权工单校验 → 检测级别校验 → 速率与时间窗 → 运行时熔断。作业 / 任务 / 检测项三层模型支持部分成功；任务键由「作业标识 + 资产标识 + 检测项标识 + 轮次」构成，保证幂等。" />
      <div className="toolbar">
        <div className="spacer" />
        <Button type="primary" onClick={() => setOpen(true)}>创建扫描作业</Button>
      </div>
      <div className="card">
        <Table size="small" rowKey="id" dataSource={db.jobs} pagination={{ pageSize: 10 }}
          columns={[
            { title: '作业编号', dataIndex: 'id', width: 110, render: (v: string) => <span className="mono">{v}</span> },
            { title: '作业名称', dataIndex: 'name' },
            { title: '策略', dataIndex: 'policyId', width: 100, render: (v: string) => <span className="mono small">{v}</span> },
            { title: '授权工单', dataIndex: 'authOrderId', width: 110, render: (v: string) => <span className="mono small">{v}</span> },
            { title: '资产数', dataIndex: 'assetIds', width: 75, render: (v: string[]) => v.length },
            { title: '状态', dataIndex: 'status', width: 95, render: (v: string) => <Tag color={statusColor[v]}>{v}</Tag> },
            { title: '进度', key: 'p', width: 150, render: (_, r: ScanJob) => {
              const p = Math.round(r.tasks.reduce((s, t) => s + t.progress, 0) / (r.tasks.length || 1));
              return <Progress percent={p} size="small" status={r.status === '已熔断' ? 'exception' : r.status === '成功' ? 'success' : 'active'} />;
            } },
            { title: '执行方式', dataIndex: 'mode', width: 100, render: () => <Tag>模拟引擎</Tag> },
            { title: '操作', key: 'a', width: 150, render: (_, r) => <Space size={4}>
              <Button size="small" type="link" onClick={() => setDetail(r)}>详情</Button>
              {['排队', '执行中'].includes(r.status) && <Button size="small" type="link" onClick={() => run(r)}>推进一步</Button>}
              {['排队', '执行中'].includes(r.status) && <Button size="small" type="link" danger onClick={() => cancelJob(r.id)}>取消</Button>}
            </Space> },
          ]} />
      </div>

      <Drawer title={detail ? `${detail.id} · 作业详情` : ''} width={680} open={!!detail} onClose={() => setDetail(null)}>
        {detail && <>
          {Object.entries({ '作业名称': detail.name, '策略': db.policies.find((p) => p.id === detail.policyId)?.name ?? detail.policyId, '授权工单': db.authOrders.find((o) => o.id === detail.authOrderId)?.title ?? detail.authOrderId, '状态': detail.status, '创建时间': detail.createdAt.replace('T', ' ').slice(0, 19) }).map(([k, v]) => <div className="detail-row" key={k}><div className="k">{k}</div><div>{v}</div></div>)}
          {detail.circuitReason && <Alert type="error" showIcon message="运行时熔断" description={detail.circuitReason} style={{ marginTop: 12 }} />}
          <div className="section-divider" />
          <div className="card-title">任务分片（{detail.tasks.length}）</div>
          {detail.tasks.map((t) => {
            const a = db.assets.find((x) => x.id === t.assetId);
            return <div key={t.id} style={{ marginBottom: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13 }}><span className="mono">{t.id}</span><span>{a?.name ?? t.assetId} · <Tag color={statusColor[t.status]}>{t.status}</Tag></span></div>
              <Progress percent={t.progress} size="small" showInfo={false} />
            </div>;
          })}
          <div className="section-divider" />
          <div className="card-title">执行轨迹</div>
          <Timeline items={[
            { children: `${detail.createdAt.slice(11, 19)} 作业创建，五道闸门校验通过` },
            { children: `${detail.startedAt?.slice(11, 19) ?? '-'} 任务分片投递至模拟引擎` },
            ...(detail.finishedAt ? [{ children: `${detail.finishedAt.slice(11, 19)} 作业结束：${detail.status}，结果已归一化入库` }] : []),
          ]} />
        </>}
      </Drawer>

      <Modal title="创建扫描作业" open={open} onOk={submit} onCancel={() => setOpen(false)} okText="创建并执行校验" cancelText="取消" width={720}>
        <Form form={form} layout="vertical" initialValues={{ name: '' }}>
          <Form.Item name="name" label="作业名称" rules={[{ required: true, message: '请输入作业名称' }]}><Input placeholder="生产站点例行全量扫描" /></Form.Item>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <Form.Item label="扫描策略" rules={[{ required: true }]}>
              <Select value={policyId} onChange={(v) => { setPolicyId(v); setAssetIds([]); }} placeholder="选择策略"
                options={db.policies.filter((p) => p.enabled).map((p) => ({ value: p.id, label: `${p.name} (${p.level} 级)` }))} />
            </Form.Item>
            <Form.Item label="授权工单" rules={[{ required: true }]}>
              <Select value={orderId} onChange={setOrderId} placeholder="选择有效工单"
                options={db.authOrders.filter((o) => o.status === '有效').map((o) => ({ value: o.id, label: `${o.id} · ${o.title}` }))} />
            </Form.Item>
          </div>
          <Form.Item label="目标资产（按策略类型过滤）" rules={[{ required: true }]}>
            <Checkbox.Group value={assetIds} onChange={(v) => setAssetIds(v as string[])} options={candidates.map((a) => ({ value: a.id, label: `${a.name} (${a.address})` }))} />
          </Form.Item>
        </Form>
        <div className="section-divider" />
        <div className="card-title">执行前五道闸门校验 <span className="small muted">{issues.length ? `${issues.length} 项未通过` : '全部通过'}</span></div>
        {!policy || !order || !assetIds.length ? <div className="small muted">选择策略、授权工单与目标资产后自动校验。</div> : issues.length ? issues.map((s) => <div className="gate-item fail" key={s}><b>✕</b><span>{s}</span></div>) : <div className="gate-item"><b style={{ color: '#16a34a' }}>✓</b><span>资产归属、授权范围、检测级别、速率时间窗均通过；C 级检测未启用。</span></div>}
      </Modal>
    </div>
  );
}
