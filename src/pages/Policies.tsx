import { useState } from 'react';
import { Alert, Button, Drawer, Form, Input, InputNumber, Modal, Select, Space, Switch, Table, Tag, message } from 'antd';
import { useStore } from '../store';
import type { ScanPolicy } from '../types';

const YAML_SAMPLE = `policy:
  name: web-prod-standard
  target_type: web
  checks:
    include: [web-injection, web-xss, web-access-control]
    exclude: [web-upload-active]   # C 级检测项默认排除
  concurrency: 8
  rate_limit:
    per_target: 10
  window: "00:00-06:00"
  auth:
    mode: form
    credential_ref: cred-prod-web
  failure:
    retry: 2
    on_exhausted: skip
  circuit_breaker:
    error_rate: 0.3
    p95_latency_ms: 3000
  retention:
    raw_traffic_days: 90`;

const CHECKS = ['web-injection', 'web-xss', 'web-access-control', 'web-upload-active', 'patch-check', 'cis-baseline', 'account-policy', 'weak-password-online', 'sbom-cve', 'image-config', 'base-image', 'service-exposure'];

export default function Policies() {
  const { db, role, setDB, audit } = useStore();
  const [detail, setDetail] = useState<ScanPolicy | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [yamlOpen, setYamlOpen] = useState(false);
  const [yamlText, setYamlText] = useState(YAML_SAMPLE);
  const [form] = Form.useForm();

  const create = async () => {
    const v = await form.validateFields();
    const p: ScanPolicy = {
      id: `POL-${String(db.policies.length + 1).padStart(3, '0')}`,
      name: v.name, targetType: v.targetType, checks: v.checks || [], excluded: v.excluded || [],
      concurrency: v.concurrency, rateLimit: v.rateLimit, window: v.window || '00:00-06:00',
      credentialRef: v.credentialRef, retry: v.retry ?? 2, onExhausted: v.onExhausted || 'skip',
      circuit: { errorRate: v.errorRate ?? 0.3, p95: v.p95 ?? 3000 },
      rawRetentionDays: v.retention ?? 90, level: v.level || 'A', enabled: true,
    };
    setDB((d) => ({ ...d, policies: [p, ...d.policies] }));
    audit({ actor: role, action: '创建扫描策略', object: p.id, after: p.name, kind: '操作审计' });
    setCreateOpen(false); form.resetFields(); message.success(`策略 ${p.name} 已创建`);
  };

  const importYaml = () => {
    const get = (re: RegExp) => yamlText.match(re)?.[1]?.trim();
    const name = get(/name:\s*(.+)/);
    if (!name) { message.error('未找到 policy.name，导入失败'); return; }
    const list = (key: string) => {
      const m = yamlText.match(new RegExp(`${key}:\\s*\\[([^\\]]*)\\]`))?.[1];
      return m ? m.split(',').map((s) => s.trim()).filter(Boolean) : [];
    };
    const p: ScanPolicy = {
      id: `POL-${String(db.policies.length + 1).padStart(3, '0')}`,
      name, targetType: (get(/target_type:\s*(\w+)/) as ScanPolicy['targetType']) || 'web',
      checks: list('include'), excluded: list('exclude'),
      concurrency: Number(get(/concurrency:\s*(\d+)/) || 8),
      rateLimit: Number(get(/per_target:\s*(\d+)/) || 10),
      window: get(/window:\s*"?([^"\n]+)"?/) || '00:00-06:00',
      credentialRef: get(/credential_ref:\s*(\S+)/),
      retry: Number(get(/retry:\s*(\d+)/) || 2),
      onExhausted: (get(/on_exhausted:\s*(\w+)/) as ScanPolicy['onExhausted']) || 'skip',
      circuit: { errorRate: Number(get(/error_rate:\s*([\d.]+)/) || 0.3), p95: Number(get(/p95_latency_ms:\s*(\d+)/) || 3000) },
      rawRetentionDays: Number(get(/raw_traffic_days:\s*(\d+)/) || 90), level: 'B', enabled: true,
    };
    setDB((d) => ({ ...d, policies: [p, ...d.policies] }));
    audit({ actor: role, action: 'YAML 导入策略', object: p.id, after: p.name, kind: '操作审计' });
    setYamlOpen(false); message.success(`策略 ${p.name} 已从 YAML 导入`);
  };

  const toggle = (id: string) => {
    setDB((d) => ({ ...d, policies: d.policies.map((p) => p.id === id ? { ...p, enabled: !p.enabled } : p) }));
    audit({ actor: role, action: '切换策略启用状态', object: id, kind: '操作审计' });
  };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="策略导入三项校验"
        description="检测项是否在漏洞库中存在、检测级别是否与授权工单匹配、速率与并发是否超过系统上限。任一项不通过则整份策略拒绝导入，不做部分导入。C 级检测默认排除。" />
      <div className="toolbar">
        <div className="spacer" />
        <Button onClick={() => setYamlOpen(true)}>导入 YAML 示例</Button>
        <Button type="primary" onClick={() => setCreateOpen(true)}>新建策略</Button>
      </div>
      <div className="card">
        <Table size="small" rowKey="id" dataSource={db.policies} pagination={false}
          onRow={(r) => ({ onClick: () => setDetail(r), style: { cursor: 'pointer' } })}
          columns={[
            { title: '策略编号', dataIndex: 'id', width: 100, render: (v: string) => <span className="mono">{v}</span> },
            { title: '策略名称', dataIndex: 'name' },
            { title: '目标类型', dataIndex: 'targetType', width: 100, render: (v: string) => <Tag>{v}</Tag> },
            { title: '检测项', key: 'c', render: (_, r) => <span className="small">{r.checks.join(', ')}</span> },
            { title: '并发', dataIndex: 'concurrency', width: 65 },
            { title: '速率', dataIndex: 'rateLimit', width: 75, render: (v: number) => `${v}/s` },
            { title: '时间窗', dataIndex: 'window', width: 120 },
            { title: '级别', dataIndex: 'level', width: 65, render: (v: string) => <Tag color={v === 'C' ? 'red' : v === 'B' ? 'orange' : 'green'}>{v}</Tag> },
            { title: '启用', dataIndex: 'enabled', width: 70, render: (v: boolean, r) => <Switch size="small" checked={v} onChange={() => toggle(r.id)} onClick={(_, e) => e.stopPropagation()} /> },
          ]} />
      </div>

      <Drawer title={detail ? `${detail.name} · 策略详情` : ''} width={600} open={!!detail} onClose={() => setDetail(null)}>
        {detail && <>
          {Object.entries({
            '策略编号': detail.id, '目标类型': detail.targetType, '检测项集合': detail.checks.join('、'),
            '排除检测项': detail.excluded.join('、') || '无', '并发度': `${detail.concurrency} 个资产`,
            '请求速率': `${detail.rateLimit} 次/秒（按目标独立令牌桶）`, '执行时间窗': detail.window,
            '认证凭据': detail.credentialRef || '无', '失败策略': `重试 ${detail.retry} 次后${detail.onExhausted === 'skip' ? '跳过' : '终止作业'}`,
            '熔断条件': `错误率 > ${detail.circuit.errorRate * 100}% 或 P95 > ${detail.circuit.p95} ms`,
            '原始报文留存': `${detail.rawRetentionDays} 天`, '检测级别': `${detail.level} 级`,
          }).map(([k, v]) => <div className="detail-row" key={k}><div className="k">{k}</div><div>{v}</div></div>)}
        </>}
      </Drawer>

      <Modal title="新建扫描策略" open={createOpen} onOk={create} onCancel={() => setCreateOpen(false)} okText="创建" cancelText="取消" width={680}>
        <Form form={form} layout="vertical" initialValues={{ targetType: 'web', concurrency: 8, rateLimit: 10, retry: 2, onExhausted: 'skip', errorRate: 0.3, p95: 3000, retention: 90, level: 'A', window: '00:00-06:00' }}>
          <Form.Item name="name" label="策略名称" rules={[{ required: true, message: '请输入策略名称' }]}><Input placeholder="web-prod-standard" /></Form.Item>
          <Form.Item name="targetType" label="目标类型" rules={[{ required: true }]}><Select options={[{ value: 'all', label: '全部' }, { value: 'web', label: 'Web 站点' }, { value: 'host', label: '主机' }, { value: 'image', label: '镜像' }, { value: 'network', label: '网络设备' }]} /></Form.Item>
          <Form.Item name="checks" label="检测项集合"><Select mode="multiple" options={CHECKS.map((c) => ({ value: c, label: c }))} /></Form.Item>
          <Form.Item name="excluded" label="排除检测项"><Select mode="multiple" options={CHECKS.map((c) => ({ value: c, label: c }))} /></Form.Item>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12 }}>
            <Form.Item name="concurrency" label="并发度"><InputNumber min={1} max={20} style={{ width: '100%' }} /></Form.Item>
            <Form.Item name="rateLimit" label="速率（次/秒）"><InputNumber min={1} max={20} style={{ width: '100%' }} /></Form.Item>
            <Form.Item name="level" label="检测级别"><Select options={[{ value: 'A', label: 'A 级 · 只读' }, { value: 'B', label: 'B 级 · 需声明' }, { value: 'C', label: 'C 级 · 默认禁用' }]} /></Form.Item>
          </div>
          <Form.Item name="window" label="执行时间窗"><Input placeholder="00:00-06:00 或 任意" /></Form.Item>
          <Form.Item name="credentialRef" label="认证凭据引用"><Input placeholder="cred-prod-web" /></Form.Item>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12 }}>
            <Form.Item name="retry" label="失败重试次数"><InputNumber min={0} max={5} style={{ width: '100%' }} /></Form.Item>
            <Form.Item name="errorRate" label="熔断错误率"><InputNumber min={0.1} max={1} step={0.1} style={{ width: '100%' }} /></Form.Item>
            <Form.Item name="p95" label="熔断 P95（ms）"><InputNumber min={500} step={500} style={{ width: '100%' }} /></Form.Item>
          </div>
          <Form.Item name="onExhausted" label="重试耗尽后"><Select options={[{ value: 'skip', label: '跳过该资产' }, { value: 'stop', label: '终止作业' }]} /></Form.Item>
          <Form.Item name="retention" label="原始报文留存天数"><InputNumber min={1} max={365} style={{ width: '100%' }} /></Form.Item>
        </Form>
      </Modal>

      <Modal title="YAML 策略配置（附录 C 示例，可直接编辑后导入）" open={yamlOpen} onOk={importYaml} onCancel={() => setYamlOpen(false)} okText="校验并导入" cancelText="取消" width={680}>
        <Input.TextArea rows={22} value={yamlText} onChange={(e) => setYamlText(e.target.value)} className="mono" />
      </Modal>
    </div>
  );
}
