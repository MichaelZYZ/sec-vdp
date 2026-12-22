import { useMemo, useState } from 'react';
import { Alert, Button, DatePicker, Drawer, Form, Input, InputNumber, Modal, Select, Table, Tag, message } from 'antd';
import dayjs from 'dayjs';
import { useStore } from '../store';
import type { AuthOrder } from '../types';

export default function AuthOrders() {
  const { db, role, setDB, audit } = useStore();
  const [detail, setDetail] = useState<AuthOrder | null>(null);
  const [open, setOpen] = useState(false);
  const [form] = Form.useForm();

  const rows = useMemo(() => db.authOrders.map((o) => ({
    ...o,
    days: dayjs(o.validTo).diff(dayjs(), 'day'),
  })), [db.authOrders]);

  const create = async () => {
    const v = await form.validateFields();
    const o: AuthOrder = {
      id: `AUTH-${String(db.authOrders.length + 1).padStart(3, '0')}`,
      title: v.title, scope: String(v.scope).split(/[,，\n]/).map((s: string) => s.trim()).filter(Boolean),
      validFrom: v.validity[0].toISOString(), validTo: v.validity[1].toISOString(),
      approver: v.approver, maxLevel: v.maxLevel, maxRate: v.maxRate, status: '有效', purpose: v.purpose,
    };
    setDB((d) => ({ ...d, authOrders: [o, ...d.authOrders] }));
    audit({ actor: role, action: '创建扫描授权工单', object: o.id, after: `${o.scope.length} 项授权范围`, kind: '操作审计' });
    setOpen(false); form.resetFields(); message.success(`授权工单 ${o.id} 已创建`);
  };

  const revoke = (o: AuthOrder) => {
    setDB((d) => ({ ...d, authOrders: d.authOrders.map((x) => x.id === o.id ? { ...x, status: '已撤销' } : x) }));
    audit({ actor: role, action: '撤销授权工单', object: o.id, before: o.status, after: '已撤销', kind: '操作审计' });
    message.success('工单已撤销，关联策略自动失效');
  };

  return (
    <div>
      <Alert type="warning" showIcon style={{ marginBottom: 16 }}
        message="授权是执行链路上的强制前置条件"
        description="发起扫描前必须关联有效授权工单；执行时校验目标是否在范围内、时间是否有效、检测级别与速率是否超出授权。工单到期后关联策略自动失效，避免「一次授权、长期扫描」。" />
      <div className="toolbar">
        <div className="spacer" />
        <Button type="primary" onClick={() => setOpen(true)}>新建授权工单</Button>
      </div>
      <div className="card">
        <Table size="small" rowKey="id" dataSource={rows} pagination={false}
          onRow={(r) => ({ onClick: () => setDetail(r), style: { cursor: 'pointer' } })}
          columns={[
            { title: '工单编号', dataIndex: 'id', width: 105, render: (v: string) => <span className="mono">{v}</span> },
            { title: '标题', dataIndex: 'title' },
            { title: '授权范围', key: 's', render: (_, r) => <span className="small">{r.scope.slice(0, 3).join('、')}{r.scope.length > 3 ? ` 等 ${r.scope.length} 项` : ''}</span> },
            { title: '有效期', key: 'v', width: 190, render: (_, r) => <span className="small">{r.validFrom.slice(0, 10)} ~ {r.validTo.slice(0, 10)}</span> },
            { title: '审批人', dataIndex: 'approver', width: 90 },
            { title: '允许级别', dataIndex: 'maxLevel', width: 85, render: (v: string) => <Tag color={v === 'C' ? 'red' : v === 'B' ? 'orange' : 'green'}>{v}</Tag> },
            { title: '速率上限', dataIndex: 'maxRate', width: 85, render: (v: number) => `${v}/s` },
            { title: '状态', dataIndex: 'status', width: 90, render: (v: string, r) => <Tag color={v === '有效' ? 'green' : 'default'}>{v}{v === '有效' && r.days <= 7 ? ` · ${r.days}天` : ''}</Tag> },
          ]} />
      </div>

      <Drawer title={detail ? `${detail.id} · 授权工单详情` : ''} width={600} open={!!detail} onClose={() => setDetail(null)}>
        {detail && <>
          <div className="detail-row"><div className="k">标题</div><div>{detail.title}</div></div>
          <div className="detail-row"><div className="k">用途</div><div>{detail.purpose}</div></div>
          <div className="detail-row"><div className="k">授权人</div><div>{detail.approver}</div></div>
          <div className="detail-row"><div className="k">有效期</div><div>{detail.validFrom.slice(0, 16).replace('T', ' ')} ~ {detail.validTo.slice(0, 16).replace('T', ' ')}</div></div>
          <div className="detail-row"><div className="k">允许级别</div><div>{detail.maxLevel} 级</div></div>
          <div className="detail-row"><div className="k">速率上限</div><div>{detail.maxRate} 次/秒</div></div>
          <div className="detail-row"><div className="k">状态</div><div><Tag color={detail.status === '有效' ? 'green' : 'default'}>{detail.status}</Tag></div></div>
          <div className="section-divider" />
          <div className="card-title">授权范围（IP 段 / 域名 / 资产标识）</div>
          {detail.scope.map((s) => <Tag key={s} style={{ marginBottom: 8 }}>{s}</Tag>)}
          <div className="section-divider" />
          {(role === '平台管理员' || role === '审批人') && detail.status === '有效' && <Button danger onClick={() => revoke(detail)}>撤销授权</Button>}
        </>}
      </Drawer>

      <Modal title="新建扫描授权工单" open={open} onOk={create} onCancel={() => setOpen(false)} okText="创建" cancelText="取消" width={640}>
        <Form form={form} layout="vertical" initialValues={{ maxLevel: 'A', maxRate: 10, validity: [dayjs(), dayjs().add(30, 'day')] }}>
          <Form.Item name="title" label="工单标题" rules={[{ required: true }]}><Input placeholder="生产资产例行扫描授权" /></Form.Item>
          <Form.Item name="scope" label="授权范围（逗号分隔 IP 段 / 域名 / 资产标识）" rules={[{ required: true }]}><Input.TextArea rows={3} placeholder="your-domain.com, 192.168.1.0/24, 资产ID" /></Form.Item>
          <Form.Item name="validity" label="有效期" rules={[{ required: true }]}><DatePicker.RangePicker style={{ width: '100%' }} /></Form.Item>
          <Form.Item name="approver" label="授权人" rules={[{ required: true }]}><Input placeholder="孙建国" /></Form.Item>
          <Form.Item name="purpose" label="授权用途"><Input placeholder="季度例行漏洞检测" /></Form.Item>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <Form.Item name="maxLevel" label="允许检测级别"><Select options={[{ value: 'A', label: 'A 级 · 只读探测' }, { value: 'B', label: 'B 级 · 需声明' }, { value: 'C', label: 'C 级 · 特殊审批' }]} /></Form.Item>
            <Form.Item name="maxRate" label="速率上限（次/秒）"><InputNumber min={1} max={20} style={{ width: '100%' }} /></Form.Item>
          </div>
        </Form>
      </Modal>
    </div>
  );
}
