import { useMemo, useState } from 'react';
import { Alert, Input, Select, Table, Tag } from 'antd';
import { useStore } from '../store';

export default function Audit() {
  const { db, role } = useStore();
  const [q, setQ] = useState('');
  const [kind, setKind] = useState('all');
  const rows = useMemo(() => db.audits.filter((a) =>
    (!q || [a.actor, a.action, a.object, a.traceId].some((v) => v.toLowerCase().includes(q.toLowerCase()))) &&
    (kind === 'all' || a.kind === kind)), [db.audits, q, kind]);

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="两层审计共用追踪号（trace_id）"
        description="操作审计记录「谁在什么时候对什么做了什么」，行为审计记录「平台在什么时候对什么目标做了什么动作」。审计日志写入独立的追加式存储，平台管理员亦不可修改或删除。当前角色只读查看。" />
      <div className="toolbar">
        <Input.Search allowClear placeholder="搜索操作人 / 动作 / 对象 / trace_id" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 320 }} />
        <Select value={kind} onChange={setKind} style={{ width: 150 }} options={[{ value: 'all', label: '全部类型' }, { value: '操作审计', label: '操作审计' }, { value: '行为审计', label: '行为审计' }]} />
        <div className="spacer" />
        <span className="small muted">共 {rows.length} 条 · 当前角色 {role}</span>
      </div>
      <div className="card">
        <Table size="small" rowKey="id" dataSource={rows} pagination={{ pageSize: 12 }}
          columns={[
            { title: '编号', dataIndex: 'id', width: 130, render: (v: string) => <span className="mono">{v}</span> },
            { title: '时间', dataIndex: 'at', width: 165, render: (v: string) => v.replace('T', ' ').slice(0, 19) },
            { title: '类型', dataIndex: 'kind', width: 100, render: (v: string) => <Tag color={v === '操作审计' ? 'blue' : 'purple'}>{v}</Tag> },
            { title: '操作人', dataIndex: 'actor', width: 100 },
            { title: '动作', dataIndex: 'action', width: 220 },
            { title: '对象', dataIndex: 'object', width: 190, render: (v: string) => <span className="mono small">{v}</span> },
            { title: '变更前', dataIndex: 'before', width: 90, render: (v?: string) => v || '-' },
            { title: '变更后', dataIndex: 'after', width: 110, render: (v?: string) => v || '-' },
            { title: '来源 IP', dataIndex: 'ip', width: 110 },
            { title: 'trace_id', dataIndex: 'traceId', width: 100, render: (v: string) => <span className="mono small">{v}</span> },
          ]} />
      </div>
    </div>
  );
}
