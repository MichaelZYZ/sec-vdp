import { useMemo, useState } from 'react';
import { Alert, Button, Drawer, Input, Modal, Select, Space, Table, Tag, message } from 'antd';
import { useStore } from '../store';
import type { Asset } from '../types';

export default function Assets() {
  const { db, role, setDB, audit } = useStore();
  const [q, setQ] = useState('');
  const [type, setType] = useState<string>('all');
  const [importance, setImportance] = useState<string>('all');
  const [detail, setDetail] = useState<Asset | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('[\n  { "name": "新资产", "type": "host", "address": "10.20.9.10", "org": "电商事业部", "owner": "张伟", "importance": "一般", "exposure": "内网" }\n]');

  const rows = useMemo(() => db.assets.filter((a) => {
    const hit = !q || [a.name, a.id, a.address, a.owner, a.org].some((v) => v.toLowerCase().includes(q.toLowerCase()));
    return hit && (type === 'all' || a.type === type) && (importance === 'all' || a.importance === importance);
  }), [db.assets, q, type, importance]);

  const typeName: Record<string, string> = { web: 'Web 站点', host: '主机', image: '镜像', network: '网络设备' };
  const typeColor: Record<string, string> = { web: 'blue', host: 'purple', image: 'cyan', network: 'orange' };

  const doImport = () => {
    try {
      const parsed = JSON.parse(importText) as Partial<Asset>[];
      if (!Array.isArray(parsed) || !parsed.length) throw new Error('需提供非空数组');
      const added: Asset[] = parsed.map((p, i) => ({
        id: p.id || `AST-${Date.now().toString(36).slice(-6).toUpperCase()}${i}`,
        name: p.name || '未命名资产', type: p.type || 'host', address: p.address || '-',
        org: p.org || '未分配', owner: p.owner || '待认领',
        importance: p.importance || '一般', exposure: p.exposure || '内网',
        sensitivity: p.sensitivity || '无敏感数据', lifecycle: '待确认',
        sources: ['手工导入'], components: p.components || [], firstSeen: new Date().toISOString(),
        lastSeen: new Date().toISOString(), tags: p.tags || [],
      }));
      setDB((d) => ({ ...d, assets: [...added, ...d.assets] }));
      audit({ actor: role, action: '批量导入资产', object: `${added.length} 条`, after: '待确认', kind: '操作审计' });
      setImportOpen(false);
      message.success(`已导入 ${added.length} 条资产，进入待确认队列`);
    } catch (e) { message.error(`导入失败：${(e as Error).message}`); }
  };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="资产唯一标识策略"
        description="主机以「序列号 + 内网主地址」为主键，站点以「归一化域名 + 端口」为标识，镜像以「仓库地址 + 镜像名 + 摘要」为标识。多源冲突字段进入待确认队列，由资产责任人确认，不做静默覆盖。" />
      <div className="toolbar">
        <Input.Search allowClear placeholder="搜索名称 / 标识 / 地址 / 责任人" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 300 }} />
        <Select value={type} onChange={setType} style={{ width: 150 }} options={[{ value: 'all', label: '全部类型' }, ...Object.entries(typeName).map(([value, label]) => ({ value, label }))]} />
        <Select value={importance} onChange={setImportance} style={{ width: 150 }} options={['all', '核心', '重要', '一般', '测试'].map((v) => ({ value: v, label: v === 'all' ? '全部重要性' : v }))} />
        <div className="spacer" />
        <Button type="primary" onClick={() => setImportOpen(true)}>批量导入资产</Button>
      </div>
      <div className="card">
        <Table
          size="small" rowKey="id" dataSource={rows} pagination={{ pageSize: 10, showSizeChanger: false }}
          onRow={(r) => ({ onClick: () => setDetail(r), style: { cursor: 'pointer' } })}
          columns={[
            { title: '资产标识', dataIndex: 'id', width: 105, render: (v: string) => <span className="mono">{v}</span> },
            { title: '名称 / 地址', key: 'na', render: (_, r) => <div><div style={{ fontWeight: 600 }}>{r.name}</div><div className="small muted mono">{r.address}</div></div> },
            { title: '类型', dataIndex: 'type', width: 100, render: (v: string) => <Tag color={typeColor[v]}>{typeName[v]}</Tag> },
            { title: '归属组织', dataIndex: 'org', width: 120 },
            { title: '责任人', dataIndex: 'owner', width: 90 },
            { title: '重要性', dataIndex: 'importance', width: 80, render: (v: string) => <Tag color={v === '核心' ? 'red' : v === '重要' ? 'orange' : 'default'}>{v}</Tag> },
            { title: '暴露属性', dataIndex: 'exposure', width: 90, render: (v: string) => <Tag color={v === '互联网' ? 'red' : v === '内网' ? 'blue' : 'default'}>{v}</Tag> },
            { title: '生命周期', dataIndex: 'lifecycle', width: 90, render: (v: string) => <span className={v === '在用' ? '' : 'muted'}>{v}</span> },
            { title: '组件数', key: 'c', width: 80, render: (_, r) => r.components.length },
          ]}
        />
      </div>

      <Drawer title={detail ? `${detail.name} · 资产详情` : ''} width={620} open={!!detail} onClose={() => setDetail(null)}>
        {detail && <>
          <div className="card-title">基础信息 <span className="small muted">识别信息由采集自动维护，管理信息由责任人维护</span></div>
          <div className="detail-row"><div className="k">资产标识</div><div className="mono">{detail.id}</div></div>
          <div className="detail-row"><div className="k">类型 / 地址</div><div>{typeName[detail.type]} · {detail.address}</div></div>
          <div className="detail-row"><div className="k">归属 / 责任人</div><div>{detail.org} / {detail.owner}</div></div>
          <div className="detail-row"><div className="k">业务重要性</div><div>{detail.importance}</div></div>
          <div className="detail-row"><div className="k">暴露属性</div><div>{detail.exposure}</div></div>
          <div className="detail-row"><div className="k">数据敏感度</div><div>{detail.sensitivity}</div></div>
          <div className="detail-row"><div className="k">数据来源</div><div>{detail.sources.map((s) => <Tag key={s}>{s}</Tag>)}</div></div>
          <div className="detail-row"><div className="k">首次 / 最近发现</div><div className="small">{detail.firstSeen.slice(0, 10)} / {detail.lastSeen.slice(0, 10)}</div></div>

          <div className="section-divider" />
          <div className="card-title">组件清单 <span className="small muted">置信度低于阈值仅展示，不参与漏洞匹配</span></div>
          <Table size="small" pagination={false} rowKey="id" dataSource={detail.components}
            columns={[
              { title: '组件', dataIndex: 'name' },
              { title: '版本', dataIndex: 'version', width: 100 },
              { title: 'CPE', dataIndex: 'cpe', render: (v: string) => <span className="mono small">{v || '-'}</span> },
              { title: '置信度', dataIndex: 'confidence', width: 90, render: (v: number) => <Tag color={v >= 90 ? 'green' : v >= 70 ? 'orange' : 'default'}>{v}%</Tag> },
              { title: '来源', dataIndex: 'source', width: 100 },
            ]} />

          <div className="section-divider" />
          <div className="card-title">关联漏洞 <span className="small muted">{db.findings.filter((f) => f.assetId === detail.id).length} 条</span></div>
          {db.findings.filter((f) => f.assetId === detail.id).map((f) => (
            <div key={f.id} className="detail-row"><div className="k mono">{f.id}</div><div>{f.title} <Tag color={f.riskLevel === '紧急' ? 'red' : f.riskLevel === '高危' ? 'orange' : 'blue'}>{f.riskLevel}</Tag></div></div>
          ))}
        </>}
      </Drawer>

      <Modal title="批量导入资产（JSON）" open={importOpen} onOk={doImport} onCancel={() => setImportOpen(false)} okText="确认导入" cancelText="取消" width={620}>
        <Alert type="warning" showIcon className="steps-tip" message="导入的资产进入「待确认」状态，需责任人认领后方可纳入扫描范围。" />
        <Input.TextArea rows={12} value={importText} onChange={(e) => setImportText(e.target.value)} className="mono" />
      </Modal>
    </div>
  );
}
