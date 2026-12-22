import { useState } from 'react';
import { Alert, Button, Card, Modal, Space, Table, Tag, message } from 'antd';
import { useStore } from '../store';
import { download, renderBatchReport, renderInternalReport, renderSarif } from '../lib/report';

const REPORTS = [
  { name: '资产风险报告', audience: '资产责任人', desc: '按资产聚合全部漏洞、组件与修复建议', color: '#3b82f6' },
  { name: '漏洞专项报告', audience: '安全团队', desc: '按漏洞类型横向统计影响范围', color: '#8b5cf6' },
  { name: '合规基线报告', audience: '审计', desc: '按等保条款或 CIS 项输出通过率与不符合项', color: '#06b6d4' },
  { name: '管理层简报', audience: '决策层', desc: '趋势、SLA 达成与重点风险', color: '#f59e0b' },
];

export default function Reports() {
  const { db } = useStore();
  const [preview, setPreview] = useState<{ name: string; text: string } | null>(null);

  const gen = (name: string) => setPreview({ name, text: renderInternalReport(name, db) });
  const save = (name: string, text: string, ext: string) => {
    download(`${name}-${new Date().toISOString().slice(0, 10)}.${ext}`, text, ext === 'json' ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8');
    message.success('报告已生成并下载');
  };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="四类报告共用同一数据源"
        description="仅聚合维度与呈现粒度不同。原型提供 Markdown / SARIF 导出；正式部署中 PDF 与 Excel 由后端报表服务按同一数据渲染，生成时间要求不超过 60 秒。" />
      <div className="kpi-grid">
        {REPORTS.map((r) => (
          <div className="kpi" key={r.name} style={{ borderTop: `3px solid ${r.color}` }}>
            <div className="label">{r.audience}</div>
            <div style={{ fontSize: 16, fontWeight: 700, margin: '8px 0' }}>{r.name}</div>
            <div className="small muted" style={{ minHeight: 38 }}>{r.desc}</div>
            <Button size="small" style={{ marginTop: 10 }} onClick={() => gen(r.name)}>生成预览</Button>
          </div>
        ))}
      </div>

      <div className="two-col">
        <div className="card">
          <div className="card-title">数据一致性校验 <span className="small muted">四类报告共用统一漏洞模型</span></div>
          <div className="detail-row"><div className="k">资产主记录</div><div>{db.assets.length} 条</div></div>
          <div className="detail-row"><div className="k">漏洞记录</div><div>{db.findings.length} 条（按指纹去重）</div></div>
          <div className="detail-row"><div className="k">证据来源</div><div>{[...new Set(db.findings.flatMap((f) => f.sources))].join('、')}</div></div>
          <div className="detail-row"><div className="k">处置状态</div><div>{[...new Set(db.findings.map((f) => f.status))].join('、')}</div></div>
        </div>
        <div className="card">
          <div className="card-title">机器可读导出（SARIF 2.1.0）</div>
          <div className="small muted" style={{ marginBottom: 14 }}>用于内部研发流程与流水线门禁，与赏金报告场景无关。</div>
          <Space>
            <Button type="primary" onClick={() => save('漏洞专项报告', renderSarif(db.findings), 'json')}>导出 SARIF</Button>
            <Button onClick={() => save('内部漏洞清单', renderBatchReport(db.findings, db), 'md')}>导出清单 Markdown</Button>
          </Space>
          <div className="small muted" style={{ marginTop: 14 }}>SARIF 结果数：{db.findings.length}｜规则数：{new Set(db.findings.map((f) => f.cwe)).size}</div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">导出记录 <span className="small muted">含内部报告与对外报告</span></div>
        <Table size="small" pagination={false} rowKey="id" dataSource={db.exports}
          columns={[
            { title: '编号', dataIndex: 'id', width: 110, render: (v: string) => <span className="mono">{v}</span> },
            { title: '漏洞', dataIndex: 'findingId', width: 100 },
            { title: '模板', dataIndex: 'templateId', width: 110 },
            { title: '模板版本', dataIndex: 'templateVersion', width: 90 },
            { title: '操作人', dataIndex: 'operator', width: 110 },
            { title: '时间', dataIndex: 'at', width: 160, render: (v: string) => v.replace('T', ' ').slice(0, 16) },
            { title: '校验', dataIndex: 'passed', width: 80, render: (v: boolean) => <Tag color={v ? 'green' : 'red'}>{v ? '通过' : '未通过'}</Tag> },
            { title: '文件', key: 'f', render: (_, r) => r.files.join('、') },
          ]} />
      </div>

      <Modal title={preview ? `${preview.name} · 预览` : ''} width={860} open={!!preview} onCancel={() => setPreview(null)}
        footer={<Space>
          <Button onClick={() => preview && save(preview.name, preview.text, 'md')}>下载 Markdown</Button>
          <Button type="primary" onClick={() => { setPreview(null); message.success('预览已关闭，正式 PDF / Excel 导出由后端报表服务完成'); }}>关闭</Button>
        </Space>}>
        {preview && <pre className="code-block" style={{ maxHeight: 560 }}>{preview.text}</pre>}
      </Modal>
    </div>
  );
}
