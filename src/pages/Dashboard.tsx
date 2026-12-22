import { useMemo } from 'react';
import { Alert, Badge, Card, Progress, Table, Tag, Typography } from 'antd';
import { useStore } from '../store';
import type { Finding } from '../types';

const LEVEL_COLORS: Record<string, string> = { 紧急: '#dc2626', 高危: '#f97316', 中危: '#eab308', 低危: '#22c55e' };

function Kpi({ label, value, delta, color }: { label: string; value: React.ReactNode; delta: string; color: string }) {
  return <div className="kpi"><div className="label">{label}</div><div className="value">{value}</div><div className="delta">{delta}</div><div className="bar" style={{ background: color }} /></div>;
}

function Donut({ data }: { data: { label: string; value: number; color: string }[] }) {
  const total = data.reduce((s, d) => s + d.value, 0) || 1;
  let acc = 0;
  const stops = data.map((d) => {
    const start = acc / total * 100; acc += d.value;
    return `${d.color} ${start}% ${acc / total * 100}%`;
  }).join(',');
  return (
    <div className="donut-wrap">
      <div className="donut" style={{ background: `conic-gradient(${stops})` }}>
        <div className="donut-inner"><div><div style={{ fontSize: 22, fontWeight: 750 }}>{total}</div><div className="small muted">漏洞总数</div></div></div>
      </div>
      <div className="legend">
        {data.map((d) => <div key={d.label}><i style={{ background: d.color }} />{d.label} <b>{d.value}</b> <span className="muted">({Math.round(d.value / total * 100)}%)</span></div>)}
      </div>
    </div>
  );
}

export default function Dashboard() {
  const { db, role } = useStore();
  const stats = useMemo(() => {
    const high = db.findings.filter((f) => ['紧急', '高危'].includes(f.riskLevel)).length;
    const open = db.findings.filter((f) => !['已关闭', '已接受'].includes(f.status)).length;
    const closed = db.findings.filter((f) => f.status === '已关闭').length;
    const rate = db.findings.length ? Math.round(closed / db.findings.length * 100) : 0;
    const overdue = db.findings.filter((f) => new Date(f.dueAt) < new Date() && !['已关闭', '已接受'].includes(f.status)).length;
    const levels = (['紧急', '高危', '中危', '低危'] as const).map((l) => ({ label: l, value: db.findings.filter((f) => f.riskLevel === l).length, color: LEVEL_COLORS[l] }));
    const days = Array.from({ length: 7 }, (_, i) => {
      const d = new Date(); d.setUTCDate(d.getUTCDate() - (6 - i));
      const key = d.toISOString().slice(0, 10);
      return { day: key.slice(5), found: db.findings.filter((f) => f.createdAt.slice(0, 10) === key).length, closed: db.findings.filter((f) => f.verifiedAt?.slice(0, 10) === key).length };
    });
    const types = (['web', 'host', 'image', 'network'] as const).map((t) => ({ type: t, count: db.assets.filter((a) => a.type === t).length }));
    return { high, open, closed, rate, overdue, levels, days, types };
  }, [db]);

  const recentJobs = db.jobs.slice(0, 6).map((j) => ({
    key: j.id, id: j.id, name: j.name, status: j.status,
    assets: j.assetIds.length, created: j.createdAt.replace('T', ' ').slice(0, 16),
    circuit: j.circuitReason ? '已熔断' : '-',
  }));

  const max = Math.max(...stats.days.map((d) => Math.max(d.found, d.closed)), 1);

  return (
    <div>
      <Alert
        type="info" showIcon style={{ marginBottom: 16 }}
        message="数据说明"
        description="平台不预置任何演示数据。资产、授权、作业与漏洞均由真实拉单和流水线运行产生，初始为空。每条漏洞自带公开标准依据与结构化证据链，系统自动完成实质校验，审核仅作形式化留痕。扫描执行由受控模拟引擎驱动，不发起真实网络探测或 POC 执行；证据如实标注来源，对外提交前须以真实复现材料替换。"
      />
      <div className="kpi-grid">
        <Kpi label="纳管资产" value={db.assets.length} delta={`在用 ${db.assets.filter((a) => a.lifecycle === '在用').length} · 待确认 ${db.assets.filter((a) => a.lifecycle === '待确认').length}`} color="#3b82f6" />
        <Kpi label="漏洞记录" value={db.findings.length} delta={`跨引擎归并 ${db.findings.filter((f) => f.sources.length > 1).length} 条`} color="#8b5cf6" />
        <Kpi label="高危及以上" value={stats.high} delta="紧急 + 高危，按综合风险分" color="#ef4444" />
        <Kpi label="待处置" value={stats.open} delta={`其中 SLA 超期 ${stats.overdue} 条`} color="#f59e0b" />
        <Kpi label="修复率" value={`${stats.rate}%`} delta={`已关闭 ${stats.closed} / ${db.findings.length}`} color="#22c55e" />
      </div>

      <div className="two-col">
        <div className="card">
          <div className="card-title">近 7 日漏洞发现与关闭 <span className="small muted">发现 / 关闭</span></div>
          <div className="chart-row">
            {stats.days.map((d) => (
              <div className="chart-col" key={d.day}>
                <div style={{ display: 'flex', gap: 2, height: '100%', alignItems: 'flex-end' }}>
                  <div className="bar" style={{ height: `${Math.max(3, d.found / max * 130)}px`, background: '#3b82f6' }} title={`发现 ${d.found}`} />
                  <div className="bar" style={{ height: `${Math.max(3, d.closed / max * 130)}px`, background: '#22c55e' }} title={`关闭 ${d.closed}`} />
                </div>
                <span>{d.day}</span>
              </div>
            ))}
          </div>
          <div className="small muted" style={{ marginTop: 10 }}>蓝色为新增检出，绿色为复测通过关闭。</div>
        </div>
        <div className="card">
          <div className="card-title">漏洞等级分布</div>
          <Donut data={stats.levels} />
        </div>
      </div>

      <div className="two-col" style={{ marginTop: 16 }}>
        <div className="card">
          <div className="card-title">资产类型构成</div>
          {stats.types.map((t) => (
            <div key={t.type} style={{ marginBottom: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13, marginBottom: 5 }}>
                <span>{{ web: 'Web 站点', host: '主机与内网', image: '容器镜像', network: '网络设备' }[t.type]}</span><b>{t.count}</b>
              </div>
              <Progress percent={db.assets.length ? Math.round(t.count / db.assets.length * 100) : 0} showInfo={false} strokeColor={{ web: '#3b82f6', host: '#8b5cf6', image: '#06b6d4', network: '#f59e0b' }[t.type]} />
            </div>
          ))}
        </div>
        <div className="card">
          <div className="card-title">待办事项 <span className="small muted">当前角色：{role}</span></div>
          <div className="detail-row"><div className="k">待复核</div><div>{db.findings.filter((f: Finding) => f.status === '待确认').length} 条漏洞等待初审确认</div></div>
          <div className="detail-row"><div className="k">待复测</div><div>{db.findings.filter((f) => f.status === '待复测').length} 条漏洞等待自动复扫</div></div>
          <div className="detail-row"><div className="k">审批中</div><div>{db.findings.filter((f) => f.status === '审批中').length} 条风险接受申请等待双签</div></div>
          <div className="detail-row"><div className="k">SLA 超期</div><div style={{ color: stats.overdue ? '#dc2626' : undefined }}>{stats.overdue} 条超过处置时限</div></div>
          <div className="detail-row"><div className="k">授权到期</div><div>{db.authOrders.filter((o) => o.status !== '有效' || new Date(o.validTo) < new Date()).length} 张工单已过期或撤销</div></div>
          <div className="detail-row"><div className="k">知识库</div><div>POC 上线 {db.pocs.filter((p) => p.status === '已上线').length} 条 · 灰度 {db.pocs.filter((p) => p.status === '灰度').length} 条</div></div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">最近扫描作业 <span className="small muted">任务状态机：待授权 → 排队 → 执行中 → 成功 / 部分成功 / 失败 / 已熔断</span></div>
        <Table
          size="small" pagination={false} dataSource={recentJobs}
          columns={[
            { title: '作业编号', dataIndex: 'id', width: 110, render: (v: string) => <span className="mono">{v}</span> },
            { title: '名称', dataIndex: 'name' },
            { title: '资产数', dataIndex: 'assets', width: 80 },
            { title: '状态', dataIndex: 'status', width: 100, render: (v: string) => <Badge status={v === '成功' ? 'success' : v === '已熔断' ? 'error' : v === '部分成功' ? 'warning' : 'default'} text={v} /> },
            { title: '创建时间', dataIndex: 'created', width: 150 },
            { title: '熔断', dataIndex: 'circuit', width: 90, render: (v: string) => v === '已熔断' ? <Tag color="red">是</Tag> : <span className="muted">-</span> },
          ]}
        />
      </div>
    </div>
  );
}
