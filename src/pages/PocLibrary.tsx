import { useState } from 'react';
import { Alert, Button, Drawer, Space, Table, Tag, message } from 'antd';
import { useStore } from '../store';
import type { Poc } from '../types';

const SOURCES = [
  ['NVD / CVE 官方源', '每日', '漏洞元数据与 CVSS 基础向量'],
  ['CNNVD / CNVD', '每周', '国内漏洞编号与分级口径映射'],
  ['厂商安全公告', '每日', '商业软件漏洞与补丁信息'],
  ['EPSS 分值', '每周', '利用概率预测，参与风险修正'],
  ['KEV 目录', '每周', '已知被利用漏洞标记，触发优先级提升'],
  ['CIS Benchmark', '按版本', '基线检查项来源'],
];

export default function PocLibrary() {
  const { db, role, setDB, audit } = useStore();
  const [detail, setDetail] = useState<Poc | null>(null);

  const changeStatus = (p: Poc, status: Poc['status']) => {
    setDB((d) => ({ ...d, pocs: d.pocs.map((x) => x.id === p.id ? { ...x, status, updatedAt: new Date().toISOString() } : x) }));
    audit({ actor: role, action: `POC 生命周期变更：${status}`, object: p.id, before: p.status, after: status, kind: '操作审计' });
    setDetail(null); message.success(`${p.name} 已变更为「${status}」`);
  };

  const rollback = (p: Poc, version: string) => {
    setDB((d) => ({ ...d, pocs: d.pocs.map((x) => x.id === p.id ? { ...x, version, updatedAt: new Date().toISOString() } : x) }));
    audit({ actor: role, action: 'POC 版本回滚', object: p.id, before: p.version, after: version, kind: '操作审计' });
    message.success(`已回滚至 ${version}，该版本之后产出的结果标记为待复核`);
  };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="POC 分级是执行链路上的硬性拦截条件"
        description="A 级只读探测默认全局启用；B 级不改变业务状态，需策略开启并在授权工单中声明；C 级可能改变目标状态，默认禁用，需安全负责人单独审批后在指定资产上执行。" />
      <div className="two-col">
        <div className="card">
          <div className="card-title">知识库数据源与更新节奏</div>
          <Table size="small" pagination={false} rowKey={0}
            dataSource={SOURCES}
            columns={[{ title: '数据源', dataIndex: 0 }, { title: '更新频率', dataIndex: 1, width: 95 }, { title: '用途', dataIndex: 2 }]} />
        </div>
        <div className="card">
          <div className="card-title">威胁情报参与风险修正</div>
          <div className="detail-row"><div className="k">KEV 目录</div><div>命中漏洞 T 因子取 1.0，触发优先级提升</div></div>
          <div className="detail-row"><div className="k">EPSS &gt; 0.1</div><div>T 因子取 0.7</div></div>
          <div className="detail-row"><div className="k">其他情况</div><div>T 因子取 0.4</div></div>
          <div className="detail-row"><div className="k">离线导入</div><div>漏洞库、POC、指纹库与基线标准按版本离线导入，签名校验通过方可加载</div></div>
          <div className="detail-row"><div className="k">当前规则版本</div><div><Tag color="green">rulepack v3.1.0</Tag> · 同步正常</div></div>
        </div>
      </div>
      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-title">POC 规则清单 <span className="small muted">提交 → 评审 → 灰度 → 上线 → 下线，按版本回滚</span></div>
        <Table size="small" rowKey="id" dataSource={db.pocs} pagination={false}
          onRow={(r) => ({ onClick: () => setDetail(r), style: { cursor: 'pointer' } })}
          columns={[
            { title: '编号', dataIndex: 'id', width: 100, render: (v: string) => <span className="mono">{v}</span> },
            { title: 'POC 名称', dataIndex: 'name' },
            { title: '检测类型', dataIndex: 'type', width: 170, render: (v: string) => <span className="mono small">{v}</span> },
            { title: '危险级别', dataIndex: 'level', width: 90, render: (v: string) => <Tag color={v === 'C' ? 'red' : v === 'B' ? 'orange' : 'green'}>{v} 级</Tag> },
            { title: '生命周期', dataIndex: 'status', width: 95, render: (v: string) => <Tag color={v === '已上线' ? 'green' : v === '已下线' ? 'default' : 'blue'}>{v}</Tag> },
            { title: '当前版本', dataIndex: 'version', width: 90 },
            { title: '编写者', dataIndex: 'author', width: 110 },
            { title: '更新时间', dataIndex: 'updatedAt', width: 110, render: (v: string) => v.slice(0, 10) },
          ]} />
      </div>
      <Drawer title={detail ? `${detail.id} · POC 详情` : ''} width={560} open={!!detail} onClose={() => setDetail(null)}>
        {detail && <>
          {Object.entries({ '名称': detail.name, '检测类型': detail.type, '危险级别': `${detail.level} 级`, '当前版本': detail.version, '编写者': detail.author, '说明': detail.description }).map(([k, v]) => <div className="detail-row" key={k}><div className="k">{k}</div><div>{v}</div></div>)}
          <div className="section-divider" />
          <div className="card-title">版本历史 <span className="small muted">出现批量误报时按版本回退</span></div>
          <Space wrap>{detail.versions.map((v) => <Button key={v} size="small" type={v === detail.version ? 'primary' : 'default'} onClick={() => rollback(detail, v)}>{v}</Button>)}</Space>
          <div className="section-divider" />
          <div className="card-title">生命周期推进</div>
          <Space wrap>
            {(['草稿', '评审中', '灰度', '已上线', '已下线'] as Poc['status'][]).filter((s) => s !== detail.status).map((s) => <Button key={s} size="small" onClick={() => changeStatus(detail, s)}>变更为 {s}</Button>)}
          </Space>
        </>}
      </Drawer>
    </div>
  );
}
