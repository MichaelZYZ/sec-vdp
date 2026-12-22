import { useState } from 'react';
import { Alert, Button, InputNumber, Modal, Popconfirm, Space, Table, Tag, message } from 'antd';
import { useStore } from '../store';
import { DEFAULT_WEIGHTS } from '../lib/risk';

const MATRIX = [
  ['平台管理员', '读写', '读写', '读', '读', '全部'],
  ['安全运营', '读写', '读写', '读写', '读写', '无'],
  ['资产责任人', '读（本域）', '发起（本域）', '读写（本域）', '读（本域）', '无'],
  ['审批人', '读', '审批', '审批', '读', '无'],
  ['审计员', '只读', '只读', '只读', '只读', '无'],
  ['管理层', '读', '无', '读', '读', '无'],
];

export default function Settings() {
  const { db, setWeights, role, reset, audit } = useStore();
  const w = db.weights ?? DEFAULT_WEIGHTS;
  const [draft, setDraft] = useState({ ...w });

  const save = () => {
    const sum = Object.values(draft).reduce((s, v) => s + v, 0);
    if (Math.abs(sum - 1) > 0.001) { message.error(`权重之和必须为 1，当前为 ${sum.toFixed(2)}`); return; }
    setWeights(draft);
    audit({ actor: role, action: '修改风险评分权重', object: 'risk-weights', after: JSON.stringify(draft), kind: '操作审计' });
    message.success('权重已保存，历史评分按当时快照留存，不随权重变更重算');
  };

  return (
    <div>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="权限模型：RBAC + 数据域"
        description="角色决定可执行的操作，数据域决定可见的数据范围。数据域按「组织—业务系统—资产」三级继承；用户被授予组织数据权限后可见其下全部资产，除非某系统被显式设为受限。" />
      <div className="card">
        <div className="card-title">角色权限矩阵 <span className="small muted">当前角色 {role}</span></div>
        <Table size="small" pagination={false} rowKey={0} dataSource={MATRIX}
          columns={[
            { title: '角色', dataIndex: 0, width: 130 },
            { title: '资产', dataIndex: 1 },
            { title: '策略与扫描', dataIndex: 2 },
            { title: '漏洞处置', dataIndex: 3 },
            { title: '报告导出', dataIndex: 4 },
            { title: '系统管理', dataIndex: 5 },
          ]} />
      </div>

      <div className="two-col" style={{ marginTop: 16 }}>
        <div className="card">
          <div className="card-title">风险评分权重 <span className="small muted">调整需记录审批人与生效时间</span></div>
          <div className="small muted" style={{ marginBottom: 12 }}>R = 10 × (w₁·S/10 + w₂·E + w₃·I + w₄·T + w₅·K)，权重之和须为 1。</div>
          {([
            ['cvss', 'w₁ · CVSS 基础分'], ['exposure', 'w₂ · 暴露因子 E'], ['importance', 'w₃ · 资产重要性 I'],
            ['threat', 'w₄ · 威胁因子 T'], ['reachability', 'w₅ · 可达性因子 K'],
          ] as [keyof typeof draft, string][]).map(([k, label]) => (
            <div className="detail-row" key={k}><div className="k">{label}</div>
              <InputNumber size="small" min={0} max={1} step={0.05} value={draft[k]} onChange={(v) => setDraft({ ...draft, [k]: v ?? 0 })} />
            </div>
          ))}
          <div className="detail-row"><div className="k">权重合计</div><b style={{ color: Math.abs(Object.values(draft).reduce((s, v) => s + v, 0) - 1) > 0.001 ? '#dc2626' : '#16a34a' }}>{Object.values(draft).reduce((s, v) => s + v, 0).toFixed(2)}</b></div>
          <Space style={{ marginTop: 14 }}>
            <Button type="primary" onClick={save}>保存权重</Button>
            <Button onClick={() => setDraft({ ...DEFAULT_WEIGHTS })}>恢复默认</Button>
          </Space>
        </div>
        <div className="card">
          <div className="card-title">因子取值口径 <span className="small muted">附录 A</span></div>
          <div className="detail-row"><div className="k">E 暴露</div><div>互联网 1.0｜内网 0.6｜隔离区 0.3</div></div>
          <div className="detail-row"><div className="k">I 重要性</div><div>核心 1.0｜重要 0.75｜一般 0.45｜测试 0.2</div></div>
          <div className="detail-row"><div className="k">T 威胁</div><div>KEV / 公开利用 1.0｜EPSS &gt; 0.1 为 0.7｜其余 0.4</div></div>
          <div className="detail-row"><div className="k">K 可达性</div><div>实际验证可利用 1.0｜仅版本匹配 0.6</div></div>
          <div className="detail-row"><div className="k">分级</div><div><Tag color="red">≥8.5 紧急</Tag> <Tag color="orange">≥7.0 高危</Tag> <Tag color="gold">≥4.0 中危</Tag> <Tag color="green">&lt;4.0 低危</Tag></div></div>
          <div className="detail-row"><div className="k">SLA</div><div>紧急 48h｜高危 7 日｜中危 30 日｜低危 90 日</div></div>
          <div className="section-divider" />
          <div className="card-title">数据管理</div>
          <div className="small muted" style={{ marginBottom: 12 }}>所有操作保存在浏览器本地存储中，初始状态为空（无预置数据）。重置会清空全部本地数据，包括已拉取的单子、资产、授权、漏洞与报告。</div>
          <Popconfirm title="确认清空所有本地数据？此操作不可撤销。" onConfirm={() => { reset(); message.success('已清空全部本地数据'); }} okText="确认" cancelText="取消">
            <Button danger>清空全部数据</Button>
          </Popconfirm>
        </div>
      </div>
    </div>
  );
}
