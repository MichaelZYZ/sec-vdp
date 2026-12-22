import { useEffect, useMemo, useState } from 'react';
import { Badge, Select, Tooltip } from 'antd';
import {
  AppstoreOutlined, AuditOutlined, CalendarOutlined, DatabaseOutlined, FileTextOutlined,
  FundOutlined, SafetyCertificateOutlined, SettingOutlined, ThunderboltOutlined,
  TranslationOutlined, BugOutlined, CheckSquareOutlined, SyncOutlined, CameraOutlined,
} from '@ant-design/icons';
import { useStore } from './store';
import type { Role } from './types';
import Dashboard from './pages/Dashboard';
import Assets from './pages/Assets';
import Policies from './pages/Policies';
import Jobs from './pages/Jobs';
import AuthOrders from './pages/AuthOrders';
import PocLibrary from './pages/PocLibrary';
import Findings from './pages/Findings';
import Reports from './pages/Reports';
import Adapters from './pages/Adapters';
import ExternalTasks from './pages/ExternalTasks';
import ReproStudio from './pages/ReproStudio';
import Audit from './pages/Audit';
import Settings from './pages/Settings';

type MenuItem = { key: string; label: string; icon: React.ReactNode };
const groups: { title: string; items: MenuItem[] }[] = [
  { title: '态势总览', items: [{ key: 'dashboard', label: '安全态势看板', icon: <FundOutlined /> }] },
  { title: '资产与检测', items: [
    { key: 'assets', label: '资产管理', icon: <DatabaseOutlined /> },
    { key: 'policies', label: '扫描策略', icon: <CalendarOutlined /> },
    { key: 'jobs', label: '任务编排', icon: <ThunderboltOutlined /> },
    { key: 'authorders', label: '扫描授权工单', icon: <SafetyCertificateOutlined /> },
    { key: 'pocs', label: '知识库与 POC', icon: <AppstoreOutlined /> },
  ] },
  { title: '漏洞处置', items: [
    { key: 'tasks', label: '任务广场（拉单→扫描→报告）', icon: <SyncOutlined /> },
    { key: 'findings', label: '漏洞记录与闭环', icon: <BugOutlined /> },
    { key: 'repro', label: '复现与截图工作台', icon: <CameraOutlined /> },
    { key: 'reports', label: '报告中心', icon: <FileTextOutlined /> },
    { key: 'adapters', label: '多平台报告适配', icon: <TranslationOutlined /> },
  ] },
  { title: '系统管理', items: [
    { key: 'audit', label: '审计日志', icon: <AuditOutlined /> },
    { key: 'settings', label: '权限与评分配置', icon: <SettingOutlined /> },
  ] },
];

const rolePages: Record<Role, string[]> = {
  平台管理员: groups.flatMap((g) => g.items.map((i) => i.key)),
  安全运营: groups.flatMap((g) => g.items.map((i) => i.key)).filter((k) => k !== 'settings'),
  资产责任人: ['dashboard', 'assets', 'tasks', 'findings', 'repro', 'reports', 'adapters'],
  审批人: ['dashboard', 'tasks', 'findings', 'repro', 'authorders', 'reports', 'audit'],
  审计员: ['dashboard', 'tasks', 'findings', 'repro', 'reports', 'adapters', 'audit'],
  管理层: ['dashboard', 'tasks', 'findings', 'repro', 'reports', 'adapters'],
};

const titles: Record<string, { title: string; sub: string }> = {
  dashboard: { title: '安全态势看板', sub: '资产、漏洞、处置与 SLA 的全局视图' },
  assets: { title: '资产管理', sub: '多源采集 · 指纹归并 · 人工确认（FR-01 ~ FR-03）' },
  policies: { title: '扫描策略', sub: '检测项集合、并发、速率、时间窗与授权级别（FR-08）' },
  jobs: { title: '任务编排与调度', sub: '作业 / 任务 / 检测项三层模型与熔断（FR-09）' },
  authorders: { title: '扫描授权工单', sub: '授权范围、有效期、允许级别与速率上限（FR-15）' },
  pocs: { title: '漏洞知识库与 POC', sub: '元数据、检测规则、威胁情报与 POC 生命周期' },
  tasks: { title: '任务广场', sub: '外部平台拉单 · 手动/自动选单 · 授权校验 · 扫描与报告草案' },
  findings: { title: '漏洞记录与处置闭环', sub: '归一化去重、风险评分、状态机与复测（FR-10 ~ FR-12、FR-14）' },
  repro: { title: '复现与截图工作台', sub: '证据链重放 · 逐步复现指引 · 一键生成带来源水印的复现截图包' },
  reports: { title: '报告中心', sub: '资产风险 / 漏洞专项 / 合规基线 / 管理层简报（FR-13）' },
  adapters: { title: '多平台报告适配', sub: '模板渲染、导出门禁、脱敏与外部状态（FR-17 ~ FR-19）' },
  audit: { title: '审计日志', sub: '操作审计与行为审计，追加式记录，不可修改' },
  settings: { title: '权限与评分配置', sub: '角色权限矩阵、数据域与风险评分权重' },
};

const pages: Record<string, React.ComponentType> = {
  dashboard: Dashboard, assets: Assets, policies: Policies, jobs: Jobs, authorders: AuthOrders,
  pocs: PocLibrary, tasks: ExternalTasks, findings: Findings, repro: ReproStudio, reports: Reports, adapters: Adapters, audit: Audit, settings: Settings,
};

export default function App() {
  const { db, role, setRole } = useStore();
  const [page, setPage] = useState(() => window.location.hash.replace(/^#\/?/, '') || 'dashboard');
  const allowed = useMemo(() => rolePages[role] ?? [], [role]);

  useEffect(() => {
    const onHash = () => setPage(window.location.hash.replace(/^#\/?/, '') || 'dashboard');
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    if (!allowed.includes(page)) {
      const first = allowed[0] ?? 'dashboard';
      setPage(first);
      window.location.hash = `/${first}`;
    }
  }, [allowed, page]);

  const Page = pages[page] ?? Dashboard;
  const meta = titles[page] ?? titles.dashboard;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-logo">
          <div className="mark">盾</div>
          <div><strong>SEC-VDP</strong><small>VULNERABILITY PLATFORM</small></div>
        </div>
        <nav className="sidebar-menu">
          {groups.map((g) => {
            const items = g.items.filter((i) => allowed.includes(i.key));
            if (!items.length) return null;
            return (
              <div key={g.title}>
                <div className="group">{g.title}</div>
                {items.map((i) => (
                  <div
                    key={i.key}
                    className={`nav-item ${page === i.key ? 'active' : ''}`}
                    onClick={() => { setPage(i.key); window.location.hash = `/${i.key}`; }}
                  >
                    {i.icon}<span>{i.label}</span>
                  </div>
                ))}
              </div>
            );
          })}
        </nav>
        <div className="sidebar-foot">
          文档编号 SEC-VDP-DESIGN-001<br />V1.0 · 内部公开<br />
          <Tooltip title="不发起真实网络探测，扫描为模拟引擎；平台不预置任何数据，全部由真实拉单与流水线产生">
            <span><Badge status="processing" /> 模拟引擎 · 无预置数据</span>
          </Tooltip>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div>
            <div className="topbar-title">{meta.title}</div>
            <div className="topbar-sub">{meta.sub}</div>
          </div>
          <div className="topbar-right">
            <Badge status="success" text={<span className="small muted">知识库 v3.1.0 · 已同步</span>} />
            <span className="small muted">资产 {db.assets.length}</span>
            <Select<Role>
              size="small"
              value={role}
              onChange={(r) => setRole(r)}
              style={{ width: 132 }}
              options={(['平台管理员', '安全运营', '资产责任人', '审批人', '审计员', '管理层'] as Role[]).map((r) => ({ value: r, label: r }))}
            />
            <span className="small"><CheckSquareOutlined /> 当前角色</span>
          </div>
        </header>
        <main className="content"><Page /></main>
      </div>
    </div>
  );
}
