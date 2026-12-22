// 企业官方公开宣布的 SRC 测试范围（可核验来源）。
// 三家平台的列表/详情接口都不返回范围（火线/补天需签保密协议后才可见），
// 因此这里以官方公告中的「适用范围 / 漏洞接收范围」作为自动回填数据源。
// 边界：只收录官方明文公布的范围，不猜测域名；使用前仍须核对平台当期规则并签署保密协议。
// 本平台扫描为模拟引擎，不发起真实网络探测。

export interface ScopeEntry {
  platform: string;             // 平台 code：huoxian / butian / vulbox
  externalIds: string[];         // 精确匹配 externalId
  name: string;                 // 厂商名，用于标题兜底匹配
  scope: string[];             // 官方公布的测试范围（支持 *. 通配）
  excluded?: string[];         // 官方明确排除 / 需额外报备的部分
  source: string;              // 公告 URL
  sourceTitle: string;         // 公告标题 / 条款位置
  confidence: 'official' | '需核对';
}

export const SCOPE_MAP: ScopeEntry[] = [
  {
    platform: 'butian', externalIds: ['BT-62170'], name: '美团',
    scope: ['*.meituan.com', '*.meituan.net', '*.dianping.com', '*.neixin.cn'],
    excluded: ['*.sankuai.com 须提前报备后方可测试'],
    source: 'https://security.meituan.com/#/newsContent/303',
    sourceTitle: 'MTSRC 漏洞及威胁情报处理标准 V7.0 · 二、适用范围',
    confidence: 'official',
  },
  {
    platform: 'butian', externalIds: ['BT-64883'], name: '理想汽车',
    scope: ['*.lixiang.com', '*.chehejia.com', '*.lixiangoa.com'],
    excluded: ['车机类与 APP 类不在 Web 资产范围内'],
    source: 'https://www.freebuf.com/sectool/379437.html',
    sourceTitle: '理想 SRC 漏洞接收范围公告（WEB 类）',
    confidence: 'official',
  },
  {
    platform: 'butian', externalIds: ['BT-61444'], name: '奇安信',
    scope: ['*.qianxin.com', '*.butian.net', '*.lanxin.cn', '*.netentsec.com', '*.legendsec.com'],
    excluded: ['公告列出的暂停收录产品线'],
    source: 'https://mp.weixin.qq.com/s?__biz=Mzg5OTYwMTY5MA==&mid=2247522907&idx=1&sn=eb72e3498e86d30261f9c1467af7dc8f',
    sourceTitle: 'QAX SRC 产品漏洞评级标准 V3.3 · 产品分类 C/D 类',
    confidence: 'official',
  },
  {
    platform: 'butian', externalIds: ['BT-62715'], name: '同盾',
    scope: ['*.tongdun.cn', '*.tongdun.net', '*.tongdun.me'],
    excluded: ['api*.tongdun.cn、*api.tongdun.cn、yw.tongdun.cn 禁止测试'],
    source: 'https://mp.weixin.qq.com/s?__biz=MzIxODIzNzgwMw==&mid=2654059489&idx=1&sn=6f5a913b41aff2495cdac32fa35871c0',
    sourceTitle: 'TDSRC 上线公告 · 漏洞接收范围',
    confidence: 'official',
  },
  {
    platform: 'butian', externalIds: ['BT-4357'], name: '贝锐',
    scope: ['*.oray.com'],
    excluded: ['enterprise.oray.com 已公告暂缓收录（2026-08-28 起）'],
    source: 'https://security.oray.com/index.php?a=view&c=page&id=62&m=',
    sourceTitle: '贝锐 SRC 官网域与暂缓收录公告',
    confidence: '需核对',
  },
  {
    platform: 'butian', externalIds: ['BT-783'], name: '申通',
    scope: ['*.sto.cn'],
    excluded: ['官方公告要求登录补天申通 SRC 首页查看当期资产范围'],
    source: 'https://www.butian.net/Company/783',
    sourceTitle: '补天申通 SRC 活动公告 · 资产范围需登录后查看',
    confidence: '需核对',
  },
];

export interface ScopeMatch {
  scope: string[];
  source: string;
  sourceTitle: string;
  confidence: 'official' | '需核对';
  excluded: string[];
}

/** 按平台 + externalId（或厂商名）查找官方公开范围 */
export function resolveScope(platformCode: string, externalId: string, title: string): ScopeMatch | null {
  const hit = SCOPE_MAP.find((e) =>
    e.platform === platformCode &&
    (e.externalIds.includes(externalId) || (e.name && title.includes(e.name)))
  );
  if (!hit || !hit.scope?.length) return null;
  return {
    scope: hit.scope,
    source: hit.source,
    sourceTitle: hit.sourceTitle,
    confidence: hit.confidence,
    excluded: hit.excluded ?? [],
  };
}

/** 范围来源标注，写进任务 note 便于审计追溯 */
export function scopeNote(m: ScopeMatch): string {
  const flag = m.confidence === 'official' ? '官方公布' : '需核对平台当期规则';
  const exc = m.excluded.length ? `｜排除：${m.excluded.join('；')}` : '';
  return `范围自动补全（${flag}）：${m.sourceTitle}｜${m.source}${exc}`;
}
