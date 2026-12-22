// 真实浏览器复现截图的持久化存储（独立于主 db，避免污染业务数据）。
// 工作台驱动本机浏览器按证据链复现后，把真实截图存这里；报告包生成时读取并自动纳入
// 「01_要上传到平台/漏洞复现截图/」目录，实现「提交工单中带漏洞复现截图」的零输入闭环。

export interface LiveShot {
  index: number;
  name: string;
  title: string;
  note: string;
  dataUrl: string;
  bytes: number;
  url: string;
  /** 逐环节合规截图元数据（evidence 模式产出，用于「按截图要求逐张核对」） */
  seq?: number;
  stepType?: string;
  requirement?: string;
  label?: string;
  /** real 模式：平台要求的两类证明截图分类 */
  category?: 'repro' | 'attribution';
  /** real 模式：图外文字说明（这张图证明了什么、问题是什么，绝不印在图上） */
  problemNote?: string;
  /** real 模式：真实画面里红圈圈出的问题点命中文本 */
  circleHit?: string;
  /** real 模式：是否成功圈出问题点 */
  circled?: boolean;
  /** real 模式：本次会话 CDP 抓到的真实请求（只读记录） */
  realRequests?: { url: string; status: number; mime?: string; remoteIP?: string; headerKeys?: string[] }[];
  /** real 模式：是否为真实 F12 DevTools 面板截图 */
  devtoolsPanel?: boolean;
}

export interface LiveShotRecord {
  findingId: string;
  targetUrl: string;
  platform: string;
  generatedAt: string;
  shots: LiveShot[];
  timeline: { index: number; action: string; ok: boolean; error?: string; url: string; pageText?: string }[];
  disclaimer: string;
  /** 截图来源：live-browser=本机浏览器真实操作；replay-card=证据链重放卡片（非真实截图） */
  source: 'live-browser' | 'replay-card';
  /** 生成模式：real=真实浏览器 F12 复现+圈注；evidence=逐环节证据视图；steps=通用步骤页面截图 */
  mode?: 'real' | 'steps';
  /** 逐环节截图要求清单（evidence 模式） */
  requirements?: { seq: number; type: string; label: string; requirement: string }[];
  /** real 模式：两类证明截图张数 */
  reproCount?: number;
  attributionCount?: number;
  /** real 模式：是否使用了真实 F12 DevTools 面板 */
  devtoolsPanel?: boolean;
  /** real 模式：浏览器版本 */
  edgeVersion?: string;
}

const KEY = 'sec-vdp-live-shots-v1';

function readAll(): Record<string, LiveShotRecord> {
  try {
    const raw = localStorage.getItem(KEY);
    return raw ? JSON.parse(raw) : {};
  } catch { return {}; }
}

export function saveLiveShots(rec: LiveShotRecord): void {
  const all = readAll();
  all[rec.findingId] = rec;
  localStorage.setItem(KEY, JSON.stringify(all));
}

export function loadLiveShots(findingId: string): LiveShotRecord | null {
  return readAll()[findingId] ?? null;
}

export function clearLiveShots(findingId: string): void {
  const all = readAll();
  delete all[findingId];
  localStorage.setItem(KEY, JSON.stringify(all));
}

/** 把 dataUrl 转成字节（供报告包 ZIP 打包） */
export function dataUrlToBytes(dataUrl: string): Uint8Array {
  const base64 = dataUrl.slice(dataUrl.indexOf(',') + 1);
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
