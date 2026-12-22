// 漏洞平台只读适配器 + 带登录态的测试范围探测代理。
// 浏览器不直连第三方；Cookie 只存服务端文件，绝不回传前端。
// 仅做只读 GET 与范围提取，不报名、不提交、不执行扫描。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SESSION_FILE = path.join(__dirname, '.sessions.json');
const RUNTIME_ROOT = path.join(__dirname, '.login-runtime');

const asDate = (v) => {
  if (!v) return '';
  const n = Number(v);
  if (Number.isFinite(n) && n > 1e9) return new Date(n * 1000).toISOString().slice(0, 10);
  return String(v).slice(0, 10);
};

const levelFromReward = (max) => {
  const n = Number(max) || 0;
  if (n >= 10000) return '严重';
  if (n >= 2000) return '高危';
  if (n >= 500) return '中危';
  return '低危';
};

// ---------- 登录态存储（服务端文件，明文仅落本地，不回传） ----------
const loadSessions = () => {
  try { return JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8')); } catch { return {}; }
};
const saveSessions = (obj) => {
  fs.writeFileSync(SESSION_FILE, JSON.stringify(obj, null, 2), { mode: 0o600 });
};

// ---------- 平台列表适配器（沿用已实测的只读接口） ----------
const ADAPTERS = {
  huoxian: async () => {
    const res = await fetch('https://www.huoxian.cn/fireapi/fireapp/projectList/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': UA },
      body: JSON.stringify({ page: 1, page_size: 200 }),
    });
    if (!res.ok) throw new Error(`火线返回 HTTP ${res.status}`);
    const json = await res.json();
    if (String(json.status) !== '201') throw new Error(`火线业务错误：${json.msg || '未知'}`);
    return (json.data?.results ?? []).map((x) => ({
      externalId: `HX-${x.id}`,
      title: x.name || '未命名项目',
      target: '',
      severity: ['低危', '中危', '高危', '严重'][Math.max(0, Math.min(3, (Number(x.reward_level) || 1) - 1))],
      reward: 0,
      deadline: asDate(x.endtime),
      expired: (x.endtime || 0) < Date.now() / 1000,
      scope: [],
      // contractNeed 只是「项目是否要求保密协议」的项目属性，不是当前账号的签署状态；
      // 不能写成「需签协议=是」，否则用户已签署后仍会被误提示为未签。
      note: `${x.type?.value || 'SRC'}｜${x.status?.value || ''}｜保密协议：${x.contractNeed ? '项目要求（个人签署状态以项目页为准）' : '项目不要求'}`,
      url: x.rewriteUrl ? `https://www.huoxian.cn${x.rewriteUrl}` : `https://www.huoxian.cn/project/detail?pid=${x.id}`,
    }));
  },
  vulbox: async () => {
    const res = await fetch('https://vapi.vulbox.com/web/project/flash/projects?page=1&pageSize=50', {
      headers: { 'User-Agent': UA, Referer: 'https://www.vulbox.com/' },
    });
    if (!res.ok) throw new Error(`漏洞盒子返回 HTTP ${res.status}`);
    const json = await res.json();
    if (json.code !== 200) throw new Error(`漏洞盒子业务错误：${json.message || json.msg || '未知'}`);
    return (json.data?.data ?? []).map((x) => ({
      externalId: `VB-${x.id}`,
      title: x.task_title || '未命名闪测',
      target: '',
      severity: '中危',
      reward: 0,
      deadline: '',
      expired: false,
      scope: [],
      note: `技能：${(x.task_skill || []).join('/')}｜${x.join_available ? '可报名' : '不可报名'}`,
      url: `https://www.vulbox.com/project/${x.id}`,
    }));
  },
  butian: async () => {
    const res = await fetch('https://www.butian.net/Reward/corps', {
      method: 'POST',
      headers: {
        'User-Agent': UA,
        Referer: 'https://www.butian.net/Reward/corps',
        'X-Requested-With': 'XMLHttpRequest',
      },
    });
    if (!res.ok) throw new Error(`补天返回 HTTP ${res.status}`);
    const json = await res.json();
    if (json.status !== 1) throw new Error(`补天风控拦截：${json.info || '请稍后重试'}`);
    return (json.data?.list ?? []).map((x) => ({
      externalId: `BT-${x.company_id}`,
      title: `${x.company_name || '未命名'} SRC`,
      target: '',
      severity: levelFromReward(x.max_reward),
      reward: Number(x.max_reward) || 0,
      deadline: '',
      expired: false,
      scope: [],
      note: `赏金 ${x.min_reward}-${x.max_reward}｜测试窗口 ${x.test_window?.status || '未公布'}`,
      url: `https://www.butian.net/Reward/plan?id=${x.company_id}`,
    }));
  },
};

export async function fetchPlatform(code) {
  const adapter = ADAPTERS[code];
  if (!adapter) throw new Error(`平台 ${code} 暂无已实现的真实只读适配器`);
  return adapter();
}

// ---------- 平台资产范围「自动取数」 ----------
// 补天前端 rewardLib 的 CompanySrcDomainView 组件调用 GET /Company/Info/assetRange，
// 返回 test_assets（允许测试）/ no_test_assets（明确排除）。
// 平台对未报名签协议的账号返回空列表（show_flag 3/4），这是平台授权闸门；
// 一旦账号在平台报名/签署协议，本系统无需改代码即可自动读到真实资产范围。
// 系统每次拉单都会自己去调一次，用户不需要提供任何文件、文本或手工录入。
const SCOPE_NOISE = /butian\.net|qianxin\.com|geetest|nvdb|w3\.org|gov\.cn|oss-yg|yun\.qianxin/i;

const assetItems = (items) => {
  const out = [];
  for (const it of Array.isArray(items) ? items : []) {
    if (typeof it === 'string') out.push(it);
    else if (it && typeof it === 'object') {
      for (const k of ['domain', 'host', 'asset', 'url', 'name', 'value', 'asset_name', 'domain_name', 'ip', 'address', 'test_assets']) {
        const v = it[k];
        if (typeof v === 'string' && v.trim()) out.push(v);
      }
    }
  }
  return out;
};

const normalizeScope = (raw) => {
  const found = new Set();
  for (const item of assetItems(raw)) {
    let text = String(item).trim();
    const u = text.match(/^https?:\/\/([^/\s:]+)/i);
    if (u) text = u[1];
    text = text.split(/[\s,，;；/]/)[0];
    for (const m of text.matchAll(/(?:\*\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/g)) {
      const h = m[0].toLowerCase();
      if (!SCOPE_NOISE.test(h) && /[a-z*]/.test(h)) found.add(h);
    }
    for (const m of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) found.add(m[0]);
  }
  return [...found].slice(0, 50);
};

/** 拉单后自动向平台资产接口取范围；返回可读的探测统计，供前端明示系统确实去取了。 */
async function autoFetchPlatformScope(code, tasks) {
  if (code !== 'butian') return null;
  const sessions = loadSessions();
  const cookie = sessions.butian?.cookie || '';
  const stat = { probed: 0, hit: 0, gated: 0, error: 0, loggedIn: !!cookie, endpoint: '/Company/Info/assetRange' };
  if (!cookie) return stat;
  const queue = tasks.filter((t) => /^BT-/.test(t.externalId));
  let idx = 0;
  const worker = async () => {
    while (idx < queue.length) {
      const t = queue[idx++];
      const cid = t.externalId.replace(/^BT-/, '');
      try {
        const r = await fetch(`https://www.butian.net/Company/Info/assetRange?company_id=${encodeURIComponent(cid)}`, {
          headers: {
            'User-Agent': UA, Cookie: cookie,
            Referer: 'https://www.butian.net/Reward/corps',
            'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json, text/plain, */*',
          },
          signal: AbortSignal.timeout(7000),
        });
        const j = await r.json();
        stat.probed++;
        const scope = normalizeScope(j?.data?.test_assets);
        const excluded = normalizeScope(j?.data?.no_test_assets);
        if (scope.length) {
          t.scope = scope;
          t.scopeFrom = 'platform';
          t.scopeExcluded = excluded;
          t.note = `${t.note || ''}｜范围来源：补天资产接口自动读取（${scope.length} 项）`;
          stat.hit++;
        } else {
          stat.gated++;
          t.scopeGate = j?.data?.show_flag ?? 'unknown';
        }
      } catch { stat.error++; }
    }
  };
  await Promise.all(Array.from({ length: Math.min(6, queue.length) }, worker));
  // 留一份本地快照，便于审计系统每次自动取数的结果（由系统自己生成，无需用户提供）
  try {
    fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
    fs.writeFileSync(path.join(RUNTIME_ROOT, 'auto-scope-log.json'), JSON.stringify({
      at: new Date().toISOString(), platform: code, ...stat,
      gatedIds: queue.filter((t) => t.scopeGate).map((t) => t.externalId),
    }, null, 2));
  } catch { /* 快照写入失败不影响拉单 */ }
  return stat;
}

// ---------- 带登录态的测试范围探测 ----------
// 严格域名白名单：只允许探测这几家平台自己的页面，禁止被当成开放代理。
const ALLOWED_HOSTS = {
  huoxian: ['huoxian.cn'],
  vulbox: ['vulbox.com', '3001.net'],
  butian: ['butian.net', 'qianxin.com'],
};
const hostAllowed = (code, url) => {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const host = u.hostname.toLowerCase();
    return (ALLOWED_HOSTS[code] || []).some((suffix) => host === suffix || host.endsWith('.' + suffix));
  } catch { return false; }
};

// 从页面文本里提取候选测试目标：域名 / IP / URL，去重并过滤平台自有域名。
const extractTargets = (text, code) => {
  const found = new Set();
  const skip = [
    ...(ALLOWED_HOSTS[code] || []), 'baidu.com', 'google.com', 'qq.com', 'weixin.qq.com',
    'gov.cn', 'w3.org', 'aliyun.com', 'qcloud.com', 'myqcloud.com', 'cdn.jsdelivr.net',
  ];
  const own = (h) => skip.some((s) => h === s || h.endsWith('.' + s));

  // URL
  for (const m of text.matchAll(/https?:\/\/([a-zA-Z0-9._-]+)(?::\d+)?/g)) {
    const h = m[1].toLowerCase();
    if (!own(h) && h.includes('.')) found.add(h);
  }
  // IPv4
  for (const m of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) found.add(m[0]);
  // 裸域名（要求至少两段，排除纯数字）
  for (const m of text.matchAll(/\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)\b/g)) {
    const h = m[1].toLowerCase();
    if (!own(h) && /[a-z]/.test(h) && h.split('.').length >= 2) found.add(h);
  }
  return [...found].slice(0, 200);
};

const probe = async (code, url) => {
  if (!ALLOWED_HOSTS[code]) throw new Error(`平台 ${code} 不支持范围探测`);
  if (!hostAllowed(code, url)) throw new Error(`目标地址不在 ${code} 允许的域名范围内，已拒绝（防止代理滥用）`);
  const sessions = loadSessions();
  const cookie = sessions[code]?.cookie;
  if (!cookie) throw new Error(`尚未配置 ${code} 的登录态 Cookie，请先在卡片上配置`);

  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 20000);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': UA, Cookie: cookie, Accept: 'text/html,application/json,*/*' },
      redirect: 'manual', // 不跟随重定向到白名单之外
      signal: ctl.signal,
    });
    const body = await res.text();
    if (res.status === 401 || res.status === 403) throw new Error(`登录态已失效（HTTP ${res.status}），请更新 Cookie`);
    const candidates = extractTargets(body, code);
    // 返回正文片段供人工确认范围来源，脱敏掉可能的 Cookie 字样
    const snippet = body.replace(/(cookie|token|set-cookie)[^\n]{0,120}/gi, '[已脱敏]').slice(0, 4000);
    return { ok: true, status: res.status, candidates, snippet, bytes: body.length };
  } finally {
    clearTimeout(timer);
  }
};

// 自动提交骨架：默认拒绝，只有显式配置才转发。
async function submitReports(reports) {
  const endpoint = process.env.SUBMIT_ENDPOINT;
  const token = process.env.SUBMIT_TOKEN;
  if (!endpoint || !token) {
    return {
      ok: false,
      uploaded: 0,
      error: '未配置提交接口与凭据。火线/漏洞盒子/补天的漏洞提交均需登录态，且服务条款通常禁止自动化批量提交；请在服务端配置 SUBMIT_ENDPOINT 与 SUBMIT_TOKEN，并自行确认平台允许后启用。',
    };
  }
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ reports }),
  });
  if (!res.ok) throw new Error(`提交网关返回 HTTP ${res.status}`);
  const json = await res.json().catch(() => ({}));
  return { ok: true, uploaded: json.uploaded ?? reports.length, detail: json };
}

const send = (res, obj) => {
  res.statusCode = 200;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(obj));
};

export function platformProxyPlugin() {
  const handler = async (req, res, next) => {
    const raw = (req.url || '').split('?')[0];
    // 挂载在 /api/platform 后，req.url 可能已是 "/huoxian"
    const code = raw.replace(/^\/?api\/platform\/?/, '').replace(/^\/+|\/+$/g, '');
    const method = req.method || 'GET';
    const readBody = async () => {
      let body = '';
      for await (const chunk of req) body += chunk;
      try { return JSON.parse(body || '{}'); } catch { return {}; }
    };

    // 真实浏览器复现截图：启动后台任务在本机 Edge 上逐步操作并截真实图
    if (code === 'live-repro' && method === 'POST') {
      const body = await readBody();
      const { platform, steps, targetUrl, findingId, allowedHosts, headless, mode, meta, shots } = body;
      if (!platform || !ALLOWED_HOSTS[platform] && !String(platform).startsWith('custom')) {
        // 允许 custom:xxx 形式表示用户显式授权的目标（配合 allowedHosts 白名单）
        return send(res, { ok: false, error: '不支持的平台' });
      }
      const isReal = mode === 'real';
      const str = (v, n) => typeof v === 'string' ? v.slice(0, n) : undefined;
      let cleanSteps = [];
      let cleanShots = [];
      let cleanMeta = {};
      if (isReal) {
        // 真实浏览器复现：接收两类证明截图计划（漏洞复现过程 / 厂商归属证明），
        // 每个 shot 只保留白名单字段，防止任意字段带进子进程配置。
        if (!Array.isArray(shots) || shots.length === 0) {
          return send(res, { ok: false, error: '真实复现计划不能为空' });
        }
        if (shots.length > 40) return send(res, { ok: false, error: '真实复现截图最多 40 张' });
        cleanShots = shots.map((s) => ({
          seq: Number.isFinite(s?.seq) ? s.seq : 0,
          category: s?.category === 'attribution' ? 'attribution' : 'repro',
          label: str(s?.label, 200) || '',
          url: str(s?.url, 2000) || '',
          capture: s?.capture === 'devtools' ? 'devtools' : 'page',
          circleKeywords: Array.isArray(s?.circleKeywords) ? s.circleKeywords.slice(0, 20).map((x) => String(x).slice(0, 120)) : [],
          problemNote: str(s?.problemNote, 2000) || '',
          shotTitle: str(s?.shotTitle, 120) || '',
          allowedHosts: Array.isArray(s?.allowedHosts) ? s.allowedHosts.slice(0, 20).map((x) => String(x).slice(0, 200)) : [],
          actions: Array.isArray(s?.actions) ? s.actions.slice(0, 12).map((a) => ({
            action: ['goto', 'wait', 'click', 'scroll', 'type', 'hover'].includes(a?.action) ? a.action : 'wait',
            url: str(a?.url, 2000), selector: str(a?.selector, 500), value: str(a?.value, 1000),
            ms: Number.isFinite(a?.ms) ? Math.min(Math.max(a.ms, 0), 30000) : undefined,
            y: Number.isFinite(a?.y) ? a.y : undefined,
          })) : [],
        }));
        cleanMeta = {
          findingId: str(meta?.findingId, 80) || '', title: str(meta?.title, 200) || '',
          targetUrl: str(meta?.targetUrl, 2000) || '', host: str(meta?.host, 200) || '',
          chainId: str(meta?.chainId, 120) || '', chainHash: str(meta?.chainHash, 120) || '',
          vendor: str(meta?.vendor, 200) || '', platform: str(meta?.platform, 60) || '',
          externalId: str(meta?.externalId, 120) || '',
        };
      } else {
        if (!Array.isArray(steps) || steps.length === 0) {
          return send(res, { ok: false, error: '复现步骤不能为空' });
        }
        if (steps.length > 40) return send(res, { ok: false, error: '复现步骤最多 40 步' });
        // 每步只保留白名单字段，防止把任意字段带进子进程配置
        cleanSteps = steps.map((s) => ({
          action: ['goto', 'wait', 'click', 'type', 'scroll', 'hover', 'screenshot'].includes(s?.action) ? s.action : 'screenshot',
          url: typeof s?.url === 'string' ? s.url.slice(0, 2000) : undefined,
          selector: typeof s?.selector === 'string' ? s.selector.slice(0, 500) : undefined,
          value: typeof s?.value === 'string' ? s.value.slice(0, 1000) : undefined,
          text: typeof s?.text === 'string' ? s.text.slice(0, 500) : undefined,
          ms: Number.isFinite(s?.ms) ? Math.min(Math.max(s.ms, 0), 30000) : undefined,
          y: Number.isFinite(s?.y) ? s.y : undefined,
          timeout: Number.isFinite(s?.timeout) ? Math.min(Math.max(s.timeout, 1000), 30000) : undefined,
          settleMs: Number.isFinite(s?.settleMs) ? Math.min(Math.max(s.settleMs, 0), 10000) : undefined,
          waitUntil: ['domcontentloaded', 'load', 'networkidle'].includes(s?.waitUntil) ? s.waitUntil : undefined,
          fullPage: !!s?.fullPage,
          shot: s?.shot !== false,
          shotTitle: typeof s?.shotTitle === 'string' ? s.shotTitle.slice(0, 80) : undefined,
          note: typeof s?.note === 'string' ? s.note.slice(0, 300) : undefined,
        }));
      }
      // custom 平台必须显式给出 allowedHosts，否则引擎会拒绝所有目标
      if (String(platform).startsWith('custom') && (!Array.isArray(allowedHosts) || !allowedHosts.length)) {
        return send(res, { ok: false, error: '自定义目标必须提供 allowedHosts 白名单' });
      }
      try {
        fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
        const key = `repro-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`.replace(/[^\w-]/g, '_');
        const cfgFile = path.join(RUNTIME_ROOT, `cfg-${key}.json`);
        fs.writeFileSync(cfgFile, JSON.stringify({
          platform, targetUrl: typeof targetUrl === 'string' ? targetUrl.slice(0, 2000) : (cleanSteps.find(s => s.action === 'goto') || {}).url || '',
          findingId: typeof findingId === 'string' ? findingId.slice(0, 80) : '',
          allowedHosts: Array.isArray(allowedHosts) ? allowedHosts.slice(0, 20).map(x => String(x).slice(0, 200)) : [],
          headless: isReal ? false : (headless !== false),
          ...(isReal ? { mode: 'real', shots: cleanShots, meta: cleanMeta } : { steps: cleanSteps }),
        }, null, 2), { mode: 0o600 });
        const engine = isReal ? 'real-repro.mjs' : 'live-repro.mjs';
        const child = spawn(process.execPath, [path.join(__dirname, engine), key, cfgFile], {
          detached: true, stdio: 'ignore', windowsHide: false,
        });
        child.unref();
        return send(res, { ok: true, taskKey: key, msg: '已启动本机浏览器复现任务，请轮询进度' });
      } catch (err) {
        return send(res, { ok: false, error: err?.message || String(err) });
      }
    }
    // 读取真实浏览器复现截图任务进度与结果
    if (code === 'live-repro-result' && method === 'GET') {
      let key = '';
      try { key = new URL(req.url, 'http://localhost').searchParams.get('taskKey') || ''; } catch { /* ignore */ }
      const key2 = String(key).replace(/[^\w-]/g, '');
      if (!key2) return send(res, { ok: false, error: '缺少 taskKey' });
      const resultFile = path.join(RUNTIME_ROOT, `live-repro-${key2}.json`);
      try {
        const data = JSON.parse(fs.readFileSync(resultFile, 'utf8'));
        return send(res, { ok: true, ...data });
      } catch {
        return send(res, { ok: true, phase: 'idle', msg: '尚未启动复现任务', shots: [], timeline: [] });
      }
    }
    // 渲染后抓范围：启动后台浏览器打开详情页，等 SPA 渲染完再提取目标
    if (code === 'grab-scope' && method === 'POST') {
      const { platform, url, taskKey } = await readBody();
      if (!ALLOWED_HOSTS[platform]) return send(res, { ok: false, error: '不支持的平台' });
      try {
        if (!hostAllowed(platform, url)) return send(res, { ok: false, error: 'URL 不在该平台允许的域名范围内' });
        fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
        const key = String(taskKey || 'default').replace(/[^\w-]/g, '_');
        const resultFile = path.join(RUNTIME_ROOT, `scope-${key}.json`);
        try { fs.unlinkSync(resultFile); } catch { /* ignore */ }
        const child = spawn(process.execPath, [path.join(__dirname, 'grab-scope.mjs'), platform, url, key], {
          detached: true, stdio: 'ignore', windowsHide: false,
        });
        child.unref();
        return send(res, { ok: true, taskKey: key, msg: '已启动抓取，请在浏览器窗口加载完成后点「读取结果」' });
      } catch (err) {
        return send(res, { ok: false, error: err?.message || String(err) });
      }
    }
    // 读取抓范围结果
    if (code === 'scope-result' && method === 'GET') {
      let key = '';
      try { key = new URL(req.url, 'http://localhost').searchParams.get('taskKey') || 'default'; } catch { key = 'default'; }
      const key2 = String(key).replace(/[^\w-]/g, '_');
      const resultFile = path.join(RUNTIME_ROOT, `scope-${key2}.json`);
      try {
        const data = JSON.parse(fs.readFileSync(resultFile, 'utf8'));
        return send(res, { ok: true, ...data });
      } catch {
        return send(res, { ok: true, phase: 'idle', msg: '尚未启动抓取', candidates: [] });
      }
    }
    // 受控浏览器登录：启动后台任务打开官方登录页（账号密码不经过本系统）
    if (code === 'launch-login' && method === 'POST') {
      const { platform } = await readBody();
      if (!ALLOWED_HOSTS[platform]) return send(res, { ok: false, error: '不支持的平台' });
      try {
        fs.mkdirSync(RUNTIME_ROOT, { recursive: true });
        const doneFile = path.join(RUNTIME_ROOT, `${platform}.done`);
        const statusFile = path.join(RUNTIME_ROOT, `${platform}.json`);
        // 清除上一次的标记
        for (const f of [doneFile, statusFile]) { try { fs.unlinkSync(f); } catch { /* ignore */ } }
        const child = spawn(process.execPath, [path.join(__dirname, 'login.mjs'), platform, doneFile], {
          detached: true, stdio: 'ignore', windowsHide: false,
        });
        child.unref();
        return send(res, { ok: true, msg: '已打开官方登录页面，请在浏览器中登录后点击「我已登录」' });
      } catch (err) {
        return send(res, { ok: false, error: err?.message || String(err) });
      }
    }
    // 查询登录任务进度
    if (code === 'login-status' && method === 'GET') {
      let p = '';
      try { p = new URL(req.url, 'http://localhost').searchParams.get('platform') || ''; } catch { /* ignore */ }
      if (!ALLOWED_HOSTS[p]) return send(res, { ok: false, error: '不支持的平台' });
      const statusFile = path.join(RUNTIME_ROOT, `${p}.json`);
      let st = { phase: 'idle', msg: '' };
      try { st = JSON.parse(fs.readFileSync(statusFile, 'utf8')); } catch { /* 尚未启动 */ }
      return send(res, { ok: true, ...st });
    }
    // 用户在官方页面登录完成，确认保存
    if (code === 'confirm-login' && method === 'POST') {
      const { platform } = await readBody();
      if (!ALLOWED_HOSTS[platform]) return send(res, { ok: false, error: '不支持的平台' });
      const doneFile = path.join(RUNTIME_ROOT, `${platform}.done`);
      fs.writeFileSync(doneFile, '1');
      return send(res, { ok: true, msg: '正在读取会话 Cookie 并保存…' });
    }
    // 会话状态查询（不回明文）
    if (code === 'session' && method === 'GET') {
      const sessions = loadSessions();
      const summary = Object.fromEntries(Object.keys(sessions).map((k) => [k, {
        configured: !!sessions[k]?.cookie,
        updatedAt: sessions[k]?.updatedAt || '',
        hint: sessions[k]?.cookie ? `…${sessions[k].cookie.slice(-6)}` : '',
      }]));
      return send(res, { ok: true, sessions: summary });
    }
    // 保存 / 删除会话 Cookie
    if (code === 'session' && method === 'POST') {
      const { platform, cookie } = await readBody();
      if (!ALLOWED_HOSTS[platform]) return send(res, { ok: false, error: '不支持的平台' });
      if (typeof cookie !== 'string' || cookie.trim().length < 10) return send(res, { ok: false, error: 'Cookie 为空或过短' });
      const sessions = loadSessions();
      sessions[platform] = { cookie: cookie.trim(), updatedAt: new Date().toISOString() };
      saveSessions(sessions);
      return send(res, { ok: true, msg: `${platform} 登录态已保存到服务端（不会回传前端）`, updatedAt: sessions[platform].updatedAt });
    }
    if (code === 'session' && method === 'DELETE') {
      const { platform } = await readBody();
      const sessions = loadSessions();
      delete sessions[platform];
      saveSessions(sessions);
      return send(res, { ok: true, msg: `${platform} 登录态已清除` });
    }
    // 带登录态探测范围
    if (code === 'probe' && method === 'POST') {
      const { platform, url } = await readBody();
      try {
        const result = await probe(platform, url);
        return send(res, result);
      } catch (err) {
        return send(res, { ok: false, error: err?.message || String(err), candidates: [] });
      }
    }
    // 自动上传守卫
    if (code === 'upload' && method === 'POST') {
      const json = await readBody();
      try {
        const result = await submitReports(json.reports ?? []);
        return send(res, result);
      } catch (err) {
        return send(res, { ok: false, uploaded: 0, error: err?.message || String(err) });
      }
    }
    // 平台列表
    if (code && ADAPTERS[code]) {
      try {
        const all = await fetchPlatform(code);
        // 系统自动向平台资产接口取范围（用户零输入）；取不到时前端用官方公开范围兜底。
        const autoScope = await autoFetchPlatformScope(code, all);
        // 已结束/过测试期限的历史项目不进任务广场（火线曾返回 103 条中 101 条为 2023 年旧项目），
        // 避免堆一堆无法报名、也不应再扫描的无效单。保留计数供前端说明。
        const tasks = all.filter((t) => !t.expired);
        return send(res, {
          ok: true, live: true, source: code,
          count: tasks.length, total: all.length, filteredOut: all.length - tasks.length,
          autoScope, tasks,
        });
      } catch (err) {
        return send(res, { ok: false, live: true, source: code, error: err?.message || String(err), tasks: [] });
      }
    }
    return next();
  };
  return {
    name: 'sec-vdp-platform-proxy',
    configureServer(server) { server.middlewares.use('/api/platform', handler); },
    configurePreviewServer(server) { server.middlewares.use('/api/platform', handler); },
  };
}
