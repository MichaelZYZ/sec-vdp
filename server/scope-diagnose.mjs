// 抓范围结果：目标提取 + 页面诊断。独立模块，不依赖浏览器，可单独用真实页面文本验证。
// 设计目标：把"没抓到范围"从一句含糊猜测，拆成可操作的明确原因。

// 平台自有域名 + 常见第三方 SaaS/问卷域名：这些常出现在页脚、年度报告横幅，不是测试目标。
export const NOISE = [
  'huoxian.cn', 'vulbox.com', '3001.net', 'butian.net', 'qianxin.com',
  'bilibili.com', 'zhipin.com', 'baidu.com', 'google.com', 'qq.com', 'weixin.qq.com',
  'w3.org', 'aliyun.com', 'qcloud.com', 'myqcloud.com', 'jsdelivr.net', 'gov.cn',
  // 问卷 / 协作 / 活动类（例：火线年度报告横幅 wenjuan.feishu.cn）
  'feishu.cn', 'jinshuju.net', 'wj.qq.com', 'docs.qq.com',
];

export function extractTargets(text) {
  const found = new Set();
  const isNoise = (h) => NOISE.some((s) => h === s || h.endsWith('.' + s));
  const src = String(text || '');
  for (const m of src.matchAll(/https?:\/\/([a-zA-Z0-9._-]+)/g)) {
    const h = m[1].toLowerCase();
    if (!isNoise(h) && h.includes('.')) found.add(h);
  }
  for (const m of src.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) found.add(m[0]);
  for (const m of src.matchAll(/\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)\b/g)) {
    const h = m[1].toLowerCase();
    if (!isNoise(h) && /[a-z]/.test(h) && h.split('.').length >= 2 &&
        !/\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|webp|json|html)$/.test(h)) found.add(h);
  }
  return [...found].slice(0, 200);
}

// 返回 { kind, reason, advice }。kind 供前端决定 Alert 颜色。
export function diagnose(bodyText, candidates = [], opts = {}) {
  const t = String(bodyText || '').slice(0, 8000);
  const loginHint = /\b登录\b/.test(t) && /\b注册\b/.test(t)
    ? ' 另外页面仍显示「登录 / 注册」，若你确实已登录，请重新用「一键登录器」登录并按回车保存会话。'
    : '';

  // 1) 平台反爬风控：返回的是一段 JSON 错误页，不是项目页
  const jsonish = /^\s*\{/.test(t) && /"status"\s*:/.test(t);
  if (jsonish && /换个姿势|再来一次|请稍后|风控|频繁|操作太|"status"\s*:\s*0/.test(t)) {
    return {
      kind: 'risk_control',
      reason: '平台反爬风控拦截了这次请求',
      advice: '抓到的是平台的拦截提示（不是项目页）。请在弹出的浏览器窗口里手动刷新或完成滑块验证，稍后再抓；连续触发时建议停几分钟重试。这属于平台侧限制，工具不会绕过风控。' + loginHint,
    };
  }

  // 2) 私有范围：需签署协议 / 报名后才显示
  if (/请签署协议|签署保密协议|同意协议|协议后查看|本项目不对外公开|签署协议后/.test(t)) {
    return {
      kind: 'need_agreement',
      reason: '该项目为私有范围，需先签署平台协议才能查看',
      advice: '请到平台项目页完成报名并签署保密协议，范围才会加载；签完后再点一次抓取即可。这是平台的授权门槛，不是工具故障，也不应绕过。' + (opts.tabClicked ? ' 已自动切换到「项目资产」页签，仍无可见范围。' : '') + loginHint,
    };
  }
  if (/报名后查看|请先报名|报名成功后|参与后可查看/.test(t)) {
    return {
      kind: 'need_signup',
      reason: '该项目需先报名才能查看测试范围',
      advice: '请先在平台项目页报名，报名成功后范围会显示，再重新抓取。' + loginHint,
    };
  }

  // 3) 项目已结束
  if (/项目已结束|活动已结束|已截止|已结束招募|测试已结束/.test(t)) {
    return {
      kind: 'expired',
      reason: '该项目已结束，平台不再公布测试范围',
      advice: '此单来自平台历史项目，已过测试期限，不应再纳入扫描。建议在任务广场移除或忽略这条。',
    };
  }

  // 4) 抓到了目标
  if (candidates.length) {
    return {
      kind: 'ok',
      reason: `从渲染后页面提取到 ${candidates.length} 个候选目标`,
      advice: '候选由页面文本自动提取，可能混入无关域名。请逐条核对，只勾选你已获书面授权的目标。',
    };
  }

  // 5) 页面仍是未登录视角
  if (loginHint) {
    return {
      kind: 'maybe_logged_out',
      reason: '页面已渲染，但仍是未登录视角，范围未加载',
      advice: '请用平台卡片的「一键登录器」重新登录，登录后按回车保存会话，再重试抓取。若登录正常仍无范围，多半是该项目本身不公开范围。',
    };
  }

  // 6) 正常渲染，但页面确实没给范围
  return {
    kind: 'no_scope',
    reason: '页面已正常渲染，但未公布可提取的测试范围',
    advice: '请核对详情页地址是否正确；若平台把范围放在附件、图片或需单独申请的清单里，页面文本中无法提取，需人工到平台查看。' + (opts.tabClicked ? ' 已尝试切换到「项目资产」页签。' : ''),
  };
}
