// 厂商工商登记信息表（补天提交表单的「所属行业 / 行业分类 / 所属地区 / 厂商联系方式」来源）。
//
// 为什么需要这张表：补天提交页的这四项填的是**厂商的工商登记信息**（可核验的客观事实），
// 不是可以凭域名猜的东西。之前系统留空让用户自己查，违背「自动化」目标。
// 这里收录平台已在跟踪的 6 家 SRC 厂商，字段均来自公开工商登记 / 企业年报 / 官方公示，逐条附来源链接。
//
// 边界（必须如实）：
// - 不同数据源对「行业门类」口径可能不一致（工商登记 vs 平台业务分类），用 note 标注分歧，不假装唯一答案。
// - 「所属地区」以工商注册地址为准；注册地与办公地不一致时，办公地作为备选写入 altRegion。
// - 平台下拉 / 多选项的具体文案可能随当期版本变化，给出的是「建议值 + 来源」，提交前请对照下拉确认。
// - 厂商联系方式多为公开的 IR / 法务 / 客服邮箱，并非 SRC 安全专用邮箱；能填但建议优先留空。

import type { ExternalTask } from '../types';

export interface VendorIndustryProfile {
  /** 匹配键：平台 code */
  platform: string;
  /** 精确匹配 externalId */
  externalIds: string[];
  /** 厂商简称（标题兜底匹配） */
  name: string;
  /** 工商登记全称 */
  legalName: string;
  /** 统一社会信用代码（便于平台核实主体） */
  unifiedCode: string;
  /** 所属行业（补天单选下拉，GB/T 4754 门类） */
  industry: string;
  /** 行业分类（补天多选框，门类下的大类；可多选） */
  industryCategory: string[];
  /** 行业中类 / 小类（补天不强制，写进报告便于核对） */
  industryDetail: string;
  /** 所属地区三级（省 / 市 / 区，以工商注册地为准） */
  region: [string, string, string];
  /** 注册地与办公地不一致时的备选地区 */
  altRegion?: string;
  /** 厂商联系方式建议值（公开邮箱 / 电话，非 SRC 专用） */
  contact: string;
  /** 口径分歧 / 注意事项 */
  note: string;
  /** 可核验来源 */
  sources: { title: string; url: string }[];
}

export const VENDOR_REGISTRY: VendorIndustryProfile[] = [
  {
    platform: 'butian', externalIds: ['BT-783'], name: '申通',
    legalName: '申通快递股份有限公司',
    unifiedCode: '913300007324299960',
    industry: '交通运输、仓储和邮政业',
    industryCategory: ['邮政业'],
    industryDetail: '邮政业 > 快递服务（行业代码 602）',
    region: ['浙江省', '台州市', '玉环市'],
    altRegion: '办公地：上海市 / 上海市 / 青浦区（重达路 58 号）；平台若按经营地填报可改选此处',
    contact: 'ir@sto.cn（公开投资者关系邮箱，非 SRC 专用）；电话 021-60376669。选填，建议留空。',
    note: '行业门类为工商登记口径「交通运输、仓储和邮政业」，与补天截图一致；行业分类在「邮政业 / 管道运输业 / 铁路运输业 / 航空运输业 / 水上运输业 / 多式联运和运输代理业 / 装卸搬运和仓储业」中勾选「邮政业」。注册地在浙江玉环，办公总部在上海青浦，两者口径不同已分别标注。',
    sources: [
      { title: '企查查企业基本信息：行业门类 G 交通运输、仓储和邮政业 / 邮政业 / 快递服务，注册地浙江省玉环市', url: 'https://www.qibook.com/company-wiki-s/shentongkuaidigufenyouxiangongsi-1ec8b448.html' },
      { title: '申通快递 2025 年度报告：注册地址浙江省玉环市，办公地址上海市青浦区重达路 58 号，邮箱 ir@sto.cn', url: 'https://www.cnfin.com/announ/detail/index.html?announ=lc&dannoun=lcdetail&id=830774483298' },
    ],
  },
  {
    platform: 'butian', externalIds: ['BT-62170'], name: '美团',
    legalName: '北京三快在线科技有限公司',
    unifiedCode: '91110108562144110X',
    industry: '信息传输、软件和信息技术服务业',
    industryCategory: ['软件和信息技术服务业'],
    industryDetail: '软件和信息技术服务业 > 其他信息技术服务业',
    region: ['北京市', '北京市', '海淀区'],
    contact: 'zhengzhao@meituan.com（公开招聘邮箱，非 SRC 专用）。选填，建议留空。',
    note: '美团主体多家，此处取对外公示的「北京三快在线科技有限公司」（美团外卖工商公示主体）。行业门类按工商登记「信息传输、软件和信息技术服务业」；下拉若无该项，选最接近的「信息传输、软件和信息技术服务业」。',
    sources: [
      { title: '美团外卖平台工商公示：北京三快在线科技有限公司，住所北京市海淀区北四环西路 9 号', url: 'https://i.waimai.meituan.com/node/gongshanghegui/meituanlicense' },
      { title: '百度百科：所属行业 软件和信息技术服务业，登记机关北京市海淀区市场监督管理局', url: 'https://baike.baidu.com/item/%E5%8C%97%E4%BA%AC%E4%B8%89%E5%BF%AB%E5%9C%A8%E7%BA%BF%E7%A7%91%E6%8A%80%E6%9C%89%E9%99%90%E5%85%AC%E5%8F%B8/20101068' },
    ],
  },
  {
    platform: 'butian', externalIds: ['BT-64883'], name: '理想汽车',
    legalName: '北京车和家信息技术有限公司',
    unifiedCode: '91110105339786380G',
    industry: '信息传输、软件和信息技术服务业',
    industryCategory: ['软件和信息技术服务业'],
    industryDetail: '软件和信息技术服务业 > 其他未列明信息技术服务业（行业代码 6599）',
    region: ['北京市', '北京市', '顺义区'],
    contact: 'fengweili@lixiang.com（企业公开邮箱，非 SRC 专用）。选填，建议留空。',
    note: '口径分歧：工商登记（企查查）为「信息传输、软件和信息技术服务业 > 软件和信息技术服务业」，另有企业库标「制造业 > 汽车制造业」。以工商登记为准取前者；如平台下拉按业务归类到制造业，可选汽车制造业。地址北京市顺义区高丽营镇恒兴路 4 号院 1 幢 101 室。',
    sources: [
      { title: '企查查企业基本信息：行业门类 I 信息传输、软件和信息技术服务业，注册地北京市顺义区', url: 'https://www.qibook.com/company-wiki-s/beijingchehejiaxinxijishuyouxiangongsi-5693f6d5.html' },
      { title: '企知道：北京车和家信息技术有限公司，地址北京市顺义区高丽营镇，邮箱 fengweili@lixiang.com', url: 'https://qiye.qizhidao.com/listed/6cb83714705ec4c0f7cba9b3ab6148ec.html' },
    ],
  },
  {
    platform: 'butian', externalIds: ['BT-61444'], name: '奇安信',
    legalName: '奇安信科技集团股份有限公司',
    unifiedCode: '91110105397625067T',
    industry: '信息传输、软件和信息技术服务业',
    industryCategory: ['软件和信息技术服务业'],
    industryDetail: '互联网信息安全技术服务 / 软件开发',
    region: ['北京市', '北京市', '西城区'],
    contact: 'legal@qianxin.com（公开法务邮箱，非 SRC 专用）。选填，建议留空。',
    note: '口径分歧：信查查标「信息传输、软件和信息技术服务业」，企查查标「科学研究和技术服务业 > 科技推广和应用服务业」。以主流来源「信息传输、软件和信息技术服务业」为准；如平台下拉无该项可选「科学研究和技术服务业」。地址北京市西城区新街口外大街 28 号 102 号楼。',
    sources: [
      { title: '信查查：所属行业 信息传输、软件和信息技术服务业，注册地北京市西城区', url: 'https://www.xcc.cn/enterBody/5aa1b6755e9b46c29678ab9da0fc73e2' },
      { title: '企查查：注册地址北京市西城区新街口外大街 28 号 102 号楼 3 层 332 号', url: 'https://www.qibook.com/company-wiki-s/qianxinkejijituangufenyouxiangongsi-655fa592.html' },
    ],
  },
  {
    platform: 'butian', externalIds: ['BT-62715'], name: '同盾',
    legalName: '同盾科技有限公司',
    unifiedCode: '91330110053687061Y',
    industry: '科学研究和技术服务业',
    industryCategory: ['科技推广和应用服务业'],
    industryDetail: '科技推广和应用服务业 > 科技中介服务（行业代码 753）',
    region: ['浙江省', '杭州市', '余杭区'],
    contact: '官网 www.tongdun.com；公开联系邮箱多为脱敏，选填，建议留空。',
    note: '工商登记（企查查）行业门类 M「科学研究和技术服务业」> 大类「科技推广和应用服务业」；百度百科简称「科技推广和应用服务业」。地址浙江省杭州市余杭区五常街道文一西路 998 号 18 幢 606 室。',
    sources: [
      { title: '企查查企业基本信息：行业门类 M 科学研究和技术服务业 / 科技推广和应用服务业，注册地浙江省杭州市余杭区', url: 'https://www.qibook.com/company-wiki-s/tongdunkejiyouxiangongsi-78b959fa.html' },
      { title: '百度百科：同盾科技有限公司，所属行业 科技推广和应用服务业，地址杭州市余杭区', url: 'https://baike.baidu.com/item/%E6%9D%AD%E5%B7%9E%E5%90%8C%E7%9B%BE%E7%A7%91%E6%8A%80%E6%9C%89%E9%99%90%E5%85%AC%E5%8F%B8/14899663' },
    ],
  },
  {
    platform: 'butian', externalIds: ['BT-4357'], name: '贝锐',
    legalName: '上海贝锐信息科技股份有限公司',
    unifiedCode: '91310110787862412B',
    industry: '科学研究和技术服务业',
    industryCategory: ['科技推广和应用服务业'],
    industryDetail: '科技推广和应用服务业 > 其他技术推广服务（行业代码 7519）',
    region: ['上海市', '上海市', '杨浦区'],
    contact: 'eco@oray.com；电话 400-601-0000 / 400-008-5211（公开客服邮箱，非 SRC 专用）。选填，建议留空。',
    note: '工商登记（企查查 / 百度百科）行业门类 M「科学研究和技术服务业」> 大类「科技推广和应用服务业」。注册地上海市杨浦区国定路 335 号 5008C 室（部分旧资料写松江区，已被当前工商登记取代）。',
    sources: [
      { title: '企查查企业基本信息：行业门类 M 科学研究和技术服务业，注册地上海市杨浦区国定路 335 号', url: 'https://www.qibook.com/company-wiki-s/shanghaibeiruixinxikejigufenyouxiangongsi-8e9f403b.html' },
      { title: '百度百科：上海贝锐信息科技股份有限公司，所属行业 科技推广和应用服务业，总部上海市杨浦区', url: 'https://baike.baidu.com/view/15098248.htm' },
    ],
  },
];

export interface VendorIndustryMatch {
  profile: VendorIndustryProfile;
  matchedBy: 'externalId' | 'name';
}

/** 按平台 + externalId（或厂商名）查找厂商工商登记信息 */
export function resolveVendorIndustry(platformCode: string | undefined, externalId: string, title: string): VendorIndustryMatch | null {
  if (!platformCode) return null;
  const byId = VENDOR_REGISTRY.find((e) =>
    e.platform === platformCode && e.externalIds.includes(externalId));
  if (byId) return { profile: byId, matchedBy: 'externalId' };
  const byName = VENDOR_REGISTRY.find((e) =>
    e.platform === platformCode && e.name && title.includes(e.name));
  if (byName) return { profile: byName, matchedBy: 'name' };
  return null;
}

/** 查询指引：未收录厂商时给出可核验的自查路径，不编造工商字段 */
export function industryLookupHint(platformCode: string | undefined, task: ExternalTask): string {
  const vendor = (task.title || '').replace(/\s*(SRC|安全应急响应中心|众测|漏洞响应平台|专项|项目|闪测)\s*$/gi, '').trim() || task.title;
  return [
    `未收录「${vendor}」的工商登记信息，本系统不猜测行业 / 地区字段。`,
    '可按以下路径自行核对后填写（均为公开可核验来源）：',
    '① 国家企业信用信息公示系统 https://www.gsxt.gov.cn —— 查工商全称、统一社会信用代码、注册地址；',
    '② 爱企查 https://aiqicha.baidu.com 或企查查 https://www.qicc.com —— 查「所属行业」（门类 / 大类）；',
    '③ 补天下拉若与工商门类文案不同，选最接近的一项，并在报告「资产归属与厂商信息」中注明主体全称。',
  ].join('\n');
}
