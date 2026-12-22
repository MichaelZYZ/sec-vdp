# SEC-VDP 漏洞处置与 SRC 报告工作台

SEC-VDP 是一个面向安全运营人员的本地 Web 工作台，用于把「外部 SRC 任务拉取 → 测试范围确认 → 资产登记 → 授权校验 → 模拟检测 → 漏洞闭环 → 真实浏览器复现截图 → 平台合规报告包」串成一条可追踪的流程。

系统采用 **React + TypeScript + Ant Design + Vite** 构建前端，通过 Vite Plugin 挂载本地 Node 服务端代理；真实浏览器登录、平台范围探测和复现截图由 `playwright-core` 驱动本机 Microsoft Edge 完成。

> **当前定位：本地单用户运营与验证平台，不是生产级多租户服务。**
>
> - 平台任务列表、范围探测、浏览器复现截图是真实操作。
> - 扫描作业与漏洞生成由受控模拟引擎完成，**不会自动对目标发起攻击或真实漏洞扫描**。
> - 角色切换用于演示权限界面，不等同于生产级认证与授权体系。
> - 系统不会向外部 SRC 平台自动提交漏洞，最终提交由本人在平台页面完成。

---

## 1. 功能总览

### 1.1 安全运营主流程

- **多平台拉单**：接入火线 SRC、漏洞盒子闪测、补天 SRC 的真实只读列表接口。
- **最新任务覆盖**：每次拉取成功，以平台最新列表覆盖该平台旧任务；拉取失败保留旧数据。
- **自动范围补全**：补天登录态可用时读取平台资产接口；其他场景使用公开范围兜底。
- **资产与授权管理**：登记目标、关联授权工单，校验范围、有效期、检测级别和速率。
- **模拟扫描编排**：按策略、授权工单和资产创建作业，模拟任务推进、熔断和结果生成。
- **漏洞闭环**：风险评分、证据链、修复工单、复测和状态流转。
- **真实浏览器复现**：本机 Edge 真实打开目标、打开真实 F12 Network 面板并截图。
- **两类证明截图**：漏洞完整复现过程截图、厂商归属证明截图。
- **平台报告适配**：按火线、补天、漏洞盒子的字段与章节规范生成报告包。
- **审计留痕**：记录拉单、扫描、漏洞状态变更、导出等操作。

### 1.2 页面模块

| 模块       | 页面 Key       | 主要能力                     |
| -------- | ------------ | ------------------------ |
| 安全态势看板   | `dashboard`  | 资产、漏洞等级、作业状态、SLA 总览      |
| 资产管理     | `assets`     | 多源资产、组件指纹、责任人、生命周期       |
| 扫描策略     | `policies`   | 检测项、并发、速率、时间窗、熔断阈值       |
| 任务编排     | `jobs`       | 作业 / 任务 / 检测项三层模型        |
| 扫描授权工单   | `authorders` | 授权范围、有效期、级别、速率上限         |
| 知识库与 POC | `pocs`       | POC 元数据、版本、生命周期          |
| 任务广场     | `tasks`      | 拉单、选单、范围补全、流水线           |
| 漏洞记录与闭环  | `findings`   | 去重、评分、证据链、修复与复测          |
| 复现与截图工作台 | `repro`      | 真实 Edge / F12 截图、红圈标注、存档 |
| 报告中心     | `reports`    | 资产风险、漏洞专项、合规与管理报告        |
| 多平台报告适配  | `adapters`   | 平台模板、字段映射、导出门禁           |
| 审计日志     | `audit`      | 操作审计与行为审计                |
| 权限与评分配置  | `settings`   | 角色权限矩阵、风险权重              |

---

## 2. 技术栈

### 前端

- React 19
- TypeScript 5
- Ant Design 5
- React Router 不参与路由；使用 Hash 路由，例如 `/#/tasks`
- Vite 7

### 服务端与浏览器能力

- Node.js
- Vite Plugin 自定义中间件
- `playwright-core`
- 本机 Microsoft Edge
- Chrome DevTools Protocol（CDP）
- 浏览器原生 `fetch`、`WebSocket`、`zlib`

### 数据存储

- 业务数据：浏览器 `localStorage`
- 平台登录态：`server/.sessions.json`
- 浏览器持久化配置：`server/.browser-profiles/`
- 复现任务配置与结果：`server/.login-runtime/`
- 导出的截图与测试文件：`output/`

---

## 3. 环境要求

### 必需

1. **Windows 10 / 11**
2. **Node.js 22 LTS**，建议使用较新的 22.x 版本
3. **npm**，随 Node.js 安装
4. **Microsoft Edge**
5. 能访问目标 SRC 平台和授权测试目标的网络环境

### Edge 路径

当前代码默认使用以下 Edge 路径：

```text
C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe
```

如果 Edge 安装在其他位置，需要同步修改：

- `server/login.mjs`
- `server/real-repro.mjs`
- `verify-*.mjs` 中需要启动 Edge 的验证脚本

---

## 4. 快速开始

### 4.1 安装依赖

在项目根目录执行：

```bash
npm install
```

### 4.2 启动开发环境

```bash
npm run dev
```

默认访问：

```text
http://127.0.0.1:5173
```

开发服务器同样挂载 `/api/platform` 代理，因此平台拉单、登录态管理和真实浏览器复现均可直接使用。

### 4.3 构建与预览

```bash
npm run build
npm run preview
```

默认预览地址：

```text
http://127.0.0.1:4173
```

`npm run build` 会先执行 TypeScript 检查，再生成 `dist/`。大部分端到端验证脚本固定访问 `4173`，运行验证前请先启动预览服务。

### 4.4 第一次使用

1. 打开工作台。
2. 进入「任务广场（拉单→扫描→报告）」。
3. 如平台列表被风控或需要登录态，点击对应平台的浏览器登录入口。
4. 在弹出的官方 Edge 页面中自行完成登录，账号密码不会经过本系统。
5. 回到工作台确认登录，再重新拉取任务。
6. 选择任务，补全或确认测试范围。
7. 确认目标已纳管且存在覆盖该目标的授权工单。
8. 启动模拟扫描流水线。
9. 在漏洞详情中查看依据、证据链和自动校验结果。
10. 进入复现工作台生成真实截图，再下载平台报告包。

---

## 5. 系统架构

```mermaid
flowchart LR
    U[安全运营人员] --> UI[React Web 工作台]
    UI --> LS[localStorage 业务数据]
    UI --> API[Vite 中间件 /api/platform]

    API --> ADP[平台只读适配器]
    ADP --> HX[火线 SRC]
    ADP --> VB[漏洞盒子]
    ADP --> BT[补天 SRC]

    API --> LOGIN[受控 Edge 登录器]
    LOGIN --> COOKIE[服务端登录态文件]

    API --> SCOPE[范围探测代理]
    SCOPE --> EDGE[本机 Edge]
    SCOPE --> RANGE[平台授权范围]

    API --> REPRO[真实浏览器复现引擎]
    REPRO --> DEVTOOLS[真实 F12 Network / Headers]
    DEVTOOLS --> PNG[PNG 截图 + 红圈标注]
    PNG --> BUNDLE[平台合规报告包]

    UI --> ENGINE[受控模拟检测引擎]
    ENGINE --> FINDING[漏洞 / 依据 / 证据链]
    FINDING --> BUNDLE
```

### 5.1 前端状态

前端核心状态定义在 `src/types.ts`，由 `src/store.tsx` 统一管理，主要包括：

- 资产：`Asset`
- 扫描策略：`ScanPolicy`
- 授权工单：`AuthOrder`
- 扫描作业：`ScanJob`
- 漏洞：`Finding`
- 外部任务：`ExternalTask`
- 自动选单规则：`AutoSelectRule`
- 审计记录：`AuditLog`
- 发布台账：`PublishRecord`

业务数据保存键：

```text
sec-vdp-db-v7
```

当前角色保存键：

```text
sec-vdp-role-v1
```

如需清空本地业务数据，可在浏览器开发者工具中删除上述 `localStorage` 键后刷新页面。

### 5.2 服务端职责

服务端不是独立 HTTP 服务，而是作为 Vite Plugin 同时挂载到开发与预览服务器：

- 代理第三方平台只读列表接口；
- 管理平台登录态；
- 启动受控 Edge 登录；
- 抓取平台渲染后的测试范围；
- 启动真实浏览器复现子任务；
- 读取复现进度与截图结果。

浏览器不直接请求第三方平台接口，平台 Cookie 只保存在服务端文件中，不返回前端。

---

## 6. 目录结构

```text
sec-vdp/
├── src/
│   ├── App.tsx                     # 菜单、角色权限、Hash 路由
│   ├── main.tsx                    # React 入口与 Ant Design 配置
│   ├── store.tsx                   # 业务状态、拉单、扫描、闭环、流水线
│   ├── types.ts                    # 核心数据模型
│   ├── styles.css                  # 全局样式
│   ├── data/
│   │   ├── seed.ts                 # 策略、模板、平台等配置骨架
│   │   ├── platformReportSpecs.ts  # 三平台报告规范
│   │   ├── scopeMap.ts             # 公开 SRC 范围兜底数据
│   │   └── vendorRegistry.ts       # 厂商归属与工商信息
│   ├── lib/
│   │   ├── platforms.ts            # 平台预设与拉单结果转换
│   │   ├── risk.ts                 # 风险评分、指纹、到期时间
│   │   ├── autoreport.ts           # 自动报告数据组装
│   │   ├── vulnProof.ts            # 依据、证据链、哈希校验
│   │   ├── reportVerifier.ts       # 报告材料自动校验
│   │   ├── realRepro.ts            # 真实复现截图计划推导
│   │   ├── reproStudio.ts          # 复现卡片与操作步骤
│   │   ├── liveShots.ts            # 截图记录与二进制转换
│   │   ├── platformReport.ts       # 平台合规报告包
│   │   ├── report.ts               # 通用报告与脱敏
│   │   └── zip.ts                  # 纯前端 ZIP 打包
│   └── pages/                      # 13 个业务页面
├── server/
│   ├── platform-proxy.mjs          # /api/platform 中间件与平台适配
│   ├── login.mjs                   # 受控 Edge 官方登录
│   ├── login-multi.mjs             # 多平台登录辅助脚本
│   ├── grab-scope.mjs              # 渲染后范围抓取
│   ├── live-repro.mjs              # 通用真实操作步骤截图
│   ├── real-repro.mjs              # 真实 F12 + 红圈复现引擎
│   ├── scope-diagnose.mjs          # 范围接口诊断
│   ├── login-gui.bat               # Windows 登录启动入口
│   ├── .sessions.json              # 本地平台登录态，敏感文件
│   ├── .browser-profiles/          # Edge 持久化配置
│   └── .login-runtime/             # 复现配置、进度、结果
├── output/                         # 导出截图与验证产物
├── verify-*.mjs                    # 端到端与结构验证脚本
├── vite.config.ts                  # Vite 与代理插件配置
├── package.json
├── tsconfig.json
└── README.md
```

---

## 7. 核心业务流程

### 7.1 平台任务拉取

当前已实现三个真实只读适配器：

| 平台     | Code      | 列表来源     | 登录态用途       |
| ------ | --------- | -------- | ----------- |
| 火线 SRC | `huoxian` | 公开项目列表接口 | 页面登录、范围探测   |
| 漏洞盒子闪测 | `vulbox`  | 公开闪测项目接口 | 页面登录、范围探测   |
| 补天 SRC | `butian`  | 厂商列表接口   | 登录后读取授权资产范围 |

拉取规则：

1. 请求先进入本地 `/api/platform/<code>` 代理。
2. 服务端调用平台只读接口。
3. 已过期或已结束项目被过滤。
4. 补天在登录态有效时自动请求资产范围接口。
5. 前端按「平台实时范围优先、官方公开范围兜底」补全 `scope`。
6. 拉取成功后覆盖该平台旧任务。
7. 任一平台拉取失败时保留该平台原有任务，避免误删。

> 火线的 `contractNeed` 表示「项目是否要求保密协议」，不表示当前账号未签署。系统不会把它误写为用户的签署状态。

### 7.2 资产与授权

任务范围确认后，系统会将目标登记为资产并尝试关联授权工单。扫描前会检查：

- 资产是否处于「在用」状态；
- 是否关联有效授权工单；
- 当前时间是否在授权有效期内；
- 目标是否在授权范围内；
- 策略检测级别是否超出工单允许级别；
- 速率是否超过工单上限；
- 系统并发与速率上限；
- C 级检测是否需要额外审批。

未通过门禁的作业不会进入执行流程。

### 7.3 模拟检测与漏洞生成

当前检测引擎是受控模拟引擎，用于验证平台业务流程与报告材料：

- 按策略生成扫描任务；
- 模拟排队、执行、成功、失败和熔断；
- 按规则生成漏洞记录；
- 自动计算 CVSS 与内部综合风险分；
- 生成可重算哈希的证据链；
- 执行依据完整性、证据链、字段和授权校验。

模拟证据会明确标注来源，不能伪装成公网真实探测结果。

### 7.4 真实浏览器复现截图

点击「一键真实复现并圈出问题点」后：

1. 前端从漏洞、资产、任务和证据链推导截图计划。
2. 服务端清洗并校验目标 URL、白名单和动作。
3. 启动本机有头 Edge。
4. 真实访问目标页面。
5. 自动打开真实 F12，切换到 Network 面板。
6. 选中真实请求并展开 Headers。
7. 截取真实页面或真实 DevTools 面板。
8. 在真实画面上叠加红色椭圆或箭头圈出问题点。
9. 截图元数据记录完整 URL、真实请求、圈注命中和图外说明。

**截图上不添加步骤编号、图例、系统标识、来源声明或说明文字。**

#### 两类证明截图

- `category: repro`：漏洞完整复现过程截图。
- `category: attribution`：厂商归属证明截图。

下载时按目录区分：

```text
01_①漏洞完整复现过程截图/
02_②厂商归属证明截图/
★先读我_截图上传说明.txt
```

#### 安全限制

真实复现引擎只做只读浏览和截图：

- 不提交漏洞表单；
- 不修改平台数据；
- 不注入攻击载荷；
- 目标必须命中白名单；
- 阻止内网、回环、链路本地和云元数据地址；
- 自定义目标必须显式提供 `allowedHosts`。

### 7.5 平台报告包

报告包按文件用途分为三层：

```text
报告包/
├── 01_要上传到平台/
│   ├── <报告名>-证据附件.zip
│   ├── ①漏洞完整复现过程_证明截图/
│   │   ├── *.png
│   │   └── ★本目录怎么上传.txt
│   └── ②厂商归属_证明截图/
│       ├── *.png
│       └── ★本目录怎么上传.txt
├── 02_复制到表单/
│   ├── <报告名>-report.md
│   ├── <报告名>-form-guide.md
│   ├── <报告名>-submit-fields.json
│   └── <报告名>-截图说明.txt
├── 03_本地核验_勿上传/
│   ├── <报告名>-basis.json
│   ├── <报告名>-poc.http
│   ├── <报告名>-evidence.txt
│   ├── <报告名>-evidence-chain.json
│   ├── <报告名>-verification.json
│   └── <报告名>-README.md
└── <报告名>-★提交说明_先读我.md
```

使用原则：

- PNG 使用平台编辑器的「图片」按钮逐张本地上传，不要复制粘贴。
- 文本证据压缩为 ZIP 后使用「附件」入口上传。
- Markdown、JSON、HTTP、TXT 用于复制到表单或本地核验，不要直接当作附件上传。
- 上传前以本人真实复现材料替换模拟证据，并核对厂商归属与授权范围。

---

## 8. 角色与权限

系统预置以下角色：

- 平台管理员
- 安全运营
- 资产责任人
- 审批人
- 审计员
- 管理层

不同角色可见的页面不同，例如平台管理员可进入权限配置，审计员可查看审计日志。

> 当前角色通过前端下拉切换，主要用于界面与流程演示。正式部署时应替换为后端登录、会话校验和服务端权限控制。

---

## 9. 本地 API

所有接口以 `/api/platform` 为前缀。

| 方法     | 路径                                            | 说明                 |
| ------ | --------------------------------------------- | ------------------ |
| GET    | `/api/platform/huoxian`                       | 拉取火线最新项目           |
| GET    | `/api/platform/vulbox`                        | 拉取漏洞盒子最新闪测         |
| GET    | `/api/platform/butian`                        | 拉取补天最新厂商项目         |
| POST   | `/api/platform/launch-login`                  | 启动受控 Edge 官方登录     |
| GET    | `/api/platform/login-status?platform=butian`  | 查询登录进度             |
| POST   | `/api/platform/confirm-login`                 | 确认登录并保存会话          |
| GET    | `/api/platform/session`                       | 查询会话状态摘要           |
| POST   | `/api/platform/session`                       | 手动保存平台 Cookie      |
| DELETE | `/api/platform/session`                       | 删除平台会话             |
| POST   | `/api/platform/probe`                         | 使用登录态探测目标范围        |
| POST   | `/api/platform/grab-scope`                    | 启动渲染后范围抓取          |
| GET    | `/api/platform/scope-result?taskKey=...`      | 读取范围抓取结果           |
| POST   | `/api/platform/live-repro`                    | 启动真实浏览器复现任务        |
| GET    | `/api/platform/live-repro-result?taskKey=...` | 读取复现进度和截图结果        |
| POST   | `/api/platform/upload`                        | 受控上传网关，当前不用于自动平台提交 |

### 拉取示例

```bash
curl http://127.0.0.1:4173/api/platform/huoxian
```


### 启动真实复现

```bash
curl -X POST http://127.0.0.1:4173/api/platform/live-repro \
  -H "Content-Type: application/json" \
  -d '{
    "platform": "custom:demo",
    "targetUrl": "https://example.com/",
    "allowedHosts": ["example.com"],
    "headless": false,
    "mode": "real",
    "meta": {
      "findingId": "F-DEMO",
      "title": "示例复现",
      "targetUrl": "https://example.com/",
      "host": "example.com"
    },
    "shots": [
      {
        "seq": 1,
        "category": "repro",
        "label": "打开目标页面",
        "url": "https://example.com/",
        "capture": "page",
        "circleKeywords": [],
        "problemNote": "图外说明：本机 Edge 真实打开目标页面。",
        "actions": [
          { "action": "goto", "url": "https://example.com/" },
          { "action": "wait", "ms": 1200 }
        ]
      }
    ]
  }'
```

返回 `taskKey` 后轮询：

```bash
curl "http://127.0.0.1:4173/api/platform/live-repro-result?taskKey=<taskKey>"
```

---

## 10. 数据与敏感文件

以下文件或目录包含本地运行状态，不应提交到公开仓库：

```text
server/.sessions.json
server/.browser-profiles/
server/.login-runtime/
node_modules/
dist/
output/
*.tsbuildinfo
```

建议在版本控制系统中至少忽略：

```gitignore
node_modules/
dist/
output/
server/.sessions.json
server/.browser-profiles/
server/.login-runtime/
*.tsbuildinfo
```

`server/.sessions.json` 包含平台会话 Cookie，属于敏感数据：

- 不传给前端；
- 不写入日志；
- 不提交到 Git；
- 不在截图中展示；
- 仅保存在执行用户可访问的本地目录。

---

## 11. 验证

### 11.1 类型检查与构建

```bash
npx tsc --noEmit
npm run build
```

### 11.2 启动预览服务

另开终端执行：

```bash
npm run preview
```

### 11.3 端到端验证

| 脚本 | 验证内容 |
| --- | --- |
| `verify-real-shots.mjs` | 真实 Edge、真实 F12、两类截图、红圈与图外说明 |
| `verify-autoshot.mjs` | 一键复现、截图存档、报告包 ZIP |
| `verify-fetch-replace.mjs` | 最新任务覆盖旧任务，其他平台不受影响 |
| `verify-live-repro.mjs` | 复现工作台页面与交互 |
| `verify-repro.mjs` | 复现计划、步骤截图与 ZIP |
| `verify-structure.mjs` | 报告包三层目录与证据附件结构 |

执行示例：

```bash
node verify-real-shots.mjs
node verify-fetch-replace.mjs
node verify-structure.mjs
```

真实复现验证会弹出 Edge 并访问目标页面，耗时通常高于普通 UI 测试。测试脚本会使用本机 Edge 和 `4173` 预览地址。

---

## 12. 常见问题

### Q：平台提示需要签署协议，但本人已经签署过？

先区分「项目要求保密协议」和「当前账号未签署」。火线列表中的 `contractNeed` 只表示项目属性。若项目详情页仍弹出真实的签署拦截，应重新保存该平台登录态，并以官方项目页显示为准。

### Q：拉单失败怎么办？

依次检查：

1. 本地预览或开发服务是否正常运行；
2. 平台接口是否增加风控或变更字段；
3. 登录态是否过期；
4. 网络是否能访问对应平台；
5. 服务端返回的具体错误信息。

拉取失败时系统会保留旧任务，避免数据被清空。

### Q：为什么没有测试范围？

可能原因：

- 平台要求先报名或签署协议；
- 平台资产接口仅对登录态开放；
- 目标范围只出现在动态渲染页面；
- 公开范围兜底表中尚无该项目。

可使用平台的受控浏览器登录与范围探测，再人工核对平台项目页。

### Q：真实复现截图没有弹出浏览器？

检查：

- 是否安装 Edge；
- Edge 路径是否与代码配置一致；
- 是否使用了 `mode: "real"`；
- 复现子进程是否被安全软件拦截；
- `server/.login-runtime/` 中的任务结果是否处于 `error` 状态。

### Q：报告包里的截图为什么没有说明文字？

这是刻意设计。截图只保留真实画面与红圈，说明写在图外的「截图说明.txt」和报告正文中，避免把平台截图变成教学图或合成图。

### Q：可以直接把整个报告包上传到平台吗？

不建议。报告包按用途分层：

- `01_要上传到平台` 中的 PNG 和 ZIP 分别走图片、附件入口；
- `02_复制到表单` 用于复制正文与说明；
- `03_本地核验_勿上传` 仅用于内部核对。

---

## 13. 当前边界与后续建议

### 当前边界

- 扫描与漏洞生成是模拟引擎，不是真实漏扫能力。
- 业务数据保存在浏览器本地，不具备多设备同步。
- 角色切换不是生产级身份认证。
- 平台接口依赖第三方公开结构，可能因风控或改版失效。
- 真实复现依赖 Windows、Edge 和 CDP，跨平台需要额外适配。
- 系统不自动向 SRC 平台提交报告。

### 生产化建议

1. 引入后端数据库、用户认证和服务端权限。
2. 将平台会话加密存储并增加自动过期提醒。
3. 把模拟引擎替换为经过授权的扫描器适配层。
4. 为平台接口增加字段校验、重试、限流和变更告警。
5. 将复现任务改为独立队列，支持取消、超时和审计。
6. 对截图与报告包增加签名、完整性校验和访问控制。
7. 建立明确的授权范围快照，防止扫描期间范围变化。
8. 对外提交前保留人工复核与双人确认机制。

---

## 14. 安全与合规声明

本项目仅用于自有系统或已获得明确书面授权的测试范围。使用者应确保：

- 已获得目标系统与平台项目的测试授权；
- 不测试授权范围外的资产；
- 不进行拒绝服务、数据破坏、大规模扫描或未授权数据访问；
- 不伪造漏洞、截图、厂商归属或证据链；
- 对外提交前核实漏洞真实性与材料完整性；
- 遵守各 SRC 平台的保密协议、披露规则与适用法律。

**系统提供的是流程与材料组织能力，不对漏洞是否成立、平台是否受理或奖励结果作出保证。**
