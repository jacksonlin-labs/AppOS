# AppOS 设计规范

> 选定方向：交互稿（2026-12-16 用户认可）。源文件 `reference-canvas/*.dc.html`；本文件把交互稿里随手写的值收成规则。
> 本文件与 `tokens.css` 是实现的唯一视觉依据；改动先改这里，再改代码。适用范围：本轮新页面（flows.md 所列）；向导、设置、关于、装应用、文件页本轮不翻新。

## 1 方向

Android 平台感的工具 App：冷灰底上放白卡片（只描边、不投影），胶囊按钮，底部弹层与圆角对话框；整套只有一个操作色（蓝），适配状态用绿 / 琥珀 / 灰三档标签坦白交代。
受众是极客与开发者，要的是「一眼知道哪个版本能用、进行到哪、出错不怪我」，所以信息密、数字清楚（等宽数字）、文案是事实句，没有插画、渐变和营销语气。
拿不准时：往「更少颜色、更多事实」靠；新元素先套已有组件，颜色只在操作（蓝）和状态（三档 + 危险）上出现。

## 2 颜色

日 / 夜两套，名字相同、值不同（`tokens.css` 的 `:root` 与 `[data-theme="dark"]` / `prefers-color-scheme: dark`）。共 25 个角色：比 12–20 的建议多，是因为三档状态各要「字色 + 底色」一对、危险一对，外加开机日志两色、客户机占位三色（只在稿里用，实现不画）。
深色按同一角色推导：底与卡片拉开约 1 级明度，操作色与状态色换成高明度浅色、配深色底（Material 深色做法），在各自底上对比度全部 ≥ 4.5:1（实测见表末）。

| token | 浅 | 深 | 用在哪 | 不用在哪 |
|---|---|---|---|---|
| --color-bg | #F5F6FA | #111318 | 页面背景、系统栏占位 | 卡片 |
| --color-surface | #FFFFFF | #1B1E24 | 卡片、弹层、对话框、次按钮底 | 页面背景 |
| --color-surface-muted | #F0F2F6 | #252930 | 卡内嵌块（指标三格、inset 信息表、折叠详情、列表说明行）、按下态 | 大面积背景 |
| --color-border | #E3E6EE | #2E333C | 卡片 1 dp 描边、行间分隔线、步骤条未到段 | 按钮描边 |
| --color-border-strong | #C4C9D6 | #4C5260 | 次 / 危险按钮描边、空状态虚线、弹层把手、开机步骤未到圈 | 卡片描边 |
| --color-text | #1A1C22 | #E6E8EE | 标题、正文、数值 | — |
| --color-text-muted | #4A5060 | #A9AFBC | 副标题、摘要、状态行、dt、脚注、图标按钮的图标 | 主要数值、按钮字 |
| --color-text-on-accent | #FFFFFF | #0E2560 | 主按钮文字 / 图标、开机步骤完成圆里的勾 | 其他 |
| --color-accent | #2B57C9 | #9FB7FF | 主按钮底、次 / 文字按钮字、链接、进度条、步骤条已完成与当前、运行中状态行 | 大面积背景、装饰 |
| --color-accent-strong | #1D3F99 | #C9D6FF | 主按钮按下、浅蓝底上的字（tonal 按钮、信息图标） | 正文 |
| --color-accent-container | #E6ECFF | #24345C | 进度条轨道、入口卡底、次按钮按下、tonal 按钮底 | 文字 |
| --color-verified / -container | #1C6B3C / #DDF2E4 | #7FD6A0 / #17382A | 「已验证」标签与版本方块、完成态进度条、本机「官方支持」勾 | 操作按钮、运行中 |
| --color-wip / -container | #7A4A00 / #FFE9C7 | #F2C477 / #45320F | 「适配中」标签与方块、未验证提醒与异常对话框的图标底 | 危险操作 |
| --color-untested / -container | #4A5060 / #E6E8EE | #B4BAC6 / #2C3039 | 「未验证」标签与方块 | — |
| --color-danger / -container | #B3261E / #FCE8E6 | #FFB4AB / #4A1F1C | 取消下载、删除、关机等破坏性操作的字 / 浅底 | 适配状态、装饰；不做实心红按钮 |
| --color-scrim | rgba(16,18,24,.56) | rgba(0,0,0,.64) | 弹层 / 对话框后的遮罩 | — |
| --color-code-bg / -text | #1A1C22 / #C9D1E0 | #0B0D11 / #C9D1E0 | 开机日志区（两套都是深底） | 其他（客户机占位不再借它） |
| --color-guest-bg | #1A1C22 | #0B0D11 | 客户机画面占位的底（guest-panel 稿的 `.guest`，含其系统栏） | 一切 App 自己画的界面 |
| --color-guest-tile | #C4C9D6 | #A9AFBC | 占位桌面的应用图标圆、搜索条 | 同上 |
| --color-guest-tile-label | #8B93A5 | #7A8293 | 占位应用名短条、dock 分隔线 | 同上 |

对比度（`tokens.css` 实算）：浅色 text-muted/surface 8.1、accent/surface 6.3、on-accent/accent 6.3、verified 5.6、wip 6.3、untested 6.6、danger 6.5（各在自己的 container 上 ≥ 5.4）；深色 text-muted/surface 7.6、accent/surface 8.5、on-accent/accent 7.4、三档标签 6.8–7.5、danger 8.2。
客户机占位（示意块，非正文，仍按 ≥ 4.5 取值）：浅色 guest-tile/guest-bg 10.3、guest-tile-label/guest-bg 5.5；深色 8.8、5.0。`--color-guest-*` 只在稿里画背景，实现里那块是客户机自己的画面（SurfaceView），**不进 colors.xml，token 漂移检查跳过它们**。
新组件用到的组合：卡住段说明 wip/surface 浅 7.5、深 10.3；开关关态圆与描边 text-muted/surface-muted 浅 7.2、深 6.6，开态圆 on-accent/accent 浅 6.3、深 7.4。
三档状态色彼此主要差在色相，明度接近：**状态从不只靠颜色表达**——标签永远带文字（已验证 / 适配中 / 未验证），版本方块旁总有标签。禁用态统一整控件不透明度 0.38。

## 3 字体与字号

字体：Roboto + Noto Sans SC（设备系统字体，不打包）；字重只用 400 / 500 / 700。等宽：Roboto Mono（设备上回退 monospace）。稿在 Mac 上截图时落到 PingFang SC / Helvetica，字宽与设备略有差异，属可接受；以设备上量的单行行盒高度为准。
交互稿用过 11/12/13/14/15/17/20/22/24/28 十种，收成 5 级（11→12，13→14，15/17→16 或 20，22/28→24）：

| token | 字号 / 行高 / 字重 | 用在哪 |
|---|---|---|
| --font-size-xl | 24 / 32 · 700（百分比用 500） | 主界面顶栏「AppOS」、开机页标题、下载百分比 |
| --font-size-lg | 20 / 28 · 700 或 500 | 弹层 / 对话框标题（700）；系统卡标题、子页顶栏标题（500） |
| --font-size-md | 16 / 24 · 700 或 500 | 分组标题「我的系统」（700）；列表行标题、按钮文字、开机步骤名（500） |
| --font-size-sm | 14 / 22 · 400 或 500 | 正文、副标题、弹层说明、信息表、指标值（500）、紧凑按钮、复选行 |
| --font-size-xs | 12 / 18 · 400 或 500 | 状态行、列表摘要、标签（500）、指标名、步骤条标签、脚注、sha256、日志 |

数字一律 `font-variant-numeric: tabular-nums`（稿里组件自带，散落的数字加 `.t-num`；Android：`setFontFeatureSettings("tnum")`）——进度、大小、速度跳动时不抖。英文文案约长 1.6 倍：标题允许换两行，按钮不换行（并排按钮等宽、单行），标签不截断。

## 4 间距、圆角、阴影、动效

间距（4 的倍数）：`--space-1` 4 · `-2` 8 · `-3` 12 · `-4` 16 · `-5` 20 · `-6` 24 · `-8` 32。
- 页边距 16（space-4）；分组之间 24（space-6）；分组标题 → 内容 8（space-2）；同组卡片之间 12（space-3）。
- 卡片内边距 16，卡内各块之间 16；标题与状态行之间 4；标题与标签之间 8。
- 列表行左 16 右 8（行尾紧凑按钮自带 16 左右内距）、上下 8，最小行高 64；动作行最小 48。
- 弹层左右 20、顶 8（把手）、底 16 + 手势条 24；对话框内边距 24，距屏左右 24。

尺寸：点击区下限 `--size-touch` 48（交互稿 44 的图标按钮、36 的行内按钮一律改到 48 点击区；紧凑按钮可视 36 `--size-control-compact`；大按钮 56 `--size-control-lg`，只给客户机面板）；开关轨道 52×32（`--size-touch` + `--space-1` × `--space-8`），圆 16 / 24；图标 24 / 20 / 40（空状态）；版本方块 40 / 48 / 72；标签高 20；进度条高 8、步骤条 4、开机步骤圆 28；信息表 dt 列 96；描边 1（卡片、分隔、按钮）/ 2（复选框、步骤圆）。图标描边 1.8，全站一致。

圆角：`--radius-sm` 8（标签、卡内嵌块、滚动区）· `--radius-md` 12（版本方块 40 / 48）· `--radius-lg` 16（卡片、72 方块、tonal 按钮）· `--radius-xl` 28（底部弹层顶角、对话框）· `--radius-full`（胶囊按钮、图标按钮、进度条）。
阴影：只有 `--shadow-1`，只给底部弹层与对话框；卡片不投影，只用 1 dp 描边。
动效：`--duration-fast` 120ms（按下）、`--duration-base` 220ms（折叠展开、弹层进出），曲线 `--ease-standard`。进度条宽度变化不加动画（按回调刷新即可）。

## 5 组件

| 组件 | 变体与状态 | 规则 | 稿 |
|---|---|---|---|
| 卡片 `.card` | 默认 / 按下（整卡可点时）；`--flush`（装列表）；`--tinted`（入口卡）；`--device`（本机卡，标题降到 md，勾用 `.icon--verified`）；`--status`（system-detail 适配状态块，头与 `.card__body` 间 12）；`--table`（装 `.info-table--lined`，上下内边距 0） | 只描边不投影；一张卡一件事；入口卡全站只有「参与适配」 | components.html#card |
| 卡内邀请块 `.callout`（`__title`） | — | `.card--tinted` 的卡内版（操作色浅底、圆角 16、内边距 12/16、标题 accent-strong 粗体）。**`.card--tinted` 与 `.callout` 都只用于「参与适配」相关内容**（主界面入口卡、run-error 适配中口径的邀请），不拿来做普通提示 | #card、run-error.html |
| 卡内「更多」链接 `.link--more` | — | 文字 + 右箭头 20；点击区 48，上下负外距不撑开卡片；放在 `.card__body` 末尾 | #card、system-detail.html |
| 系统卡（`.card` + `.card__head`） | 已关机 / 从未启动 / 下载中 / 运行中 | 头 = 方块 + 标题 + 标签 + 状态行 + 「⋮」；一张卡最多一个按钮；只有推荐路径（已验证且可启动、运行中）用主按钮，其余用次按钮 | home.html |
| 胶囊按钮 `.btn` | `--primary` / `--secondary`（描边）/ `--danger`（描边红字）/ `--text` / `--text-danger` / `--tonal` / `--danger-tonal`；默认 / 按下（tonal 按下 = 描边变实色）/ 禁用；尺寸 `--compact`（可视 36）/ 默认 48 / `--lg`（56）；`--block`；`.btn-row` | 一屏一个主按钮；并排两个等宽；「同意 / 不同意」同尺寸同样式；危险不做实心红；tonal 与 `--lg` 只给客户机面板 | #button |
| 图标按钮 `.icon-btn` | 默认 / 按下 / 禁用 | 48×48，图标 24，必须有无障碍说明 | #topbar |
| 状态标签 `.tag` | `--verified` / `--wip` / `--untested` | 永远带文字；图例用同一组件加「· 说明」 | #tag |
| 版本方块 `.tile` | 三档着色 × sm 40 / md 48 / lg 72 | 内容是版本号短名（14、12L）；当图标用，不另画 Logo | #tag |
| 进度条 `.progress` | 进行 / 暂停（灰条）/ 完成（绿条） | 只有确定进度；校验阶段没有百分比时进度条满格、百分比位写「…」 | #progress |
| 三段步骤条 `.steps3` | 每段：已完成（蓝条 + 勾）/ 当前（蓝条 + 粗体）/ 未到（灰条 + 灰字） | 只用在下载卡：下载 / 校验 / 解包 | #progress |
| 四段开机步骤 `.stages` | 每段：完成 / 当前 / 卡住（`.is-stalled`：琥珀圈 + 琥珀中心点 + 说明琥珀 500）/ 未到 | 每段一行说明；当前段与卡住段合计只有一个；卡住段的说明写「从 X 起没有新进展」（`.t-num`）；进度条同时换 `--paused` | #stages、boot-progress--stalled |
| 开机页骨架 `.boot` / `.boot-head`（`__titles` `__meta`）/ `.boot-foot`；日志 `.log--boot` | — | 一屏不滚：标题区（72 方块 + xl 标题 + 标签 + 已用时间）→ 进度卡 → 日志（展开时，固定 8 行高）→ 底部按钮行 + 脚注贴底 | boot-progress.html |
| 列表行 `.list-row` | 镜像行（方块 + 标题 + 标签 + 摘要 + 行尾）/ `--plain` 管理行 / `--danger` / `--action` 动作行；默认 / 按下 / 禁用；行尾：紧凑按钮 / 状态字（已下载、下载中）/ 开关 / 箭头；摘要下可加一行 `.list-row__cta`（链接色 xs 500，紧贴摘要） | 行间 1 dp 分隔；`.list-note` 是列表顶部的说明行（例：为什么下载不可点）；行尾开关时整行可点 | #list-row |
| 开关 `.switch`（`__thumb`） | 关 / `.is-on` / 按下 / 禁用 | 只放在列表行尾（system-detail「保留下载文件」），整行是点击区；关 = 浅底 + 2 dp 灰描边 + 灰圆 16，开 = 操作色底 + 圆 24；开关只表示「立即生效的设置」，要确认的操作不用它 | #switch |
| 信息行表 `.info-table` | `--inset`（弹层、详情）/ `--lined`（卡片里） | dt 灰、dd 正文色；哈希用 mono xs；长值换行不截断 | #info-table |
| 指标三格 `.metrics` | 本机卡 / 系统卡 | 等分三格，名在上值在下 | #info-table |
| 底部弹层 `.sheet` | 许可、许可被拒、issue 确认；部件 `.sheet__subhead`（小标题 + 右侧元信息，基线对齐）、`.sheet__alt`（按钮行下的替代路径：说明 + 文字按钮，居中） | 把手 + 标题 + 说明 + 内容 + 按钮行；高度随内容，最高到状态栏下 24 | #sheet |
| 对话框 `.dialog` | 带状态图标（琥珀 / 危险 / 信息）；`.dialog__head`（图标 + 版本标签同一行）；`.dialog__text`（标题 / 正文 / 要点间 8）；`--scroll`（可能超高时内部滚动，run-error 用）；`--panel`（客户机面板，内边距 20） | 居中，左右 24，上下让出系统栏再留 16。按钮排法：**两个、文案短** → `.dialog__actions` 右对齐，主按钮在最右；**两个同级、文案长**（英文放不下并排）→ `.dialog__actions--stack` 上下叠放、通栏等宽、同样式（boot-progress--stalled）；**四个**（run-error）→ `--stack` 里从上到下：主按钮（通栏）→ 次按钮（通栏）→ `.dialog__actions--split` 一行两个 `.btn--text`，左右两端对齐（左「重试」右「返回主界面」）。危险确认的「删除」用 `--text-danger`，不比「取消」显眼 | #sheet |
| 带图标脚注 `.footnote--icon` | — | 图标 20（text-muted）与首行居中 + xs 说明；弹层里的事实提醒用 | #sheet、contribute--confirm |
| 客户机面板：`.panel-btn` + `.panel-wrap` + `.dialog--panel`；工具行 `.tools` / `.tool`（`__icon`） | 面板按钮默认 / 按下；工具格默认 / 按下 / 禁用 | 面板按钮 48 圆、surface 底 + 1 dp 描边，浮在客户机画面右上（状态栏下 12、右 12），展开时仍在（再点收起）；面板贴在按钮下 8、左右 12；内容 = 卡头（方块 + 标题 + 状态行）→ `.btn-row` 两个 `.btn--lg` tonal → 脚注 → 四格工具行（上 1 dp 分隔，图标圆 40 + xs 名字） | #guest、guest-panel.html |
| 客户机占位 `.guest`（`__grid` `__app` `__icon` `__label` `__dock` `__search`） | — | **只在稿里**画示意背景，颜色只用 `--color-guest-*`；实现里是客户机画面，不画 | #guest |
| 复选行 `.check-row` | 未选 / 选中 / 按下 / 禁用 | 整行可点、高 48 | #check-row |
| 可折叠详情 `.details` | 收起 / 展开（箭头翻转） | 摘要行高 48；内容是 xs 信息表 | #check-row |
| 顶栏 `.topbar` | 主界面（标题 + 副标题 + 图标按钮）/ `--sub`（返回 + 标题） | 不吸顶（随页面滚动） | #topbar |
| 空状态 `.empty` | — | 1 dp 虚线框 + 40 图标 + 标题 + 一句指引 | #check-row |
| 分组 `.group` / 图例 `.legend` / 脚注 `.footnote` / 日志 `.log` | — | 脚注只写事实句 | #check-row、#stages |
| 页面骨架类 `.device` `.sysbar` `.content`（`--stack`：一组同级卡片，间距 12，末尾脚注再空 4）`.underlay`（弹层 / 对话框页背后的原页面 iframe） | — | 只管排版，没有视觉值；页面稿里不写 `<style>`，全部样式出自 tokens.css + components.css | 各页 |

## 6 页面骨架

所有页面：顶部 24 dp 状态栏、底部 24 dp 手势条，画成与页面同色的空占位（`.sysbar`，不画时间电量）。内容宽 = 屏宽 − 32；稿按 390 dp 画，设备按实际 dp 宽度自适应（Pixel 7 为 412），内容只拉宽不放大。不用吸顶。
- 主界面 home：顶栏（不吸顶）→ 本机卡（仅「我的系统」为空时；有系统或下载中时收成顶栏副标题「Pixel 7 · 可用存储 …」，与交互稿一致）→「我的系统」→「可下载的官方镜像」（图例 + 列表卡 + 更早版本折叠行）→ 参与适配入口卡 → 归属脚注。整页一个 ScrollView。
- 弹层页（license-sheet、contribute--confirm）：背后是原页面 + 遮罩，弹层贴底，底部内边距含手势条。
- 对话框页（unverified-warning、run-error、删除确认）：居中，左右 24。
- 子页（system-detail、contribute）：`.topbar--sub` + 内容，结构同主界面；system-detail 是一组同级卡片（`.content--stack`）。
- 开机页（boot-progress）：`.boot` 一屏不滚，内容在上、按钮行与脚注贴底；卡住时叠对话框。
- 客户机面板（guest-panel）：客户机画面全屏（稿里用 `.guest` 示意），右上 `.panel-btn`，展开的面板贴在按钮下方，背后遮罩。

状态切换与截图：页面稿用查询参数切状态，默认态不带参数（页面里的小脚本按 `data-when` 显示对应元素，不含视觉值）。各页的参数：
`home.html?state=empty|installed|downloading|running|dark`（默认 = empty；dark = installed 的深色，脚本在 `<html>` 上设 `data-theme="dark"`）；`license-sheet.html?state=declined`；`system-detail.html?state=untested|delete-confirm`；`boot-progress.html?state=log|stalled`；`run-error.html?state=details|verified`；`contribute.html?state=confirm`；unverified-warning、guest-panel 只有默认态。
基准图截首屏（390×844 @2x，`--mobile`）；长页面另截整页放 `screens/full/`（不与状态图同目录，免得被当成状态）。实现截图按同样尺寸截。命令在 `docs/design/` 下跑，`shot.sh` = `~/.claude/skills/project-plan/scripts/shot.sh`，表里「…」= 同名输出路径。共 21 张状态图 + 8 张整页图 + 组件页 1 张。

| 截图 | shot.sh 的参数 |
|---|---|
| components.png | `components.html components.png --size 1440x14420` |
| screens/home.png | `screens/home.html … --mobile` |
| screens/home--installed.png / --downloading / --running / --dark | `"screens/home.html?state=<状态>" … --mobile` |
| screens/license-sheet.png | `screens/license-sheet.html … --mobile` |
| screens/license-sheet--declined.png | `"screens/license-sheet.html?state=declined" … --mobile` |
| screens/license-sheet--import.png | `"screens/license-sheet.html?state=import" … --mobile` |
| screens/system-detail.png | `screens/system-detail.html … --mobile` |
| screens/system-detail--untested.png / --delete-confirm | `"screens/system-detail.html?state=<状态>" … --mobile` |
| screens/unverified-warning.png | `screens/unverified-warning.html … --mobile` |
| screens/boot-progress.png | `screens/boot-progress.html … --mobile` |
| screens/boot-progress--log.png / --stalled | `"screens/boot-progress.html?state=<状态>" … --mobile` |
| screens/run-error.png | `screens/run-error.html … --mobile` |
| screens/run-error--details.png / --verified | `"screens/run-error.html?state=<状态>" … --mobile` |
| screens/contribute.png | `screens/contribute.html … --mobile` |
| screens/contribute--confirm.png | `"screens/contribute.html?state=confirm" … --mobile` |
| screens/guest-panel.png | `screens/guest-panel.html … --mobile` |
| screens/full/home.png（整页） | `screens/home.html screens/full/home.png --size 390x1426 --scale 2` |
| screens/full/home--installed.png / --dark（整页） | `"screens/home.html?state=<状态>" screens/full/home--<状态>.png --size 390x1472 --scale 2` |
| screens/full/home--running.png（整页） | `"screens/home.html?state=running" screens/full/home--running.png --size 390x1532 --scale 2` |
| screens/full/home--downloading.png（整页） | `"screens/home.html?state=downloading" screens/full/home--downloading.png --size 390x1477 --scale 2` |
| screens/full/contribute.png（整页） | `screens/contribute.html screens/full/contribute.png --size 390x1000 --scale 2` |
| screens/full/system-detail.png（整页） | `screens/system-detail.html screens/full/system-detail.png --size 390x900 --scale 2` |
| screens/full/system-detail--untested.png（整页） | `"screens/system-detail.html?state=untested" screens/full/system-detail--untested.png --size 390x900 --scale 2` |
| index.png（总览页） | `index.html index.png --size 1440x<页高>`（只供浏览，不是基准） |

## 7 平台映射

实现是 Java + 平台 View（无 AndroidX、无 Material Components、无布局 XML），稿的 1 CSS px = 1 dp、字号 px = sp。命名规则写死，照 token 名机械推，不另起名字：

| tokens.css | Android |
|---|---|
| `--color-<名>` | `res/values/colors.xml` 与 `res/values-night/colors.xml` 的 `<color name="color_<名，连字符换下划线>">`（`--color-text-muted` → `color_text_muted`）；rgba 写成 `#AARRGGBB`（scrim 浅 `#8F101218`、深 `#A3000000`）。深浅由系统按 `values-night` 切，主题保持 `Theme.DeviceDefault.DayNight` |
| `--space-N`、`--size-*`、`--radius-*`、`--stroke-*` | **Java 常量类 `Tokens`（不用 dimens.xml）**，单位 dp：`--space-4` → `Tokens.SPACE_4 = 16`，`--size-touch` → `Tokens.SIZE_TOUCH = 48`，`--radius-lg` → `Tokens.RADIUS_LG = 16`，`--radius-full` → 用高度一半；用时 `Ui.dp(ctx, Tokens.X)` |
| `--font-size-*` / `--line-height-*` | `Tokens.FONT_SIZE_MD = 16`（sp，`setTextSize(COMPLEX_UNIT_SP, …)`）、`Tokens.LINE_HEIGHT_MD = 24`（`setLineHeight`，按 sp 换算像素） |
| `--font-weight-*` | 400 = `Typeface.DEFAULT`；500 = `Typeface.create("sans-serif-medium", NORMAL)`；700 = `Typeface.DEFAULT_BOLD` |
| `--shadow-1` | `setElevation(dp 8)`，只给弹层 / 对话框的根 View |
| `--duration-*` | `Tokens.DURATION_FAST = 120`、`DURATION_BASE = 220`（ms） |

构件做法：圆角底 / 描边一律 `GradientDrawable`（`setCornerRadius`、`setStroke(dp 1, color_border)`；虚线描边 `setStroke(w, c, dashW, gap)`）；按下态用 `StateListDrawable`（`state_pressed` → 表里的按下色），不用涟漪以外的动画；紧凑按钮 `setMinHeight(48dp)` + 背景 `InsetDrawable(pill, 0, 6dp, 0, 6dp)`；进度条用平台 `ProgressBar`（`android.R.attr.progressBarStyleHorizontal`），`setProgressTintList(color_accent)`、`setProgressBackgroundTintList(color_accent_container)`，高 8 dp；复选框用平台 `CheckBox`，`setButtonTintList(color_accent)`；开关用平台 `android.widget.Switch`（不是 AndroidX SwitchCompat / Material），`setThumbTintList`（关 `color_text_muted`、开 `color_text_on_accent`）、`setTrackTintList`（关 `color_surface_muted`、开 `color_accent`），放在行尾，整行 `setOnClickListener` → `toggle()`；平台 Switch 的轨道与圆尺寸以设备为准，稿里的 52×32 只定颜色与位置；卡住的开机段把圆的描边色与说明字色换成 `color_wip`；折叠详情是一个可点行 + `setVisibility` 切换的内容；底部弹层 = Activity 换对话框主题贴底（01-方案 已定）或 `Dialog` + `Window.setGravity(BOTTOM)`。
系统栏：targetSdk 35 边到边，`fitsSystemWindows` 让出状态栏与手势条（稿里的 24 dp 占位即此）；返回手势走系统，弹层按返回 = 取消。图标：稿里的内联 SVG 原样转成 `res/drawable/*.xml` 矢量图（描边 1.8，`strokeColor` 引 colors）。

组件对照（稿的类名 ↔ Ui.java 构建函数 ↔ 测试用 View id；函数是新增的，名字照写；id 标「现有」的已在 `res/values/ids.xml`，其余新增；重复出现的行用同一 id，再用 `setTag(镜像 id)` 区分）：

| 稿的类 | Ui.java | R.id |
|---|---|---|
| `.topbar` / `--sub` | `Ui.topBar(activity, title, subtitle)` / `Ui.subTopBar(activity, title, onBack)` | `home_topbar`；图标按钮 `home_contribute`、`home_settings` |
| `.icon-btn` | `Ui.iconButton(parent, drawableRes, contentDescription, click)` | 按用处，如 `system_card_more` |
| `.card` / `--flush` / `--tinted` | `Ui.card(parent)` / `Ui.flushCard(parent)` / `Ui.tintedCard(parent, click)` | `home_device_card`、`system_card`、`image_list`、`home_contribute_card` |
| `.card__head`（方块 + 标题 + 标签 + 状态行） | `Ui.cardHead(card, tile, title, tier, status)` | — |
| `.btn--primary/--secondary/--danger/--text/--text-danger/--tonal/--danger-tonal` | `Ui.button(parent, Ui.BTN_PRIMARY …, label, click)` | `image_boot`（现有，启动 / 试着启动）、`system_resume`（回到系统）、`image_pause`、`image_cancel`（现有）、`consent_agree`、`consent_disagree`、`declined_back`、`declined_exit`（现有） |
| `.btn--compact` | `Ui.compactButton(parent, kind, label, click)` | `image_download`（现有）、`image_import`（现有） |
| `.tag` | `Ui.tag(parent, tier, label)`（tier = VERIFIED / WIP / UNTESTED） | — |
| `.tile` | `Ui.tile(parent, tier, shortName, size)`（SM / MD / LG） | — |
| `.progress` + `.progress-block` | `Ui.progress(parent)` / `Ui.progressBlock(parent)` | `download_progress` |
| `.steps3` | `Ui.steps3(parent, labels)`，`setStep(i)` | `download_steps` |
| `.stages` | `Ui.bootStages(parent, labels, notes)`，`setStage(i)` | `boot_stages`（boot-progress 用） |
| `.list-row`（镜像行 / --plain / --danger / --action） | `Ui.listRow(list, lead, title, tag, summary, trail, click)`（现有 `Ui.row` 保留给旧页面） | `image_row`（tag = 镜像 id）、`image_older` |
| `.list-note` | `Ui.listNote(list, text)` | — |
| `.info-table` / `--inset` / `--lined` | `Ui.infoTable(parent, inset)`，`addRow(dt, dd)` | `license_facts` |
| `.metrics` | `Ui.metrics(parent, labels, values)` | — |
| `.sheet` + `.scrim` | `Ui.sheet(activity)` | `license_sheet`、`license_declined` |
| `.dialog` | `Ui.dialog(activity, iconTier, title)` | 按页面定（unverified-warning、run-error） |
| `.check-row` | `Ui.checkRow(parent, label)` | `unverified_mute` |
| `.switch`（行尾开关） | `Ui.switchRow(list, lead, title, summary, checked, onChange)`（`listRow` + 平台 `Switch`） | `detail_keep_zip`（整行；`Switch` 本身用 `setTag("switch")` 取） |
| `.callout` | `Ui.callout(parent, title, body)`（`GradientDrawable` 底 `color_accent_container`、圆角 `RADIUS_LG`） | `run_error_invite` |
| `.link--more` | `Ui.moreLink(parent, label, click)`（`TextView` + 右侧 20 dp 箭头，`minHeight` 48） | `detail_status_link` |
| `.dialog__actions--stack` / `--split` | `Ui.dialog` 的 `stackActions(primary, secondary, leftText, rightText)`：竖排通栏按钮 + 最底一行两端对齐的文字按钮；只两个时传 null | 按页面：`boot_keep_waiting`、`boot_stop_and_explain`；`run_error_contribute` / `run_error_report`、`run_error_export`、`run_error_retry`、`run_error_home` |
| `.dialog__head` / `.dialog__text` | `Ui.dialog(activity, iconTier, title)` 的 `setHeadTag(tier, label)` / 正文区 | — |
| `.stage.is-stalled` | `Ui.bootStages(...)` 的 `setStalled(i, note)` | `boot_stages` |
| `.log--boot` | `Ui.bootLog(parent, lines = 8)`（等宽 `TextView`，固定 8 行高） | `boot_log`、开关按钮 `boot_log_toggle` |
| `.panel-btn` | `Ui.panelButton(activity, click)`（48 圆，`color_surface` 底 + 1 dp `color_border`，浮在客户机 SurfaceView 之上） | `guest_panel_toggle` |
| `.dialog--panel`（+ `.panel-wrap`） | `Ui.guestPanel(activity)`（`Dialog`，`Window.setGravity(TOP \| FILL_HORIZONTAL)`，y = 状态栏 + 12 + 48 + 8，左右 12，内边距 20） | `guest_panel` |
| `.btn--lg`（只配 tonal） | `Ui.button(parent, Ui.BTN_TONAL / BTN_DANGER_TONAL, label, click)` + `setMinHeight(Tokens.SIZE_CONTROL_LG)` | `guest_home`、`guest_shutdown` |
| `.tools` / `.tool` | `Ui.toolRow(parent)`，`addTool(iconRes, label, click)`（四等分，图标圆 40 `color_surface_muted`） | `guest_tool_install`、`guest_tool_import`、`guest_tool_clipboard`、`guest_tool_settings` |
| `.footnote--icon` | `Ui.footnote(parent, text, iconRes)` | — |
| `.sheet__subhead` / `.sheet__alt` | `Ui.sheet` 的 `addSubhead(title, meta)` / `addAltAction(text, btnLabel, click)` | `image_import`（现有，在 `.sheet__alt` 里） |
| `.guest` | 不实现（客户机画面） | — |
| `.details` | `Ui.details(parent, summary)` | 按页面定 |
| `.empty` | `Ui.emptyState(parent, iconRes, title, body)` | `home_systems_empty` |
| `.scroll-box`（许可全文） | `Ui.scrollBox(parent, text)`（`ScrollView` + `TextView`，嵌在弹层里） | `license_text`（现有） |
| `.footnote` / `.group__head` / `.legend` | `Ui.footnote(parent, text)` / `Ui.groupHead(parent, title, meta)` / `Ui.legend(parent)` | `home_attribution` |

各页 R.id 全表（稿里 `data-rid`；同 id 多处出现的用 `setTag` 区分；现有 id 见 `res/values/ids.xml`，其余新增）：

| 页面 | R.id |
|---|---|
| home | `home_topbar` `home_contribute` `home_settings` `home_device_card` `home_systems_empty` `system_card` `system_card_more` `image_boot` `system_resume` `download_steps` `download_progress` `image_pause` `image_cancel` `image_list` `image_row` `image_download` `image_older` `home_contribute_card` `home_attribution` |
| license-sheet | `license_sheet` `license_facts` `license_text` `consent_disagree` `consent_agree` `image_import` `license_declined` `declined_home` `declined_back` |
| system-detail | `detail_topbar` `detail_status` `detail_status_link` `detail_facts` `detail_manage` `detail_reset` `detail_export` `detail_keep_zip` `detail_delete` `detail_note` `detail_delete_dialog` `detail_delete_cancel` `detail_delete_confirm` |
| unverified-warning | `unverified_dialog` `unverified_mute` `unverified_cancel` `unverified_boot` |
| boot-progress | `boot_stages` `boot_log` `boot_log_toggle` `boot_cancel` `boot_stalled` `boot_keep_waiting` `boot_stop_and_explain` |
| run-error | `run_error_dialog` `run_error_details` `run_error_invite` `run_error_contribute` `run_error_report` `run_error_export` `run_error_retry` `run_error_home` |
| contribute | `contribute_versions` `contribute_board` `contribute_ways` `contribute_report` `contribute_claim` `contribute_discuss` `contribute_privacy` `issue_confirm` `issue_fields` `issue_cancel` `issue_open` |
| guest-panel | `guest_panel_toggle` `guest_panel` `guest_home` `guest_shutdown` `guest_tool_install` `guest_tool_import` `guest_tool_clipboard` `guest_tool_settings` |

token 漂移检查（定样卡放进验收）：从 `tokens.css` 抽出 `--color-*`（`--color-guest-*` 除外，见 §2）的浅 / 深两组值与 `colors.xml` / `values-night/colors.xml` 逐条比对，`--space-*`、`--size-*`、`--radius-*`、`--font-size-*` 与 `Tokens.java` 比对，有差异即失败。

## 8 禁用项

- 不在页面代码里写裸颜色、裸字号、裸间距；只用 colors.xml / Tokens 与 Ui 构建函数。
- 不用渐变、插画、emoji、左侧色条卡片、大面积品牌色背景；卡片不投影、不叠阴影。
- 不画假状态栏内容；不吸顶。
- 不做实心红按钮；危险操作不比「取消」更显眼。
- 状态不只用颜色表达；适配状态只用三档 token，不拿操作蓝表示「已验证」。
- 文案：不写「安全沙箱」「隔离」「多开」「绕风控」；镜像许可只写事实句。

## 9 待统一（现状提取时才有）

无。
