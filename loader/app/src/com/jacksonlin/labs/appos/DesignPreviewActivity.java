package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.app.UiModeManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import java.util.Locale;

/**
 * M10-01: debug builds only (a release build finishes at once, and build.sh --release drops it
 * from the Manifest). The design system's component preview, docs/design/components.html laid
 * out one section after another, and the debug way straight into any new page and state:
 *
 * <pre>
 * adb shell am start -n com.jacksonlin.labs.appos/.DesignPreviewActivity \
 *     [--es section button] [--es theme light|dark|system] [--es dump app] [--es page home --es state installed]
 * </pre>
 *
 * {@code theme} sets this App's own night mode (UiModeManager.setApplicationNightMode; the
 * system's setting is untouched; {@code system} goes back to following it). {@code dump} writes
 * the view tree once it is laid out (UiTreeDump, files/design/&lt;name&gt;.json). {@code page}
 * forwards to that page's debug entry with {@code state} (added with each page's card).
 */
public final class DesignPreviewActivity extends Activity {
    static final String EXTRA_SECTION = "section";
    static final String EXTRA_THEME = "theme";
    static final String EXTRA_DUMP = "dump";
    static final String EXTRA_PAGE = "page";
    static final String EXTRA_STATE = "state";

    private static final String[] SECTIONS = {"color", "type", "space", "topbar", "button", "tag", "card",
        "progress", "stages", "list-row", "info-table", "sheet", "check-row", "switch", "guest"};

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (Flavor.RELEASE) {
            finish();
            return;
        }
        Intent intent = getIntent();
        applyTheme(this, intent.getStringExtra(EXTRA_THEME));
        String page = intent.getStringExtra(EXTRA_PAGE);
        if (page != null && !page.equals("components")) {
            Class<? extends Activity> target = pageActivity(page);
            if (target != null) {
                Intent forward = new Intent(this, target);
                forward.putExtras(intent);
                if ("unverified-warning".equals(page)) {
                    forward.putExtra(EXTRA_STATE, "unverified-warning");
                } else if ("run-error".equals(page)) {
                    String st = intent.getStringExtra(EXTRA_STATE);
                    String mapped = "details".equals(st) ? "run-error-details"
                            : "verified".equals(st) ? "run-error-verified" : "run-error";
                    forward.putExtra(EXTRA_STATE, mapped);
                } else if ("contribute".equals(page) && intent.getStringExtra(EXTRA_STATE) == null) {
                    forward.putExtra(EXTRA_STATE, "default");
                }
                Intent underlay = underlayActivity(page);
                if (underlay != null) {
                    startActivities(new Intent[] {underlay, forward});
                } else {
                    startActivity(forward);
                }
            }
            finish();
            return;
        }
        LinearLayout content = Ui.screen(this);
        String only = intent.getStringExtra(EXTRA_SECTION);
        for (String id : SECTIONS) {
            if (only == null || only.equals(id)) section(content, id);
        }
        final String dump = intent.getStringExtra(EXTRA_DUMP);
        if (dump != null) {
            final View root = getWindow().getDecorView();
            root.postDelayed(new Runnable() {
                @Override
                public void run() {
                    UiTreeDump.dump(DesignPreviewActivity.this, dump, root);
                }
            }, Tokens.DURATION_BASE * 4);
        }
    }

    /** The new pages' debug entries; each page card adds its own. */
    static Class<? extends Activity> pageActivity(String page) {
        if ("home".equals(page)) return HomeActivity.class;
        if ("license-sheet".equals(page)) return ConsentActivity.class;
        if ("system-detail".equals(page)) return SystemDetailActivity.class;
        if ("unverified-warning".equals(page) || "run-error".equals(page)) return HomeActivity.class;
        if ("boot-progress".equals(page) || "guest-panel".equals(page)) return Main.class;
        if ("contribute".equals(page)) return ContributeActivity.class;
        return null;
    }

    /** Optional underlay page for translucent sheet/dialog previews. */
    private Intent underlayActivity(String page) {
        if ("license-sheet".equals(page)) {
            return new Intent(this, HomeActivity.class).putExtra(EXTRA_STATE, "empty");
        }
        return null;
    }

    /** light / dark / system: this App's night mode only, not the system setting. */
    static void applyTheme(Context context, String theme) {
        if (Flavor.RELEASE || theme == null) return;
        UiModeManager modes = context.getSystemService(UiModeManager.class);
        int mode = theme.equals("dark") ? UiModeManager.MODE_NIGHT_YES
                : theme.equals("light") ? UiModeManager.MODE_NIGHT_NO : UiModeManager.MODE_NIGHT_AUTO;
        modes.setApplicationNightMode(mode);
    }

    private static final View.OnClickListener NONE = new View.OnClickListener() {
        @Override
        public void onClick(View v) {
        }
    };

    /** Titles and lead paragraphs as components.html has them. */
    private static final String[][] HEADS = {
        {"color", "颜色", "按角色命名；状态色与操作蓝、危险色分开。值由脚本从当前栏读出。"},
        {"type", "字号阶梯（5 级）", "字重只用 400 / 500 / 700。"},
        {"space", "间距 · 圆角 · 阴影", null},
        {"topbar", "顶栏 .topbar · 图标按钮 .icon-btn", "主界面：标题 + 副标题 + 两个图标按钮；子页：返回 + 标题。图标按钮 48×48，图标 24，描边 1.8。"},
        {"button", "胶囊按钮 .btn", "高 48、全圆角、md 16/500。一屏只有一个 .btn--primary。并排两个用 .btn-row（等宽）。紧凑按钮只用于列表行尾：可视 36、点击区 48。危险操作用 .btn--danger（描边）或 .btn--text-danger，不做实心红。"},
        {"tag", "状态标签 .tag（三档）· 版本方块 .tile", "标签文字本身就是状态，颜色只是辅助（色弱也能读）。方块按同一档着色；sm 40（列表）、md 48（卡片）、lg 72（开机页）。"},
        {"card", "卡片 .card", "只用 1 dp 描边，不投影；圆角 16，内边距 16，内部各块间距 16。入口卡用 .card--tinted（操作色浅底、无描边色差）。系统卡 = .card__head + 内容 + 一个按钮。"},
        {"progress", "进度条 .progress · 三段步骤条 .steps3", "进度条高 8、全圆角，轨道 accent-container；暂停时条变灰，完成变绿。步骤条：已完成 = 操作色条 + 勾；当前 = 操作色条 + 粗体；未到 = 描边色条 + 灰字。"},
        {"stages", "四段开机步骤 .stages", "完成 = 实心操作色圆 + 勾；当前 = 操作色圈 + 中心点 + 粗体；卡住（.is-stalled）= 琥珀圈 + 琥珀中心点 + 琥珀说明；未到 = 灰圈 + 灰字。每行高 ≥ 48。日志 .log--boot 固定 8 行高。"},
        {"list-row", "列表行 .list-row", "标题 md/500 + 摘要 xs 灰 + 行尾操作；行高 ≥ 64（带方块）或 ≥ 48（动作行）；行间 1 dp 分隔线，放在 .card--flush 里。"},
        {"info-table", "信息行表 .info-table · 指标三格 .metrics", "dt 列宽 96（英文也放得下），dt 灰、dd 正文色；--inset 用在弹层与折叠详情里，--lined 用在卡片里。指标三格等分，名 xs 灰、值 sm/500。"},
        {"sheet", "底部弹层 .sheet · 对话框 .dialog · 遮罩 .scrim", "弹层：顶部圆角 28、把手 32×4、内边距 20、一级阴影，底部让出手势条 24。对话框：圆角 28、内边距 24、左右距屏 24（上下让出系统栏再留 16）、按钮右对齐（主按钮在最右）；两个同级操作文案长时用 --stack 上下叠放；四个操作 = 主（通栏）→ 次（通栏）→ 两个文字按钮左右两端（--split）。"},
        {"check-row", "复选行 .check-row · 可折叠详情 .details · 空状态 .empty", "复选行整行可点、高 48，实现用平台 CheckBox 按 accent 着色。详情折叠：摘要行高 48，展开后内嵌 xs 信息表。空状态：1 dp 虚线框、图标 40、标题 md/500、说明 sm 灰。"},
        {"switch", "开关 .switch", "只用在列表行尾（system-detail「保留下载文件」），整行可点；实现是平台 Switch 按 token 着色。轨道 52×32、描边 2；关 = 浅底灰圈灰圆 16，开 = 操作色底、24 圆。状态靠圆的位置和大小区分，不只靠颜色。"},
        {"guest", "客户机面板 .panel-btn · .dialog--panel · .tools · 客户机占位 .guest", "面板按钮 48 圆、白底描边，浮在客户机画面右上（距状态栏 12、右 12）；展开的面板是对话框外观（内边距 20）贴在按钮下方 8。两个 56 高 tonal 大按钮 + 一句说明 + 四格工具行（图标圆 40 + xs 名字）。.guest 只是稿里的示意背景（--color-guest-*），实现里是客户机自己的画面。"},
    };

    private void section(LinearLayout content, String id) {
        for (String[] h : HEADS) {
            if (!h[0].equals(id)) continue;
            LinearLayout panel = head(content, h[1], h[2]);
            switch (id) {
                case "color": colors(panel); break;
                case "type": type(panel); break;
                case "space": space(panel); break;
                case "topbar": topbar(panel); break;
                case "button": buttons(panel); break;
                case "tag": tags(panel); break;
                case "card": cards(panel); break;
                case "progress": progress(panel); break;
                case "stages": stages(panel); break;
                case "list-row": rows(panel); break;
                case "info-table": tables(panel); break;
                case "sheet": overlays(panel); break;
                case "check-row": checks(panel); break;
                case "switch": switches(panel); break;
                case "guest": guest(panel); break;
                default: break;
            }
        }
    }

    /** .ds: h2 (lg/700) + lead (sm muted, 4 below), then the panel 12 below: specs 24 apart. */
    private LinearLayout head(LinearLayout content, String title, String lead) {
        LinearLayout box = Ui.vbox(this, Tokens.SPACE_3);
        Ui.testTag(box, "ds");
        LinearLayout titles = Ui.vbox(this, Tokens.SPACE_1);
        Ui.label(titles, title, Ui.LG, Ui.W700, R.color.color_text);
        if (lead != null) Ui.label(titles, lead, Ui.SM, Ui.W400, R.color.color_text_muted);
        box.addView(titles, Ui.wide());
        LinearLayout panel = Ui.vbox(this, Tokens.SPACE_6);
        box.addView(panel, Ui.wide());
        content.addView(box, Ui.wide());
        return panel;
    }

    /** .spec: a column with 8 between its parts. */
    private LinearLayout spec(LinearLayout panel) {
        LinearLayout spec = Ui.vbox(this, Tokens.SPACE_2);
        panel.addView(spec, Ui.wide());
        return spec;
    }

    /** .row: wraps, 12 apart, centred vertically. */
    private Ui.Flow row(LinearLayout parent) {
        Ui.Flow row = new Ui.Flow(this, Tokens.SPACE_3, Tokens.SPACE_3);
        parent.addView(row, Ui.wide());
        return row;
    }

    private void cap(ViewGroup parent, String text) {
        Ui.label(parent, text, Ui.XS, Ui.W400, R.color.color_text_muted).mono();
    }

    // ---------- sections (each mirrors its .ds__panel in components.html) ----------

    private static final String[] COLOR_NAMES = {"bg", "surface", "surface-muted", "border", "border-strong", "text",
        "text-muted", "text-on-accent", "accent", "accent-strong", "accent-container", "verified",
        "verified-container", "wip", "wip-container", "untested", "untested-container", "danger",
        "danger-container", "scrim", "code-bg", "code-text"};

    private void colors(LinearLayout panel) {
        Ui.Flow grid = new Ui.Flow(this, Tokens.SPACE_6, Tokens.SPACE_6);
        for (String name : COLOR_NAMES) {
            int res = getResources().getIdentifier("color_" + name.replace('-', '_'), "color", getPackageName());
            LinearLayout cell = Ui.vbox(this, Tokens.SPACE_1);
            View chip = new View(this);
            chip.setBackground(Ui.shape(this, res, R.color.color_border, Tokens.RADIUS_SM));
            cell.addView(chip, new LinearLayout.LayoutParams(Ui.dp(this, SWATCH_WIDTH), Ui.dp(this, Tokens.SIZE_TOUCH)));
            Ui.label(cell, "--color-" + name, Ui.XS, Ui.W400, R.color.color_text).mono();
            int argb = getColor(res);
            String hex = (argb >>> 24) == 0xFF ? String.format(Locale.ROOT, "#%06X", argb & 0xFFFFFF)
                    : String.format(Locale.ROOT, "#%08X", argb);
            Ui.label(cell, hex, Ui.XS, Ui.W400,
                    R.color.color_text_muted).mono();
            grid.addView(cell);
        }
        panel.addView(grid, Ui.wide());
    }

    private void type(LinearLayout panel) {
        LinearLayout box = spec(panel);
        Ui.label(box, "xl 24/32 · AppOS 顶栏标题、开机页标题、下载百分比", Ui.XL, Ui.W700, R.color.color_text);
        Ui.label(box, "lg 20/28 · 弹层 / 对话框标题", Ui.LG, Ui.W700, R.color.color_text);
        Ui.label(box, "lg 20/28 · 卡片标题、子页顶栏标题", Ui.LG, Ui.W500, R.color.color_text);
        Ui.label(box, "md 16/24 · 分组标题", Ui.MD, Ui.W700, R.color.color_text);
        Ui.label(box, "md 16/24 · 列表行标题、按钮", Ui.MD, Ui.W500, R.color.color_text);
        Ui.label(box, "sm 14/22 · 正文、说明、信息表、紧凑按钮", Ui.SM, Ui.W400, R.color.color_text);
        Ui.label(box, "xs 12/18 · 状态行、摘要、标签、指标名、脚注", Ui.XS, Ui.W400, R.color.color_text_muted);
        Ui.label(box, "mono 12/18 · sha256、日志", Ui.XS, Ui.W400, R.color.color_text).mono();
        Ui.label(box, "tnum 0123456789 · 1111111111", Ui.SM, Ui.W500, R.color.color_text).num();
    }

    private void space(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "--space-1 … --space-8（4 / 8 / 12 / 16 / 20 / 24 / 32）");
        for (int s : new int[] {Tokens.SPACE_1, Tokens.SPACE_2, Tokens.SPACE_3, Tokens.SPACE_4, Tokens.SPACE_5,
            Tokens.SPACE_6, Tokens.SPACE_8}) {
            View bar = new View(this);
            bar.setBackgroundColor(getColor(R.color.color_accent));
            box.addView(bar, new LinearLayout.LayoutParams(Ui.dp(this, s), Ui.dp(this, Tokens.SPACE_4)));
        }
        cap(box, "--radius-sm 8 · md 12 · lg 16 · xl 28 · full");
        Ui.Flow radii = new Ui.Flow(this, Tokens.SPACE_3, Tokens.SPACE_3);
        for (int r : new int[] {Tokens.RADIUS_SM, Tokens.RADIUS_MD, Tokens.RADIUS_LG, Tokens.RADIUS_XL,
            Tokens.SIZE_TILE_LG / 2}) {
            View demo = new View(this);
            demo.setBackground(Ui.shape(this, R.color.color_surface, R.color.color_border_strong, r));
            radii.addView(demo, new LinearLayout.LayoutParams(Ui.dp(this, Tokens.SIZE_TILE_LG), Ui.dp(this, Tokens.SIZE_TILE_LG)));
        }
        box.addView(radii, Ui.wide());
        cap(box, "--shadow-1（只给底部弹层、对话框）");
        View shadow = new View(this);
        shadow.setBackground(Ui.shape(this, R.color.color_surface, R.color.color_surface, Tokens.RADIUS_LG));
        shadow.setElevation(Ui.dp(this, Tokens.SHADOW_1_ELEVATION));
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(Ui.dp(this, Tokens.SIZE_TILE_LG), Ui.dp(this, Tokens.SIZE_TILE_LG));
        sp.setMargins(Ui.dp(this, Tokens.SPACE_3), Ui.dp(this, Tokens.SPACE_1), 0, Ui.dp(this, Tokens.SPACE_4));
        box.addView(shadow, sp);
    }

    private void topbar(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, ".topbar（主界面）");
        LinearLayout holder = Ui.vbox(this, 0);
        box.addView(holder, Ui.wide());
        LinearLayout bar = Ui.topBar(holder, "AppOS", "Pixel 7 · 可用存储 36.4 GB");
        Ui.iconButton(bar, R.drawable.ic_users, "参与适配", NONE);
        Ui.iconButton(bar, R.drawable.ic_settings, "设置", NONE);
        cap(box, ".topbar--sub（子页）");
        LinearLayout sub = Ui.vbox(this, 0);
        box.addView(sub, Ui.wide());
        Ui.subTopBar(sub, "Android 14", NONE, "返回");
        LinearLayout icons = spec(panel);
        cap(icons, ".icon-btn 默认 / .is-pressed / :disabled");
        Ui.Flow row = row(icons);
        Ui.iconButton(row, R.drawable.ic_more_vert, "更多", NONE);
        Ui.iconButton(row, R.drawable.ic_more_vert, "更多", NONE).setPressed(true);
        Ui.setEnabled(Ui.iconButton(row, R.drawable.ic_more_vert, "更多", NONE), false);
    }

    /** Default, pressed, disabled of one kind, then its caption. */
    private Ui.Flow states(LinearLayout spec, int kind, String text, String caption) {
        Ui.Flow row = row(spec);
        Ui.button(row, kind, text, NONE);
        Ui.button(row, kind, text, NONE).setPressed(true);
        Ui.setEnabled(Ui.button(row, kind, text, NONE), false);
        if (caption != null) cap(row, caption);
        return row;
    }

    private void buttons(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "默认 / .is-pressed / :disabled");
        states(box, Ui.BTN_PRIMARY, "启动", ".btn--primary");
        states(box, Ui.BTN_SECONDARY, "试着启动", ".btn--secondary");
        states(box, Ui.BTN_DANGER, "取消", ".btn--danger");
        Ui.Flow text = states(box, Ui.BTN_TEXT, "重试", null);
        Ui.button(text, Ui.BTN_TEXT_DANGER, "删除", NONE);
        cap(text, ".btn--text / --text-danger");
        Ui.Flow tonal = row(box);
        Ui.button(tonal, Ui.BTN_TONAL, "回到主界面", NONE);
        Ui.button(tonal, Ui.BTN_DANGER_TONAL, "关机", NONE);
        cap(tonal, ".btn--tonal / --danger-tonal（仅客户机面板）");
        Ui.Flow lg = row(box);
        Ui.large(Ui.button(lg, Ui.BTN_TONAL, "回到主界面", NONE), Ui.BTN_TONAL);
        Ui.large(Ui.button(lg, Ui.BTN_TONAL, "回到主界面", NONE), Ui.BTN_TONAL).setPressed(true);
        Ui.setEnabled(Ui.large(Ui.button(lg, Ui.BTN_TONAL, "回到主界面", NONE), Ui.BTN_TONAL), false);
        Ui.large(Ui.button(lg, Ui.BTN_DANGER_TONAL, "关机", NONE), Ui.BTN_DANGER_TONAL);
        Ui.large(Ui.button(lg, Ui.BTN_DANGER_TONAL, "关机", NONE), Ui.BTN_DANGER_TONAL).setPressed(true);
        cap(lg, ".btn--lg（56 高，只配 tonal）默认 / .is-pressed / :disabled");
        Ui.Flow compact = row(box);
        Ui.compactButton(compact, Ui.BTN_PRIMARY, "下载", NONE);
        Ui.compactButton(compact, Ui.BTN_SECONDARY, "下载", NONE);
        Ui.compactButton(compact, Ui.BTN_SECONDARY, "下载", NONE).setPressed(true);
        Ui.setEnabled(Ui.compactButton(compact, Ui.BTN_SECONDARY, "下载", NONE), false);
        cap(compact, ".btn--compact（36 可视 / 48 点击）");
        LinearLayout wide = spec(panel);
        cap(wide, ".btn--block · .btn-row");
        Ui.block(Ui.withIcon(Ui.button(wide, Ui.BTN_PRIMARY, "启动", NONE), R.drawable.ic_play));
        LinearLayout pair = Ui.buttonRow(wide);
        Ui.withIcon(Ui.rowButton(pair, Ui.BTN_SECONDARY, "暂停", NONE), R.drawable.ic_pause);
        Ui.rowButton(pair, Ui.BTN_DANGER, "取消", NONE);
        cap(wide, ".btn-row + .btn--tonal.btn--lg（客户机面板）");
        LinearLayout guest = Ui.buttonRow(wide);
        Ui.large(Ui.withIcon(Ui.rowButton(guest, Ui.BTN_TONAL, "回到主界面", NONE), R.drawable.ic_home), Ui.BTN_TONAL);
        Ui.large(Ui.withIcon(Ui.rowButton(guest, Ui.BTN_DANGER_TONAL, "关机", NONE), R.drawable.ic_power), Ui.BTN_DANGER_TONAL);
    }

    private void tags(LinearLayout panel) {
        LinearLayout box = spec(panel);
        Ui.Flow short3 = row(box);
        Ui.tag(short3, Ui.VERIFIED, "已验证");
        Ui.tag(short3, Ui.WIP, "适配中");
        Ui.tag(short3, Ui.UNTESTED, "未验证");
        Ui.Flow long3 = row(box);
        Ui.tag(long3, Ui.VERIFIED, "已验证 · 稳定可用");
        Ui.tag(long3, Ui.WIP, "适配中 · 部分可用");
        Ui.tag(long3, Ui.UNTESTED, "未验证 · 可能开不了机");
        Ui.Flow tiles = row(spec(panel));
        String[] names = {"14", "16", "12L", "14", "16", "15", "14", "16", "15"};
        int[] tiers = {Ui.VERIFIED, Ui.WIP, Ui.UNTESTED};
        for (int i = 0; i < names.length; i++) Ui.tile(tiles, tiers[i % 3], names[i], i / 3);
    }

    private void cards(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "系统卡 · 已关机");
        LinearLayout card = Ui.card(box);
        Ui.CardHead h = Ui.cardHead(card, Ui.tile(this, null, Ui.VERIFIED, "14", Ui.TILE_MD), "Android 14",
                Ui.VERIFIED, "已验证", "已关机 · 上次使用 今天 09:12");
        h.addMore("更多", NONE);
        Ui.metrics(card, new String[] {"系统", "数据", "已装应用"}, new String[] {"2.2 GB", "1.4 GB", "6 个"});
        Ui.block(Ui.withIcon(Ui.button(card, Ui.BTN_PRIMARY, "启动", NONE), R.drawable.ic_play));
        cap(box, "系统卡 · 运行中（状态行用操作色 + 圆点）");
        LinearLayout running = Ui.card(box);
        Ui.cardHead(running, Ui.tile(this, null, Ui.VERIFIED, "14", Ui.TILE_MD), "Android 14",
                Ui.VERIFIED, "已验证", "运行中 · 已运行 12 分钟").setRunning(true);

        LinearLayout states = spec(panel);
        cap(states, ".card · .card.is-pressed（整卡可点时）");
        LinearLayout plain = Ui.card(states);
        Ui.label(plain, "默认：surface + 1 dp border", Ui.SM, Ui.W400, R.color.color_text);
        LinearLayout pressed = Ui.card(states);
        Ui.pressableCard(pressed, NONE);
        pressed.setPressed(true);
        Ui.label(pressed, "按下：surface-muted", Ui.SM, Ui.W400, R.color.color_text);
        cap(states, ".card--tinted.card--flush（入口卡）");
        LinearLayout tinted = Ui.tintedCard(states, NONE);
        Ui.ListRow entry = Ui.listRow(tinted, Ui.ROW_IMAGE, Ui.icon(this, R.drawable.ic_github, Tokens.SIZE_ICON,
                R.color.color_accent), "帮更多版本跑起来", -1, null, "AppOS 是开源项目，适配靠社区一起推进", null);
        tintRow(entry);
        LinearLayout tintedPressed = Ui.tintedCard(states, NONE);
        Ui.listRow(tintedPressed, Ui.ROW_IMAGE, null, "按下态（描边变操作色）", -1, null, null, null)
                .view.setBackground(null);
        tintedPressed.setPressed(true);
        cap(states, ".callout（入口卡的卡内版：对话框 / 卡片里的「参与适配」邀请）");
        Ui.callout(states, "一起把 Android 15 跑起来？",
                "AppOS 是开源项目，新版本靠社区适配。交一份运行报告，或者直接参与适配，都能让它更快变成「已验证」。");

        LinearLayout dev = spec(panel);
        cap(dev, ".card--device（本机卡：标题 md，勾用 .icon--verified）");
        LinearLayout device = Ui.card(dev);
        Ui.CardHead dh = Ui.cardHead(device, Ui.icon(this, R.drawable.ic_check, Tokens.SIZE_ICON, R.color.color_verified),
                "Pixel 7 · Android 17", -1, null, null);
        dh.title.size(Ui.MD);
        Ui.Flow trail = new Ui.Flow(this, 0, 0);
        Ui.tag(trail, Ui.VERIFIED, "官方支持机型");
        dh.addTrail(trail);
        Ui.metrics(device, new String[] {"内存", "可用存储", "设备自检"}, new String[] {"7.3 GB", "41.2 GB", "已通过"});

        LinearLayout st = spec(panel);
        cap(st, ".card--status + .card__body + .link--more（48 点击区）");
        status(st, Ui.VERIFIED, "14", "已验证", "在 Pixel 5、Pixel 7 上全量回归通过",
                "声音、旋转、多点触控、联网、文件互通都可用。", "查看已知问题与适配记录");
        status(st, Ui.UNTESTED, "15", "未验证", "还没有人在 AppOS 上把它跑通过",
                "可能开不了机、停在开机画面或中途出错；不会影响你的手机和其他系统。", "参与适配 Android 15");
    }

    private void tintRow(Ui.ListRow row) {
        row.view.setBackground(null);
        row.summary.color(R.color.color_text);
        ((ImageView) row.lead.getChildAt(0)).setImageTintList(
                android.content.res.ColorStateList.valueOf(getColor(R.color.color_accent)));
        row.setChevron(R.drawable.ic_chevron_right).setImageTintList(
                android.content.res.ColorStateList.valueOf(getColor(R.color.color_accent)));
    }

    private void status(LinearLayout box, int tier, String tile, String tag, String status, String body, String link) {
        LinearLayout card = Ui.statusCard(box);
        Ui.cardHead(card, Ui.tile(this, null, tier, tile, Ui.TILE_MD), "适配状态", tier, tag, status);
        LinearLayout b = Ui.cardBody(card);
        Ui.label(b, body, Ui.SM, Ui.W400, R.color.color_text);
        Ui.moreLink(b, link, NONE);
    }

    private void progress(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "0% / 42% / .progress--paused / .progress--done");
        double[] at = {0, 0.42, 0.42, 1};
        int[] states = {Ui.PROGRESS_ACTIVE, Ui.PROGRESS_ACTIVE, Ui.PROGRESS_PAUSED, Ui.PROGRESS_DONE};
        for (int i = 0; i < at.length; i++) {
            ProgressBar bar = Ui.progress(box);
            Ui.setProgress(bar, at[i]);
            Ui.setProgressState(bar, states[i]);
        }
        cap(box, ".progress-block");
        Ui.ProgressBlock a = Ui.progressBlock(box);
        a.percent.setText("42%");
        a.phase.setText("正在下载");
        Ui.setProgress(a.bar, 0.42);
        a.detail.setText("283 / 672 MB · 6.8 MB/s · 约 57 秒");
        Ui.ProgressBlock p = Ui.progressBlock(box);
        p.percent.setText("42%");
        p.phase.setText("已暂停");
        Ui.setProgress(p.bar, 0.42);
        Ui.setProgressState(p.bar, Ui.PROGRESS_PAUSED);
        p.detail.setText("283 / 672 MB · 点「继续」从断点接着下");
        LinearLayout steps = spec(panel);
        String[] caps = {"下载中", "校验中", "解包中", "全部完成"};
        for (int i = 0; i < caps.length; i++) {
            cap(steps, caps[i]);
            Ui.steps3(steps, new String[] {"① 下载", "② 校验", "③ 解包"}).setStep(i);
        }
    }

    private void stages(LinearLayout panel) {
        LinearLayout box = spec(panel);
        String[] labels = {"加载系统镜像", "启动内核与 init", "启动系统服务", "进入桌面"};
        String[] notes = {"映射 system / vendor，检查镜像版本", "用户态内核接管系统调用", "system_server、SurfaceFlinger 等",
            "第一次开机较慢，约 1–2 分钟"};
        Ui.bootStages(box, labels, notes).setStage(2);
        cap(box, ".stage.is-stalled（当前段超过时限没有推进：琥珀圈 + 琥珀说明）");
        Ui.BootStages stalled = Ui.bootStages(box, new String[] {labels[1], labels[2], labels[3]},
                new String[] {notes[1], notes[2], notes[3]});
        stalled.setStage(1);
        stalled.setStalled(1, "从 1 分 05 秒起没有新进展");
        LinearLayout logs = spec(panel);
        cap(logs, ".log（展开的日志区）");
        Ui.bootLog(logs, 0).setText("[ 0.00] loader: map 0x5a00000000 ok\n[ 0.21] ukernel: seccomp trap installed\n"
                + "[ 1.84] init: starting second stage\n[ 4.10] servicemanager: ready\n[ 9.72] zygote64: preload done");
        cap(logs, ".log--boot（固定 8 行高）");
        Ui.bootLog(logs, 8).setText("[ 9.84] init: init second stage started!\n[10.12] appos-kernel: seccomp trap active\n"
                + "[10.91] init: starting service 'vold'...\n[11.40] init: starting service 'logd'...\n"
                + "[12.05] init: starting service 'zygote'...\n[13.77] appos-kernel: binder ctx mgr ready\n"
                + "[15.20] zygote64: preloading classes\n[17.63] system_server: entered system server");
    }

    private void rows(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "镜像行：可下载 / 已下载 / 下载中 / 不可点 / 按下；说明行 .list-note；动作行 --action");
        LinearLayout list = Ui.flushCard(box);
        Ui.listNote(list, "同一时间只下载一个系统；Android 14 完成后，其他版本的「下载」才可点。");
        Ui.ListRow r1 = imageRow(list, Ui.VERIFIED, "14", "Android 14", "已验证", "API 34 · 672 MB · 推荐");
        Ui.compactButton(r1.trail, Ui.BTN_PRIMARY, "下载", NONE);
        imageRow(list, Ui.UNTESTED, "15", "Android 15", "未验证", "API 35 · 734 MB").setState("已下载");
        imageRow(list, Ui.VERIFIED, "14", "Android 14", "已验证", "API 34 · 672 MB").setState("下载中");
        Ui.ListRow r4 = imageRow(list, Ui.UNTESTED, "12L", "Android 12L", "未验证", "API 32 · 614 MB");
        Ui.setEnabled(Ui.compactButton(r4.trail, Ui.BTN_SECONDARY, "下载", NONE), false);
        Ui.ListRow r5 = imageRow(list, Ui.WIP, "16", "Android 16", "适配中", "API 36 · 773 MB");
        Ui.compactButton(r5.trail, Ui.BTN_SECONDARY, "下载", NONE);
        r5.view.setPressed(true);
        Ui.listRow(list, Ui.ROW_ACTION, null, "更早的版本（Android 5–10，API 21–29）", -1, null, null, NONE)
                .setChevron(R.drawable.ic_chevron_down);
        LinearLayout more = spec(panel);
        cap(more, "管理行 .list-row--plain（图标 + 标题 + 摘要）/ --danger");
        LinearLayout manage = Ui.flushCard(more);
        Ui.listRow(manage, Ui.ROW_PLAIN, Ui.icon(this, R.drawable.ic_reset, Tokens.SIZE_ICON, R.color.color_text_muted),
                "重置系统数据", -1, null, "删掉装的应用和文件，回到刚装好的样子", NONE);
        Ui.listRow(manage, Ui.ROW_PLAIN, Ui.icon(this, R.drawable.ic_export, Tokens.SIZE_ICON, R.color.color_text_muted),
                "导出诊断信息", -1, null, "只在本机生成，由你决定发给谁", NONE);
        Ui.switchRow(manage, Ui.icon(this, R.drawable.ic_archive, Tokens.SIZE_ICON, R.color.color_text_muted),
                "保留下载文件", "多占 672 MB，重装时不用再下载", false, null);
        Ui.listRow(manage, Ui.ROW_DANGER, Ui.icon(this, R.drawable.ic_delete, Tokens.SIZE_ICON, R.color.color_danger),
                "删除这个系统", -1, null, "删除镜像与数据，共释放 3.6 GB，不能恢复", NONE);
        cap(more, "带行动提示的行 .list-row__cta（参与方式）");
        LinearLayout ways = Ui.flushCard(more);
        Ui.ListRow discuss = Ui.listRow(ways, Ui.ROW_IMAGE, Ui.icon(this, R.drawable.ic_chat, Tokens.SIZE_ICON,
                R.color.color_text_muted), "加入讨论", -1, null, "在 GitHub Discussions 交流各机型、各版本的试用结果，帮新人排查问题。", NONE);
        discuss.addCta("打开讨论区");
        discuss.setChevron(R.drawable.ic_open_external);
    }

    private Ui.ListRow imageRow(LinearLayout list, int tier, String tile, String title, String tag, String summary) {
        return Ui.listRow(list, Ui.ROW_IMAGE, Ui.tile(this, null, tier, tile, Ui.TILE_SM), title, tier, tag, summary, NONE);
    }

    private void tables(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, ".info-table--inset");
        Ui.InfoTable inset = Ui.infoTable(box, true);
        inset.addRow("来源", "dl.google.com/…/arm64-v8a-34_r04.zip");
        inset.addRow("下载大小", "672 MB（705,115,396 字节）");
        inset.addRow("当前网络", "Wi-Fi（非计费）");
        cap(box, ".metrics（本机卡 / 系统卡）");
        Ui.metrics(box, new String[] {"内存", "可用存储", "设备自检"}, new String[] {"7.3 GB", "41.2 GB", "已通过"});
        LinearLayout lined = spec(panel);
        cap(lined, ".card--table + .info-table--lined");
        Ui.InfoTable t = Ui.infoTable(Ui.tableCard(lined), false);
        t.addRow("版本", "API 34 · r04 · arm64-v8a");
        t.addRow("Build", "UE1A.230829.036.A1");
        t.addRow("sha256", "1447958a4c6747c44390ac5f5f4c894be6d1dfce93868a0385a95c5f0ae4c339", true);
        t.addRow("占用", "系统 2.2 GB · 数据 1.4 GB");
    }

    /** components.html's own demo sizes (the page's layout, not product tokens): .stage-box / .spec width,
     * the sysbar demo's and the guest stage's heights, the colour swatch width. */
    private static final int STAGE_WIDTH = 358;
    private static final int SYSBAR_DEMO_HEIGHT = 96;
    private static final int GUEST_STAGE_HEIGHT = 640;
    private static final int SWATCH_WIDTH = 148;

    /** A static stage for a sheet or dialog, as components.html's .stage-box. */
    private FrameLayout stageBox(LinearLayout box, int heightDp) {
        FrameLayout stage = new FrameLayout(this);
        stage.setBackground(Ui.shape(this, R.color.color_bg, 0, Tokens.RADIUS_LG));
        stage.setClipToOutline(true);
        View scrim = new View(this);
        scrim.setBackgroundColor(getColor(R.color.color_scrim));
        stage.addView(scrim, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        box.addView(stage, new LinearLayout.LayoutParams(Ui.dp(this, STAGE_WIDTH), Ui.dp(this, heightDp)));
        return stage;
    }

    /** .dialog-wrap: 16 from the stage's edges, centred. */
    private void centered(FrameLayout stage, View dialog) {
        FrameLayout.LayoutParams p = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER);
        int m = Ui.dp(this, Tokens.SPACE_4);
        p.setMargins(m, m, m, m);
        stage.addView(dialog, p);
    }

    private void overlays(LinearLayout panel) {
        FrameLayout s1 = stageBox(panel, 420);
        Ui.Sheet sheet = Ui.sheet(this);
        sheet.view.setPadding(sheet.view.getPaddingLeft(), sheet.view.getPaddingTop(), sheet.view.getPaddingRight(),
                Ui.dp(this, Tokens.SPACE_4));
        sheet.addTitle("将打开 GitHub 并带上这些信息", "确认后才跳转；诊断 zip 不会自动上传。");
        Ui.InfoTable t = Ui.infoTable(sheet.view, true);
        t.addRow("镜像", "aosp35-arm64-r02 · API 35");
        t.addRow("手机型号", "Pixel 7 · Android 17");
        Ui.footnote(sheet.view, "诊断 zip 不会自动上传，请在 issue 里手动附上。", R.drawable.ic_info);
        LinearLayout row = Ui.buttonRow(sheet.view);
        Ui.rowButton(row, Ui.BTN_SECONDARY, "取消", NONE);
        Ui.rowButton(row, Ui.BTN_PRIMARY, "打开 GitHub", NONE);
        s1.addView(sheet.view, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM));

        LinearLayout box = spec(panel);
        cap(box, ".sheet__subhead（小标题 + 元信息）· .sheet__alt（替代路径行）· .footnote--icon");
        Ui.Sheet parts = Ui.sheet(this);
        parts.view.removeViewAt(0);
        parts.view.setBackground(null);
        parts.view.setElevation(0);
        parts.view.setPadding(0, 0, 0, 0);
        parts.addSubhead("Android SDK License 全文", "版本日期 2019-01-16");
        LinearLayout consent = Ui.buttonRow(parts.view);
        Ui.rowButton(consent, Ui.BTN_SECONDARY, "不同意", NONE);
        Ui.rowButton(consent, Ui.BTN_SECONDARY, "同意", NONE);
        parts.addAltAction("同意后开始下载；也可以改为", "导入已有的 zip", NONE);
        Ui.footnote(parts.view, "诊断 zip 不会自动上传，请在 issue 里手动附上。", R.drawable.ic_info);
        box.addView(parts.view, Ui.wide());
        cap(box, ".dialog__actions--stack（两个同级操作，文案长：上下叠放、通栏等宽）");
        FrameLayout s2 = stageBox(box, 300);
        Ui.DialogBox stalled = Ui.dialog(this, -1, 0, "已经 5 分钟没有进展");
        stalled.stackActions(Ui.BTN_SECONDARY, "继续等待", NONE, Ui.BTN_SECONDARY, "关机并查看原因", NONE, null, null, null, null);
        centered(s2, stalled.view);

        LinearLayout four = spec(panel);
        cap(four, "四个操作：.dialog__head · .dialog__text · .callout · .details · --stack 里套 --split");
        FrameLayout s3 = stageBox(four, 600);
        Ui.DialogBox error = Ui.dialog(this, Ui.WIP, R.drawable.ic_wrench, "这个版本还在适配中");
        error.setHeadTag(Ui.UNTESTED, "Android 15 · 未验证");
        error.addBody("Android 15 停在「启动系统服务」这一步，300 秒没有进展。这不是你操作的问题。");
        Ui.details(error.view, "错误详情");
        Ui.callout(error.view, "一起把 Android 15 跑起来？", "交一份运行报告，或者直接参与适配。");
        Ui.Label[] actions = error.stackActions(Ui.BTN_PRIMARY, "参与适配", NONE, Ui.BTN_SECONDARY, "导出诊断信息", NONE,
                "重试", NONE, "返回主界面", NONE);
        Ui.withIcon(actions[1], R.drawable.ic_export);
        centered(s3, error.view);

        FrameLayout s4 = stageBox(panel, 420);
        Ui.DialogBox warn = Ui.dialog(this, Ui.WIP, R.drawable.ic_warning, "Android 15 还没有在 AppOS 上验证过");
        Ui.checkRow(warn.view, "不再对 Android 15 提醒");
        LinearLayout act = warn.actions();
        Ui.button(act, Ui.BTN_TEXT, "取消", NONE);
        Ui.button(act, Ui.BTN_PRIMARY, "仍然启动", NONE);
        centered(s4, warn.view);

        LinearLayout tall = spec(panel);
        cap(tall, ".dialog--scroll（内容超高：对话框内部滚动；run-error 展开详情后）");
        FrameLayout s5 = stageBox(tall, 420);
        Ui.DialogBox long_ = Ui.dialog(this, Ui.WIP, R.drawable.ic_wrench, "这个版本还在适配中").scrollable();
        long_.setHeadTag(Ui.UNTESTED, "Android 15 · 未验证");
        long_.addBody("Android 15 停在「启动系统服务」这一步，300 秒没有进展。这不是你操作的问题。");
        Ui.Details more = Ui.details(long_.view, "错误详情");
        more.setOpen(true);
        Ui.InfoTable facts = Ui.infoTable(more.body, true);
        facts.small();
        facts.addRow("阶段", "第 3 步，共 4 步：启动系统服务（system_server）");
        facts.addRow("原因", "开机卡住：同一阶段 300 秒没有进展");
        facts.addRow("镜像", "aosp35-arm64-r02 · API 35");
        Ui.callout(long_.view, "一起把 Android 15 跑起来？", "交一份运行报告，或者直接参与适配。");
        long_.stackActions(Ui.BTN_PRIMARY, "参与适配", NONE, Ui.BTN_SECONDARY, "导出诊断信息", NONE,
                "重试", NONE, "返回主界面", NONE);
        centered(s5, long_.root);
    }

    private void checks(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "未选 / .is-checked / .is-pressed / .is-disabled");
        Ui.checkRow(box, "不再对 Android 15 提醒");
        Ui.checkRow(box, "不再对 Android 15 提醒").setChecked(true);
        Ui.checkRow(box, "不再对 Android 15 提醒").setPressed(true);
        Ui.setEnabled(Ui.checkRow(box, "不再对 Android 15 提醒"), false);
        cap(box, ".details 收起 / 展开");
        Ui.details(box, "错误详情");
        Ui.Details open = Ui.details(box, "错误详情");
        Ui.InfoTable t = Ui.infoTable(open.body, true);
        t.small();
        t.addRow("卡住阶段", "启动系统服务（system_server）");
        t.addRow("等待", "180 秒");
        t.addRow("镜像", "aosp35-arm64-r02");
        open.setOpen(true);
        LinearLayout more = spec(panel);
        cap(more, ".empty");
        Ui.emptyState(more, R.drawable.ic_phone, "还没有系统",
                "从下面选一个 Android 版本下载，装好后就能在这里启动。第一次建议选「已验证」的 Android 14。");
        cap(more, ".group__head + .legend + .footnote");
        LinearLayout group = Ui.group(more, "可下载的官方镜像", "来自 dl.google.com");
        Ui.footnote(group, "镜像由 Google 以 Android SDK License 发布，AppOS 不分发它，只从官方地址下载并校验。");
        cap(more, ".sysbar--status / --nav（24 dp 空占位，不画内容）");
        FrameLayout bars = new FrameLayout(this);
        bars.setBackground(Ui.shape(this, R.color.color_bg, 0, Tokens.RADIUS_LG));
        for (int gravity : new int[] {Gravity.TOP, Gravity.BOTTOM}) {
            View bar = new View(this);
            bar.setBackground(Ui.shape(this, R.color.color_bg, R.color.color_border_strong, 0));
            bars.addView(bar, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    Ui.dp(this, Tokens.SIZE_BAR_STATUS), gravity));
        }
        more.addView(bars, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Ui.dp(this, SYSBAR_DEMO_HEIGHT)));
    }

    private void switches(LinearLayout panel) {
        LinearLayout box = spec(panel);
        cap(box, "关 / .is-on / .is-pressed / .is-disabled");
        Ui.Flow row = row(box);
        boolean[] on = {false, true, false, true, false, true};
        for (int i = 0; i < on.length; i++) {
            android.widget.Switch sw = Ui.switchView(this, on[i]);
            row.addView(sw);
            if (i == 2 || i == 3) sw.setPressed(true);
            if (i >= 4) Ui.setEnabled(sw, false);
        }
        LinearLayout trail = spec(panel);
        cap(trail, "行尾开关（.list-row__trail > .switch，右缘距卡边 16）");
        LinearLayout list = Ui.flushCard(trail);
        Ui.switchRow(list, Ui.icon(this, R.drawable.ic_archive, Tokens.SIZE_ICON, R.color.color_text_muted),
                "保留下载文件", "多占 672 MB，重装时不用再下载", false, null);
        Ui.switchRow(list, Ui.icon(this, R.drawable.ic_archive, Tokens.SIZE_ICON, R.color.color_text_muted),
                "保留下载文件", "多占 672 MB，重装时不用再下载", true, null);
    }

    private void guest(LinearLayout panel) {
        FrameLayout stage = new FrameLayout(this);
        stage.setBackground(Ui.shape(this, R.color.color_code_bg, 0, Tokens.RADIUS_LG));
        stage.setClipToOutline(true);
        panel.addView(stage, new LinearLayout.LayoutParams(Ui.dp(this, STAGE_WIDTH), Ui.dp(this, GUEST_STAGE_HEIGHT)));
        ImageView btn = Ui.panelButton(stage, "AppOS 面板", NONE);
        int edge = Ui.dp(this, Tokens.SPACE_3);
        FrameLayout.LayoutParams bp = new FrameLayout.LayoutParams(Ui.dp(this, Tokens.SIZE_TOUCH), Ui.dp(this, Tokens.SIZE_TOUCH),
                Gravity.TOP | Gravity.END);
        bp.setMargins(0, Ui.dp(this, Tokens.SIZE_BAR_STATUS) + edge, edge, 0);
        btn.setLayoutParams(bp);
        View scrim = new View(this);
        scrim.setBackgroundColor(getColor(R.color.color_scrim));
        stage.addView(scrim, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        LinearLayout gp = Ui.guestPanel(this);
        Ui.cardHead(gp, Ui.tile(this, null, Ui.VERIFIED, "14", Ui.TILE_MD), "Android 14 · 运行中", -1,
                null, "已运行 12 分钟 · 内存 1.4 GB");
        LinearLayout row = Ui.buttonRow(gp);
        Ui.large(Ui.withIcon(Ui.rowButton(row, Ui.BTN_TONAL, "回到主界面", NONE), R.drawable.ic_home), Ui.BTN_TONAL);
        Ui.large(Ui.withIcon(Ui.rowButton(row, Ui.BTN_DANGER_TONAL, "关机", NONE), R.drawable.ic_power), Ui.BTN_DANGER_TONAL);
        Ui.footnote(gp, "回到主界面后，Android 14 继续在后台运行。");
        Ui.ToolRow tools = Ui.toolRow(gp);
        tools.addTool(R.drawable.ic_install, "装应用", NONE);
        tools.addTool(R.drawable.ic_import, "按下", NONE).setPressed(true);
        Ui.setEnabled(tools.addTool(R.drawable.ic_clipboard, "不可用", NONE), false);
        tools.addTool(R.drawable.ic_tune, "设置", NONE);
        FrameLayout.LayoutParams pp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP);
        pp.setMargins(edge, Ui.dp(this, Tokens.SIZE_BAR_STATUS) + edge + Ui.dp(this, Tokens.SIZE_TOUCH + Tokens.SPACE_2), edge, 0);
        stage.addView(gp, pp);
        stage.bringChildToFront(btn);
        LinearLayout btns = spec(panel);
        cap(btns, ".panel-btn 默认 / .is-pressed");
        LinearLayout bg = Ui.hbox(this, Tokens.SPACE_3);
        bg.setBackground(Ui.shape(this, R.color.color_code_bg, 0, Tokens.RADIUS_LG));
        int pad = Ui.dp(this, Tokens.SPACE_3);
        bg.setPadding(pad, pad, pad, pad);
        Ui.panelButton(bg, "AppOS 面板", NONE);
        Ui.panelButton(bg, "AppOS 面板", NONE).setPressed(true);
        btns.addView(bg, Ui.wrap());
    }
}
