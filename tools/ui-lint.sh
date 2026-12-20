#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

if [[ $# -gt 1 || ( $# == 1 && $1 != --selftest ) ]]; then
    echo 'Usage: tools/ui-lint.sh [--selftest]' >&2
    exit 2
fi
TMP=
if [[ ${1:-} == --selftest ]]; then
    TMP=$(mktemp -d)
    trap 'rm -rf -- "$TMP"' EXIT
fi

bash "$ROOT/tools/py.sh" - "$ROOT" "${1:-}" "$TMP" <<'PY'
from decimal import Decimal
from pathlib import Path
import re
import subprocess
import sys

SOURCE = Path('loader/app/src')
BASELINE = 'tools/ui-lint-baseline.txt'
QUOTED_OR_COMMENT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/')
HEX_COLOR = re.compile(r'"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})"')
COLOR = re.compile(r'\bColor\s*\.\s*(?:(?:parseColor|rgb|argb|valueOf)\s*\(|(?!TRANSPARENT\b)[A-Z][A-Z_0-9]*\b)')
HEX = re.compile(r'(?<![\w$.])0[xX][0-9a-fA-F_]+[lL]?(?![\w$.])')
NUMBER = re.compile(
    r'(?<![\w$.])(?:0[xX][0-9a-fA-F_]+[lL]?|0[bB][01_]+[lL]?'
    r'|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?[fFdDlL]?)(?![\w$.])')
UNIT = re.compile(r'\bCOMPLEX_UNIT_(DIP|SP)\s*,\s*[+-]?\s*')
COLOR_CALLS = {'setTextColor', 'setBackgroundColor', 'setColor', 'setTint', 'setStroke', 'setColorFilter'}
PX_CALLS = {'setPadding', 'setPaddingRelative', 'setMargins', 'setMinimumHeight', 'setMinHeight',
            'setMinimumWidth', 'setCornerRadius', 'setElevation'}
CALL = re.compile(r'\b(' + '|'.join(sorted(COLOR_CALLS | PX_CALLS | {'dp', 'setTextSize'})) + r')\s*\(')
LAYOUT_PARAMS = re.compile(r'\bnew\s+(?:[\w$]+\s*\.\s*)*LayoutParams\s*\(')
INT_DECLARATION = re.compile(r'\b(?:int|long)\s+(?=[\w$]+\s*[=,])')
COLOR_INITIALIZER = re.compile(r'\s*([\w$]+)\s*=\s*0[xX]([0-9a-fA-F_]+)[lL]?\s*')
IDENTIFIER = re.compile(r'[\w$]+')


def nonzero(value):
    value = value.replace('_', '')
    if value.lower().startswith(('0x', '0b')):
        return int(value.rstrip('lL'), 0) != 0
    return Decimal(value.rstrip('fFdDlL')) != 0


def arguments(code, start, closing=')'):
    """Split call arguments (or comma-separated declarators) at top level."""
    args = []
    depth = 0
    for i in range(start, len(code)):
        char = code[i]
        if depth == 0 and char in (',', closing):
            args.append((start, code[start:i]))
            if char == closing:
                return args
            start = i + 1
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            if depth == 0:
                return []
            depth -= 1
    return []


def literal_argument(offset, arg):
    # Only a whole numeric argument counts as a bare dp/px value.
    prefix = re.match(r'\s*[+-]?\s*', arg)
    match = NUMBER.fullmatch(arg, prefix.end(), len(arg.rstrip()))
    if match and nonzero(match[0]):
        return offset + match.start()
    return None


def expression_literals(arg):
    for match in NUMBER.finditer(arg):
        if match[0].lower() in ('2', '2f', '2.0f') and arg[:match.start()].rstrip().endswith('/'):
            continue
        if nonzero(match[0]):
            yield match.start()


def violations(text):
    # Key by literal offset and kind so overlapping checks count a literal once.
    # Store the reporting offset separately (the call or declaration's start).
    hits = {}

    def mask(match):
        if HEX_COLOR.fullmatch(match[0]):
            hits[match.start(), 'color'] = match.start()
        # Keep original offsets while excluding comment and quoted text from code matching.
        return re.sub(r'[^\n]', ' ', match[0])

    code = QUOTED_OR_COMMENT.sub(mask, text)
    for match in COLOR.finditer(code):
        hits[match.start(), 'color'] = match.start()

    for unit in UNIT.finditer(code):
        number = NUMBER.match(code, unit.end())
        if number and nonzero(number[0]):
            hits[number.start(), 'dp' if unit[1] == 'DIP' else 'sp'] = unit.start()

    color_names = set()
    for call in CALL.finditer(code):
        args = arguments(code, call.end())
        name = call[1]
        if name in COLOR_CALLS:
            for offset, arg in args:
                color_names.update(IDENTIFIER.findall(arg))
                for match in HEX.finditer(arg):
                    hits[offset + match.start(), 'color'] = call.start()
        elif name == 'setTextSize':
            for offset, arg in args:
                for match in NUMBER.finditer(arg):
                    if nonzero(match[0]):
                        hits[offset + match.start(), 'sp'] = call.start()
        elif name == 'dp':
            for offset, arg in args[1:2]:
                for position in expression_literals(arg):
                    hits[offset + position, 'dp'] = call.start()
        else:
            for offset, arg in args:
                position = literal_argument(offset, arg)
                if position is not None:
                    hits[position, 'px'] = call.start()

    for call in LAYOUT_PARAMS.finditer(code):
        for offset, arg in arguments(code, call.end())[:2]:
            for position in expression_literals(arg):
                hits[offset + position, 'px'] = call.start()

    for declaration in INT_DECLARATION.finditer(code):
        for offset, declarator in arguments(code, declaration.end(), ';'):
            match = COLOR_INITIALIZER.fullmatch(declarator)
            if match and match[1] in color_names and len(match[2].replace('_', '')) == 8:
                position = offset + match.start(1)
                hits[position, 'color'] = position

    # E.g. setTextSize(COMPLEX_UNIT_SP, 14) hits both SP checks at one offset.
    lines = text.splitlines()
    result = []
    for (_, kind), position in sorted(hits.items(), key=lambda hit: (hit[1], hit[0])):
        number = text.count('\n', 0, position) + 1
        result.append((number, kind, lines[number - 1].strip()))
    return result


def scan(root):
    source = root / SOURCE
    if not source.is_dir():
        raise ValueError(f'ui-lint: 缺失源码目录 {source}')
    files = {}
    for path in sorted(source.rglob('*.java')):
        if path.name in ('Ui.java', 'Tokens.java'):
            continue
        relative = path.relative_to(root).as_posix()
        files[relative] = violations(path.read_text(encoding='utf-8'))
    return files


# The legacy counts when tools/ui-lint-baseline.txt came in (M10-01): a ceiling the baseline may
# never pass, git or no git, main with the file or not. Lower an entry here when its file is paid down.
CEILING = {
    'loader/app/src/com/jacksonlin/labs/appos/ConsentActivity.java': 11,
    'loader/app/src/com/jacksonlin/labs/appos/ImageActivity.java': 4,
    'loader/app/src/com/jacksonlin/labs/appos/LicenseTextActivity.java': 3,
    'loader/app/src/com/jacksonlin/labs/appos/Main.java': 34,
    'loader/app/src/com/jacksonlin/labs/appos/SettingsActivity.java': 16,
    'loader/app/src/com/jacksonlin/labs/appos/UnpackActivity.java': 1,
    'loader/app/src/com/jacksonlin/labs/appos/WizardActivity.java': 5,
}


def parse_baseline(text):
    return {path: int(count) for path, count in (line.split() for line in text.splitlines())}


def baseline_from_main(root):
    try:
        if subprocess.check_output(['git', 'rev-parse', '--is-inside-work-tree'], cwd=root,
                                   stderr=subprocess.DEVNULL, encoding='utf-8').strip() != 'true':
            return None
        base = subprocess.check_output(['git', 'merge-base', 'HEAD', 'main'], cwd=root,
                                       stderr=subprocess.DEVNULL, encoding='utf-8').strip()
        text = subprocess.check_output(['git', 'show', f'{base}:{BASELINE}'], cwd=root,
                                       stderr=subprocess.DEVNULL, encoding='utf-8')
    except (OSError, subprocess.CalledProcessError):
        return None
    return parse_baseline(text)


def check(root, baseline, main_baseline=None):
    files = scan(root)
    messages = []
    for path, count in sorted(baseline.items()):
        if path not in CEILING or count > CEILING[path]:
            messages.append(f'{path} 的基线超过引入时的上限 {CEILING.get(path, 0)}（ui-lint.sh 的 CEILING），只许减少')
    if main_baseline is not None:
        for path, count in sorted(baseline.items()):
            allowed = main_baseline.get(path, 0)
            if path not in main_baseline or count > allowed:
                messages.append(f'{path} 的基线在 main 上是 {allowed}，分支上只许减少')
    failed = bool(messages)
    for path, violations in files.items():
        count = len(violations)
        allowed = baseline.get(path, 0)
        if count > allowed:
            failed = True
            messages.extend(f'{path}:{number}: {kind} {line}' for number, kind, line in violations)
        elif count < allowed:
            failed = True
            messages.append(f'{path} 已降到 {count}，把 {BASELINE} 里这一行改成 {count}')
    for path in sorted(baseline.keys() - files.keys()):
        failed = True
        messages.append(f'{path} 已不存在，把它从 {BASELINE} 删掉')
    if failed:
        messages.append('用 Tokens.* / R.color.color_* 经 Ui 的构建函数')
    else:
        messages.append(f'ui-lint: OK ({len(files)} files, baseline {len(baseline)} files)')
    return int(failed), messages


def selftest(root):
    source = root / SOURCE / 'example'
    source.mkdir(parents=True)
    examples = {
        'ColorPage.java': ('color', 'view.setTextColor(Color.WHITE);'),
        'DpPage.java': ('dp', 'int pad = Ui.dp(ctx, 8.5f);'),
        'SpPage.java': ('sp', 'view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);'),
        'PxPage.java': ('px', 'view.setPadding(0, 10, 0, pad);'),
    }
    for filename, (_, line) in examples.items():
        (source / filename).write_text(
            f'class {Path(filename).stem} {{ void test() {{ {line} }} }}\n', encoding='utf-8')
    (source / 'Clean.java').write_text('''
class Clean { void test() {
int pad = Ui.dp(ctx, Tokens.SPACE_4);
view.setTextColor(getColor(R.color.color_text));
view.setPadding(0, pad, 0, pad);
view.setBackgroundColor(Color.TRANSPARENT);
view.setTextSize(TypedValue.COMPLEX_UNIT_SP, Tokens.FONT_SIZE_SM);
view.setPadding(0, Ui.dp(ctx, Tokens.SPACE_4), 0, pad);
view.setTextSize(0f); // view.setTextSize(15);
} }
''', encoding='utf-8')
    files = scan(root)
    for filename, (kind, _) in examples.items():
        path = (source / filename).relative_to(root).as_posix()
        assert [hit[1] for hit in files[path]] == [kind], files[path]
    clean = (source / 'Clean.java').relative_to(root).as_posix()
    assert not files[clean], files[clean]
    assert check(root, {})[0] == 1

    def line_violations(text):
        return [kind for _, kind, _ in violations(text)]

    for method in ('parseColor', 'rgb', 'argb', 'valueOf'):
        assert line_violations(f'Color.{method}(value)') == ['color']
    for method in COLOR_CALLS:
        assert line_violations(f'view.{method}(getValue(), 0xFFFF0000)') == ['color']
    for method in PX_CALLS:
        assert line_violations(f'view.{method}(1f)') == ['px']
    for value in ('#abc', '#abcd', '#aabbcc', '#aabbccdd'):
        assert line_violations(f'"{value}"') == ['color']
    assert line_violations('applyDimension(TypedValue.COMPLEX_UNIT_DIP, 2, metrics)') == ['dp']
    assert line_violations('applyDimension(TypedValue.COMPLEX_UNIT_SP, 2, metrics)') == ['sp']
    assert line_violations('view.setTextSize(15)') == ['sp']
    assert line_violations('view.setPadding(0, 10, 0, 10)') == ['px', 'px']
    assert line_violations('view.setPadding(0, dp(ctx, 16), 0, pad)') == ['dp']
    assert not line_violations('view.setPadding(0, pad / 2, 0, pad); dp(ctx, 0.0f);')
    assert line_violations('String url = "https://example.com"; view.setTextSize(15);') == ['sp']
    assert violations('view.setTextSize(\n    14);') == [(1, 'sp', 'view.setTextSize(')]
    assert line_violations('Ui.dp(ctx,\n 12);') == ['dp']
    assert line_violations('view.setPadding(0, pad,\n 8, pad);') == ['px']
    assert line_violations('view.setTextColor(\n 0xFF336699);') == ['color']
    assert line_violations('new LinearLayout.LayoutParams(120,\n 48, 1f)') == ['px', 'px']
    assert line_violations('new LinearLayout.LayoutParams(2, 0)') == ['px']
    assert line_violations('new FrameLayout.LayoutParams(pad + 4, WRAP_CONTENT)') == ['px']
    assert line_violations('new FrameLayout.LayoutParams(Tokens.SPACE_2 / 4, WRAP_CONTENT)') == ['px']
    assert not line_violations('new LinearLayout.LayoutParams(0, MATCH_PARENT, 1f)')
    assert not line_violations('new ViewGroup.LayoutParams(Ui.dp(ctx, Tokens.SIZE_TOUCH),\n WRAP_CONTENT)')
    assert line_violations('Ui.dp(ctx, 8 * 2)') == ['dp', 'dp']
    assert line_violations('Ui.dp(ctx, Tokens.SPACE_2 + 4)') == ['dp']
    assert line_violations('Ui.dp(ctx, Tokens.SPACE_2 / 4)') == ['dp']
    for divisor in ('2', '2f', '2.0f'):
        assert not line_violations(f'Ui.dp(ctx, (Tokens.A - Tokens.B) /\n {divisor})')
        assert not line_violations(f'new FrameLayout.LayoutParams(Tokens.A / {divisor}, 0)')
        assert not line_violations(f'new FrameLayout.LayoutParams(0, Ui.dp(ctx, Tokens.A /\n {divisor}))')
    assert not line_violations('view.setPadding(0, pad,\n 0, pad)')
    assert violations('int BRAND = 0xFF336699;\nview.setTextColor(\n BRAND);') == [
        (1, 'color', 'int BRAND = 0xFF336699;')]
    assert line_violations('long brand = 0xFF336699L; view.setTint((int) brand);') == ['color']
    assert line_violations('int BRAND = 0xFF_33_66_99; view.setTint(BRAND);') == ['color']
    assert not line_violations('int MODE = 0xFF_33_66; view.setColor(MODE);')
    assert violations('int unused = 0xFF000000,\n brand = 0xFF336699;\nview.setTint(this.brand);') == [
        (2, 'color', 'brand = 0xFF336699;')]
    assert line_violations('int BRAND = 0xFF336699; view.setTint(BRAND); view.setColor(BRAND);') == ['color']
    assert not line_violations('int VERSION = 0x01000001; int MODE_IDLE = 0x10; view.setColor(MODE_IDLE);')
    assert not line_violations('int BRAND = 0xFF336699; /* view.setTint(\n BRAND); */')
    assert not line_violations('/* dp(ctx,\n 12); */ String s = "view.setTextSize(12);";')

    baseline = {path: len(violations) for path, violations in files.items() if violations}
    # The selftest's own files stand in for the legacy ones under the ceiling.
    CEILING.clear()
    CEILING.update({path: count + 1 for path, count in baseline.items()})
    CEILING[clean] = 0
    assert check(root, baseline)[0] == 0
    raised = next(iter(baseline))
    status, messages = check(root, {**baseline, raised: baseline[raised] + 2})
    assert status == 1 and any('上限' in message for message in messages), messages
    status, messages = check(root, {**baseline, 'new/Page.java': 1})
    assert status == 1 and any('new/Page.java 的基线超过' in message for message in messages), messages
    assert check(root, baseline, baseline)[0] == 0
    assert check(root, baseline, {path: count + 1 for path, count in baseline.items()})[0] == 0
    path = (source / 'ColorPage.java').relative_to(root).as_posix()
    main_baseline = {**baseline, path: 0}
    status, messages = check(root, baseline, main_baseline)
    expected = f'{path} 的基线在 main 上是 0，分支上只许减少'
    assert status == 1 and expected in messages, messages
    del main_baseline[path]
    status, messages = check(root, baseline, main_baseline)
    assert status == 1 and expected in messages, messages
    status, messages = check(root, {**baseline, clean: 0}, baseline)
    assert status == 1 and f'{clean} 的基线在 main 上是 0，分支上只许减少' in messages, messages
    legacy = source / 'DpPage.java'
    legacy.write_text('Ui.dp(ctx, 8); Ui.dp(ctx, 16);\n', encoding='utf-8')
    assert check(root, baseline)[0] == 1
    legacy.write_text('Ui.dp(ctx, Tokens.SPACE_2);\n', encoding='utf-8')
    status, messages = check(root, baseline)
    assert status == 1 and any(f'已降到 0，把 {BASELINE} 里这一行改成 0' in message
                               for message in messages), messages
    legacy.unlink()
    status, messages = check(root, baseline)
    assert status == 1 and any('已不存在' in message for message in messages), messages
    print('ui-lint: selftest OK')


if sys.argv[2] == '--selftest':
    selftest(Path(sys.argv[3]))
else:
    root = Path(sys.argv[1])
    baseline = parse_baseline((root / BASELINE).read_text(encoding='utf-8'))
    status, messages = check(root, baseline, baseline_from_main(root))
    print('\n'.join(messages))
    sys.exit(status)
PY
