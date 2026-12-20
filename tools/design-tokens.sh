#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

if [[ $# != 1 || ( ${1:-} != --check && ${1:-} != --selftest ) ]]; then
    echo 'Usage: tools/design-tokens.sh --check | --selftest' >&2
    exit 2
fi
TMP=
if [[ $1 == --selftest ]]; then
    TMP=$(mktemp -d)
    trap 'rm -rf -- "$TMP"' EXIT
fi

bash "$ROOT/tools/py.sh" - "$ROOT" "$1" "$TMP" <<'PY'
from decimal import Decimal
from pathlib import Path
import re
import shutil
import sys
import xml.etree.ElementTree as ET

ROOT = Path(sys.argv[1])
CSS = ROOT / 'docs/design/tokens.css'
LIGHT = Path('loader/app/res/values/colors.xml')
DARK = Path('loader/app/res/values-night/colors.xml')
JAVA = Path('loader/app/src/com/jacksonlin/labs/appos/Tokens.java')
SYSTEM_DARK_MEDIA = '@media (prefers-color-scheme: dark)'
SYSTEM_DARK_SELECTOR = ':root:not([data-theme="light"])'
EXPLICIT_DARK_SELECTOR = '[data-theme="dark"]'
DECLARATION = re.compile(
    r'\bstatic\s+final\s+(?:int|float)\s+(\w+)\s*=\s*'
    r'([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)[fF]?\s*;')


def read_tokens(css_path, selector, media=None):
    # Preserve offsets and line numbers when ignoring comments.
    css = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m[0]),
                 css_path.read_text(encoding='utf-8'), flags=re.S)
    start, end = 0, len(css)
    if media:
        parent = re.search(re.escape(media) + r'\s*\{((?:[^{}]|\{[^{}]*\})*)\}', css)
        if parent is None:
            raise ValueError(f'{css_path}:1: 缺失 {media} 块')
        start, end = parent.span(1)
    block = re.compile(re.escape(selector) + r'\s*\{([^{}]*)\}').search(css, start, end)
    if block is None:
        line = css.count('\n', 0, start) + 1
        raise ValueError(f'{css_path}:{line}: 缺失 {selector} 块')
    tokens = {}
    lines = {}
    for declaration in re.finditer(r'(--[\w-]+)\s*:\s*([^;]+)(?:;|$)', block[1]):
        name, value = declaration.groups()
        tokens[name] = value.strip()
        lines[name] = css.count('\n', 0, block.start(1) + declaration.start()) + 1
    return tokens, lines, css.count('\n', 0, block.start()) + 1


def android_color(value):
    value = value.strip()
    if re.fullmatch(r'#[0-9a-fA-F]{6}', value):
        return value.upper()
    rgba = re.fullmatch(r'rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\d.]+)\s*\)', value)
    if rgba:
        red, green, blue = map(int, rgba.groups()[:3])
        alpha = Decimal(rgba[4])
        if 0 <= alpha <= 1 and all(0 <= c <= 255 for c in (red, green, blue)):
            return f'#{round(alpha * 255):02X}{red:02X}{green:02X}{blue:02X}'
    raise ValueError(f'{CSS}: 无法转换颜色 {value}')


def colors(tokens):
    return {name[2:].replace('-', '_'): android_color(value)
            for name, value in tokens.items()
            if name.startswith('--color-') and not name.startswith('--color-guest-')}


def constants(tokens):
    prefixes = ('--space-', '--size-', '--radius-', '--font-size-', '--line-height-',
                '--font-weight-', '--stroke-', '--duration-')
    return {name[2:].replace('-', '_').upper(): Decimal(re.sub(r'(px|ms)$', '', value.strip()))
            for name, value in tokens.items() if name.startswith(prefixes)}


def difference(path, name, expected, actual):
    return f'design-tokens: {path.as_posix()}: {name} 期望 {expected} 实际 {actual}'


def compare(path, expected, actual, allow_extra=False):
    differences = [difference(path, name, value, actual.get(name, '缺失'))
                   for name, value in sorted(expected.items()) if actual.get(name) != value]
    if not allow_extra:
        differences.extend(difference(path, name, '无', '多余')
                           for name in sorted(actual.keys() - expected.keys()))
    return differences


def read_colors_root(path):
    # Existing comments mention CSS --token names, which XML's comment grammar rejects.
    # Only color elements participate in the comparison.
    xml = path.read_text(encoding='utf-8')
    return ET.fromstring(re.sub(r'<!--.*?-->', '', xml, flags=re.S))


def check(css_path, target_root):
    light, _, _ = read_tokens(css_path, ':root')
    dark, _, _ = read_tokens(css_path, EXPLICIT_DARK_SELECTOR)
    system_dark, system_lines, system_line = read_tokens(css_path, SYSTEM_DARK_SELECTOR, SYSTEM_DARK_MEDIA)
    light_colors = colors(light)
    errors = []
    # Compare every CSS color, including guest-only colors absent from colors.xml.
    for name in sorted(dark.keys() | system_dark.keys()):
        if name.startswith('--color-') and system_dark.get(name) != dark.get(name):
            line = system_lines.get(name, system_line)
            errors.append(f'design-tokens: {css_path}:{line}: {SYSTEM_DARK_MEDIA} {name} '
                          f'期望 {dark.get(name, "无")} 实际 {system_dark.get(name, "缺失")}')

    for path, expected_colors in ((LIGHT, light_colors), (DARK, colors(dark))):
        actual = {}
        for color in read_colors_root(target_root / path).findall('color'):
            name = color.attrib['name']
            if name in actual:
                errors.append(difference(path, name, '唯一', '多余'))
            actual[name] = (color.text or '').strip().upper()
        errors.extend(compare(path, expected_colors, actual))

    # Ignore comments so a commented-out declaration cannot satisfy a token.
    java = (target_root / JAVA).read_text(encoding='utf-8')
    java = re.sub(r'/\*.*?\*/|//[^\n]*', '', java, flags=re.S)
    actual = {name: Decimal(value) for name, value in DECLARATION.findall(java)}
    expected = constants(light)
    errors.extend(compare(JAVA, expected, actual, allow_extra=True))
    return errors, len(light_colors), len(expected)


def selftest(temp):
    for path in (LIGHT, DARK, JAVA):
        copy = temp / path
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, copy)

    # Change only one target at a time, then restore it for the next case.
    for path in (LIGHT, DARK):
        copy = temp / path
        tree = ET.ElementTree(read_colors_root(copy))
        color = tree.getroot().find('color')
        name = color.attrib['name']
        if path == LIGHT:
            color.text = '#FFFFFF' if color.text.strip().upper() == '#000000' else '#000000'
        else:
            tree.getroot().remove(color)
        tree.write(copy, encoding='utf-8')
        errors, _, _ = check(CSS, temp)
        assert len(errors) == 1 and f'{path.as_posix()}: {name} ' in errors[0], errors
        shutil.copyfile(ROOT / path, copy)

    copy = temp / JAVA
    java = copy.read_text(encoding='utf-8')
    expected = constants(read_tokens(CSS, ':root')[0])
    match = next(match for match in DECLARATION.finditer(java) if match[1] in expected)
    value = '1' if Decimal(match[2]) == 0 else '0'
    copy.write_text(java[:match.start(2)] + value + java[match.end(2):], encoding='utf-8')
    errors, _, _ = check(CSS, temp)
    assert len(errors) == 1 and f'{JAVA.as_posix()}: {match[1]} ' in errors[0], errors
    shutil.copyfile(ROOT / JAVA, copy)

    errors, _, _ = check(CSS, temp)
    assert not errors, errors

    # Change only the system dark block, including a guest-only color.
    css = CSS.read_text(encoding='utf-8')
    system, _, block_line = read_tokens(CSS, SYSTEM_DARK_SELECTOR, SYSTEM_DARK_MEDIA)
    name = '--color-guest-bg'
    declaration = f'{name}: {system[name]};'
    start = css.index(declaration, css.index(SYSTEM_DARK_MEDIA))
    line = css.count('\n', 0, start) + 1
    copy = temp / 'tokens.css'
    for replacement, expected_line, key in (
        (f'{name}: #FFFFFF;', line, name),
        ('', block_line, name),
        (declaration + ' --color-extra: #FFFFFF;', line, '--color-extra'),
    ):
        copy.write_text(css[:start] + replacement + css[start + len(declaration):], encoding='utf-8')
        errors, _, _ = check(copy, temp)
        assert len(errors) == 1 and f'{copy}:{expected_line}:' in errors[0] and key in errors[0], errors
    print('design-tokens: selftest OK')


if sys.argv[2] == '--selftest':
    selftest(Path(sys.argv[3]))
else:
    errors, color_count, constant_count = check(CSS, ROOT)
    if errors:
        print('\n'.join(errors))
        print('改 tokens.css 后同步 colors.xml / Tokens.java')
        sys.exit(1)
    print(f'design-tokens: OK ({color_count} colors x2, {constant_count} constants)')
PY
