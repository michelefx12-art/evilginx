#!/usr/bin/env python3
import pathlib, re, sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
pl_path = root / "core/phishlet.go"

if not pl_path.exists():
    sys.exit(f"missing: {pl_path}")

s = pl_path.read_text()

if 'Type  *string `mapstructure:"type"`' in s or 'Type *string `mapstructure:"type"`' in s:
    print("[=] already dual-schema — nothing to do")
    sys.exit(0)

# ---- 1. ConfigForcePostForce: add Type field ---------------------
pat = re.compile(
    r'(type ConfigForcePostForce struct \{[^}]*?Tp\s+\*bool\s+`mapstructure:"tp"`)(\s*\})',
    re.S,
)
if not pat.search(s):
    sys.exit("phishlet.go: ConfigForcePostForce anchor not found")
s = pat.sub(r'\1\n\tType *string `mapstructure:"type"`\2', s, count=1)

# ---- 2. resolve tp from either tp or type ------------------------
pat2 = re.compile(
    r'(?P<i>[ \t]*)tp := false\n'
    r'(?P=i)if op_f\.Tp != nil \{\n'
    r'(?P=i)\ttp = \*op_f\.Tp\n'
    r'(?P=i)\}',
    re.S,
)
m = pat2.search(s)
if not m:
    sys.exit("phishlet.go: tp resolution block not found")

i = m.group('i')
repl = (
    f'{i}tp := false\n'
    f'{i}if op_f.Tp != nil {{\n'
    f'{i}\ttp = *op_f.Tp\n'
    f'{i}}}\n'
    f'{i}if op_f.Type != nil {{\n'
    f'{i}\tswitch strings.ToLower(*op_f.Type) {{\n'
    f'{i}\tcase "boolean":\n'
    f'{i}\t\ttp = true\n'
    f'{i}\tcase "string", "":\n'
    f'{i}\t\t// leave tp as-is\n'
    f'{i}\tdefault:\n'
    f'{i}\t\treturn fmt.Errorf("force_post: unknown type %q — supported: boolean, string", *op_f.Type)\n'
    f'{i}\t}}\n'
    f'{i}}}'
)
s = s[:m.start()] + repl + s[m.end():]

# ---- 3. import guards --------------------------------------------
for imp in ('"strings"', '"fmt"'):
    if imp not in s.split('\n)')[0]:
        sys.exit(f"phishlet.go: {imp} not imported — add it and rerun")

pl_path.write_text(s)
print("[+] core/phishlet.go patched — dual-schema tp / type supported")
