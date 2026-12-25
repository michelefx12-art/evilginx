#!/usr/bin/env python3
import pathlib, re, sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
hp_path = root / "core/http_proxy.go"
pl_path = root / "core/phishlet.go"

for f in (hp_path, pl_path):
    if not f.exists():
        sys.exit(f"missing: {f}")

# ==================================================================
# core/http_proxy.go
# ==================================================================
s = hp_path.read_text()

if 'EVILGINX_UA' not in s:
    sys.exit("http_proxy.go: EVILGINX_UA block not found — apply the UA patch first")

# ---- 1. make the sec-ch-* strip unconditional --------------------
needle = 'if ua := os.Getenv("EVILGINX_UA"); ua != "" {'
pos = s.find(needle)
if pos == -1:
    sys.exit("http_proxy.go: UA if-block not found")

line_start = s.rfind('\n', 0, pos) + 1
indent = s[line_start:pos]

brace = s.find('{', pos)
depth = 0
i = brace
end = None
while i < len(s):
    if s[i] == '{':
        depth += 1
    elif s[i] == '}':
        depth -= 1
        if depth == 0:
            end = i + 1
            break
    i += 1
if end is None:
    sys.exit("http_proxy.go: unbalanced braces in UA block")

new_ua = (
    f'{indent}if ua := os.Getenv("EVILGINX_UA"); ua != "" {{\n'
    f'{indent}\treq.Header.Set("User-Agent", ua)\n'
    f'{indent}}}\n'
    f'{indent}for k := range req.Header {{\n'
    f'{indent}\tlk := strings.ToLower(k)\n'
    f'{indent}\tif strings.HasPrefix(lk, "sec-ch-") {{\n'
    f'{indent}\t\treq.Header.Del(k)\n'
    f'{indent}\t}}\n'
    f'{indent}}}'
)
s = s[:line_start] + new_ua + s[end:]

# ---- 2. SetJSONVariable signature + boolean cast -----------------
old_sig = "func SetJSONVariable(body []byte, key string, value interface{}) ([]byte, error) {"
new_sig = "func SetJSONVariable(body []byte, key string, value interface{}, tp string) ([]byte, error) {"

if new_sig in s:
    print("[=] SetJSONVariable already has tp parameter")
else:
    if s.count(old_sig) != 1:
        sys.exit("http_proxy.go: SetJSONVariable signature not found exactly once")
    s = s.replace(old_sig, new_sig, 1)

    anchor = "\t\treturn nil, err\n\t}\n\tdata[key] = value"
    if s.count(anchor) != 1:
        sys.exit("http_proxy.go: SetJSONVariable body anchor not found exactly once")

    repl = (
        "\t\treturn nil, err\n"
        "\t}\n"
        '\tswitch tp {\n'
        '\tcase "boolean":\n'
        '\t\tvalue, _ = strconv.ParseBool(value.(string))\n'
        '\t}\n'
        "\tdata[key] = value"
    )
    s = s.replace(anchor, repl, 1)

    old_call = "SetJSONVariable(body, fp_f.key, fp_f.value)"
    if s.count(old_call) != 1:
        sys.exit(f"http_proxy.go: expected 1 SetJSONVariable call, found {s.count(old_call)}")
    s = s.replace(old_call, "SetJSONVariable(body, fp_f.key, fp_f.value, fp_f.tp)", 1)

hp_path.write_text(s)
print("[+] core/http_proxy.go patched")

# ==================================================================
# core/phishlet.go
# ==================================================================
p = pl_path.read_text()

if 'tp string `mapstructure:"type"`' in p:
    print("[=] core/phishlet.go already patched (tp field present)")
else:
    # ForcePostForce.tp
    pat_a = re.compile(
        r'(type ForcePostForce struct \{[^}]*?value\s+string\s+`mapstructure:"value"`)(\s*\})',
        re.S
    )
    if not pat_a.search(p):
        sys.exit("phishlet.go: ForcePostForce anchor not found")
    p = pat_a.sub(r'\1\n\ttp string `mapstructure:"type"`\2', p, count=1)

    # ConfigForcePostForce.Type
    pat_b = re.compile(
        r'(type ConfigForcePostForce struct \{[^}]*?Value\s+\*string\s+`mapstructure:"value"`)(\s*\})',
        re.S
    )
    if not pat_b.search(p):
        sys.exit("phishlet.go: ConfigForcePostForce anchor not found")
    p = pat_b.sub(r'\1\n\tType *string `mapstructure:"type"`\2', p, count=1)

    # read type in the force loop
    pat_c = re.compile(r'(?P<i>[ \t]*)f_f := ForcePostForce\{[^}]*?\}', re.S)
    m = pat_c.search(p)
    if not m:
        sys.exit("phishlet.go: ForcePostForce literal not found")

    indent2 = m.group('i')
    new_c = (
        f'{indent2}tp := "string"\n'
        f'{indent2}if op_f.Type != nil {{\n'
        f'{indent2}\tif *op_f.Type != "boolean" && *op_f.Type != "string" {{\n'
        f'{indent2}\t\treturn fmt.Errorf("force_post: unknown force type - only \'boolean\' and \'string\' (default) are currently supported")\n'
        f'{indent2}\t}}\n'
        f'{indent2}\ttp = *op_f.Type\n'
        f'{indent2}}}\n'
        f'{indent2}f_f := ForcePostForce{{\n'
        f'{indent2}\tkey:   p.paramVal(*op_f.Key),\n'
        f'{indent2}\tvalue: p.paramVal(*op_f.Value),\n'
        f'{indent2}\ttp:    p.paramVal(tp),\n'
        f'{indent2}}}'
    )
    p = p[:m.start()] + new_c + p[m.end():]

    pl_path.write_text(p)
    print("[+] core/phishlet.go patched")

print("done")
