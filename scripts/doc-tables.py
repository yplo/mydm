#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""API routing and plugin map of MyDM, read from the code.

Generated tables, each between `<!-- name:begin -->` and `<!-- name:end -->` markers:
  routes        every HTTP route of a service (path, methods, handler module and, for mdm-api,
                the RBAC permission from rbac::required()), in server/services/<svc>/README.md
  route-areas   routes grouped by area and service, in ARCHITECTURE.md
  plugins       every setting type: schema, majors, platforms, the agent code that applies it
                (Rust plugin or Android backend) and the mdm-api modules that handle it, in
                ARCHITECTURE.md

and the OpenAPI documents schema/openapi/*.json (bodies and answers: openapi_schemas.py).

  python3 scripts/doc-tables.py            print the tables
  python3 scripts/doc-tables.py --write    update the tables in the files
  python3 scripts/doc-tables.py --check    fail if a table is out of date (CI)
"""
import json
import os
import re
import sys
from collections import OrderedDict
from pathlib import Path

import openapi_schemas

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ROOT / "server" / "services"

# Where each router file's paths are mounted (nest prefixes the parser can't see).
PREFIX = {
    ("mdm-api", "lib.rs:v1"): "/api/v1",
    ("mdm-device", "lib.rs:v1"): "/device/v1",
    ("mdm-device", "wsus.rs"): "/wsus/v1 and /",
    ("mdm-device", "boot.rs"): "",
}
METHODS = ("get", "post", "put", "patch", "delete", "head")


def path_constants():
    """`const NAME: &str = "/..."` anywhere in the server workspace (route paths by name)."""
    consts = {}
    for f in (ROOT / "server").rglob("*.rs"):
        if "target" in f.parts:
            continue
        for m in re.finditer(r'const\s+(\w+)\s*:\s*&str\s*=\s*"(/[^"]*)"', f.read_text(encoding="utf-8")):
            consts.setdefault(m.group(1), m.group(2))
    return consts


CONSTS = None


def without_tests(src: str) -> str:
    """Drop `#[cfg(test)]` modules (fake routers in tests are not routes)."""
    i = src.find("#[cfg(test)]")
    return src if i < 0 else src[:i]


def split_routes(src: str):
    """Yield (path, handler text, fn name it sits in) for every .route(...) call."""
    global CONSTS
    if CONSTS is None:
        CONSTS = path_constants()
    fn_at = [(m.start(), m.group(1)) for m in re.finditer(r"\bfn\s+(\w+)\s*[<(]", src)]
    for m in re.finditer(r"\.route\(\s*", src):
        i = m.end()
        pm = re.match(r'"([^"]+)"\s*,', src[i:])
        cm = None if pm else re.match(r"(?:\w+::)*([A-Z_][A-Z0-9_]*)\s*,", src[i:])
        if pm:
            path, j = pm.group(1), i + pm.end()
        elif cm and cm.group(1) in CONSTS:
            path, j = CONSTS[cm.group(1)], i + cm.end()
        else:
            continue
        depth, k = 1, j
        while k < len(src) and depth:
            c = src[k]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            k += 1
        owner = ""
        for pos, name in fn_at:
            if pos < m.start():
                owner = name
        yield path, src[j : k - 1], owner


def permissions():
    """Path -> permission text from mdm-api's `rbac::required()` match (e.g. `group.view` (GET),
    `group.edit` (others)). Routes missing from it are refused with 403."""
    src = (SERVICES / "mdm-api" / "src" / "rbac.rs").read_text(encoding="utf-8")
    a = src.index("pub fn required(")
    a = src.index("match path {", a) + len("match path {")
    depth, k = 1, a
    while depth:
        depth += {"{": 1, "}": -1}.get(src[k], 0)
        k += 1
    block = src[a : k - 1]
    # An arm: one or more "path" alternatives, an optional guard, `=>`, then its body.
    # Comments may sit between the alternatives.
    arm = re.compile(r'((?:\s*(?://[^\n]*\n\s*)*\|?\s*"/[^"]+")+)\s*(if\s+!?get\s*)?=>')
    perms = {}
    starts = list(arm.finditer(block))
    for n, m in enumerate(starts):
        body = block[m.end() : starts[n + 1].start() if n + 1 < len(starts) else len(block)]
        values = re.findall(r'"([a-z_]+(?:\.[a-z_]+)*)"', body)
        guard = (m.group(2) or "").strip()
        if "if get" in body and len(values) == 2:
            text = f"`{values[0]}` (GET), `{values[1]}` (others)"
        elif values:
            text = ", ".join(f"`{v}`" for v in dict.fromkeys(values))
        else:
            continue
        if guard == "if !get":
            text += " (not GET)"
        elif guard == "if get":
            text += " (GET)"
        for p in re.findall(r'"(/[^"]+)"', m.group(1)):
            perms[p] = perms[p] + "; " + text if p in perms else text
    return perms


def handlers(text: str, with_target: bool = False):
    out = []
    for m in re.finditer(r"\b(" + "|".join(METHODS) + r")\(\s*([\w:]+|\|)", text):
        method, target = m.group(1).upper(), m.group(2)
        module = target.split("::")[0] if "::" in target else "(inline)"
        out.append((method, module, target) if with_target else (method, module))
    return out


def collect():
    services = OrderedDict()
    for svc in sorted(p.name for p in SERVICES.iterdir() if (p / "src").is_dir()):
        rows = []
        for f in sorted((SERVICES / svc / "src").glob("*.rs"), key=posix):
            src = without_tests(f.read_text(encoding="utf-8"))
            for path, text, owner in split_routes(src):
                key = (svc, f"{f.name}:{owner}") if (svc, f"{f.name}:{owner}") in PREFIX else (svc, f.name)
                prefix = PREFIX.get(key, "")
                if prefix == "/wsus/v1 and /":
                    full = "/wsus/v1" + path + " (also at " + path + ")"
                elif prefix and not path.startswith(prefix + "/"):
                    full = prefix + path
                else:
                    full = path
                hs = handlers(text)
                methods = "/".join(OrderedDict.fromkeys(h[0] for h in hs)) or "ANY"
                mods = ", ".join(OrderedDict.fromkeys(h[1] if h[1] != "(inline)" else f.stem for h in hs)) or f.stem
                rows.append((full, methods, mods, f.name))
        if rows:
            services[svc] = rows
    return services


def area(path: str) -> str:
    p = re.sub(r" \(also at .*\)$", "", path)
    parts = [x for x in p.split("/") if x]
    if p.startswith("/api/v1/") or p.startswith("/device/v1/"):
        return "/" + "/".join(parts[:3])
    if p.startswith("/wsus/v1"):
        return "/wsus/v1"
    return "/" + "/".join(parts[:2]) if parts else "/"


def is_public(path: str) -> bool:
    """mdm-api routes outside the sign-in gate (lib.rs `router`)."""
    return path.startswith(("/api/v1/auth/", "/api/v1/setup/wizard")) or path == "/api/v1/openapi.json"


def table(rows, perms=None):
    if perms is None:
        lines = ["| Path | Methods | Handler module |", "| --- | --- | --- |"]
        for full, methods, mods, _ in rows:
            lines.append(f"| `{full}` | {methods} | `{mods}` |")
        return "\n".join(lines)
    lines = ["| Path | Methods | Handler module | Permission |", "| --- | --- | --- | --- |"]
    for full, methods, mods, _ in rows:
        if is_public(full) or not full.startswith("/api/v1/"):
            perm = "public"
        else:
            perm = perms.get(full, "**none: refused (403)**")
        lines.append(f"| `{full}` | {methods} | `{mods}` | {perm} |")
    return "\n".join(lines)


def area_table(services):
    lines = ["| Service | Path area | Routes | Handler modules |", "| --- | --- | --- | --- |"]
    for svc, rows in services.items():
        groups = OrderedDict()
        for full, _, mods, _ in sorted(rows, key=lambda r: area(r[0])):
            g = groups.setdefault(area(full), [0, OrderedDict()])
            g[0] += 1
            for m in mods.split(", "):
                g[1][m] = None
        for a, (n, mods) in groups.items():
            lines.append(f"| `{svc}` | `{a}` | {n} | {', '.join('`' + m + '`' for m in mods)} |")
    return "\n".join(lines)


AGENT = ROOT / "agent" / "mdm-agent" / "src"
ANDROID = ROOT / "android" / "app" / "src" / "main" / "java"
API_SRC = SERVICES / "mdm-api" / "src"


TYPE_RE = r"(?:android|desktop|windows|linux|freebsd|mdm)\.[a-z0-9_]+(?:@\d+)?"
_TYPE_CONSTS = None


def type_constants():
    """(file stem, NAME) -> setting type for every `const NAME: &str = "<type>"` in Rust code."""
    global _TYPE_CONSTS
    if _TYPE_CONSTS is None:
        _TYPE_CONSTS = {}
        for base in (ROOT / "server", ROOT / "agent", ROOT / "ui"):
            for f in base.rglob("*.rs"):
                if "target" in f.parts:
                    continue
                for m in re.finditer(r'const\s+(\w+)\s*:\s*&str\s*=\s*"(' + TYPE_RE + r')"', f.read_text(encoding="utf-8")):
                    stem = f.stem if f.stem not in ("mod", "lib") else f.parent.name
                    _TYPE_CONSTS[(stem, m.group(1))] = m.group(2).split("@")[0]
    return _TYPE_CONSTS


def resolve_type(expr: str, file: Path):
    """A string literal, `NAME` defined in the same file, or `module::NAME`."""
    expr = expr.strip()
    lit = re.fullmatch(r'"(' + TYPE_RE + r')"', expr)
    if lit:
        return lit.group(1).split("@")[0]
    parts = expr.split("::")
    name = parts[-1]
    stem = parts[-2] if len(parts) > 1 else (file.stem if file.stem not in ("mod", "lib") else file.parent.name)
    found = type_constants().get((stem, name))
    if found:
        return found
    # An imported name (`use mdm_core::compliance::{…, SETTING_NAME}`): the module it comes from.
    src = file.read_text(encoding="utf-8")
    word = r"(?<!\w)" + re.escape(name) + r"(?!\w)"
    use = re.search(r"use\s+[\w:]*?(\w+)::(?:\{[^}]*" + word + r"[^}]*\}|" + word + r"\s*;)", src)
    if use and (use.group(1), name) in type_constants():
        return type_constants()[(use.group(1), name)]
    # Otherwise accept it when only one constant has that name.
    values = {v for (s, n), v in type_constants().items() if n == name}
    return values.pop() if len(values) == 1 else None


def rust_plugins():
    """Setting type -> (agent module, majors, platforms) from `impl Plugin for X` blocks."""
    out = {}
    for f in sorted(AGENT.rglob("*.rs"), key=posix):
        src = without_tests(f.read_text(encoding="utf-8"))
        for m in re.finditer(r"impl\s+(?:crate::plugins::)?Plugin\s+for\s+(\w+)", src):
            body = src[m.end() : m.end() + 1500]
            expr = re.search(r"fn name\(&self\)[^{]*\{\s*([^}]+?)\s*\}", body)
            tname = resolve_type(expr.group(1), f) if expr else None
            if not tname:
                continue
            name = re.match(r"(.*)", tname)
            majors = re.search(r"fn majors\(&self\)[^{]*\{\s*&\[([^\]]*)\]", body)
            plats = re.search(r"fn platforms\(&self\)[^{]*\{\s*&\[([^\]]*)\]", body)
            module = str(f.relative_to(AGENT)).replace("\\", "/")
            out[name.group(1)] = (
                f"{module} `{m.group(1)}`",
                (majors.group(1).replace(" ", "") if majors else ""),
                ", ".join(p.strip().split("::")[-1] for p in plats.group(1).split(",") if p.strip()) if plats else "",
            )
    return out


def java_users(type_name: str):
    """Android classes that name the setting type (DpcBackend's switch and the managers)."""
    hits = []
    for f in sorted(ANDROID.rglob("*.java"), key=posix):
        if f'"{type_name}"' in f.read_text(encoding="utf-8"):
            hits.append(f.stem)
    return hits


def api_users(type_name: str):
    """mdm-api modules that name the setting type, as a literal or through a constant that holds
    it (publish-time fields, rollout, managed policies)."""
    names = [k for k, v in type_constants().items() if v == type_name]
    hits = []
    for f in sorted(API_SRC.glob("*.rs"), key=posix):
        src = without_tests(f.read_text(encoding="utf-8"))
        found = re.search(r'"' + re.escape(type_name) + r'(@\d+)?"', src)
        for stem, name in names:
            if found:
                break
            if re.search(r"\b" + re.escape(stem) + r"::" + name + r"\b", src) or (
                stem == f.stem and re.search(r"\b" + name + r"\b", src)
            ):
                found = True
        if found:
            hits.append(f.stem)
    return hits


def plugin_table():
    plugins = rust_plugins()
    lines = [
        "| Setting type | Platforms | Applied by | Server side (`mdm-api`) |",
        "| --- | --- | --- | --- |",
    ]
    for schema in sorted((ROOT / "schema" / "settings").glob("*.schema.json"), key=posix):
        full = schema.name[: -len(".schema.json")]
        name = full.split("@")[0]
        declared = json.loads(schema.read_text(encoding="utf-8")).get("x-platforms") or []
        plats = ", ".join(p.capitalize() for p in declared) or "all"
        agents = []
        if name in plugins:
            module, cls = plugins[name][0].split(" ", 1)
            agents.append(f"Rust agent `{module}` ({cls})")
        java = java_users(name)
        if java:
            agents.append("Android " + ", ".join(f"`{c}`" for c in java))
        api = api_users(name)
        lines.append(
            f"| `{full}` | {plats} | {'; '.join(agents) or 'no agent yet'} | "
            f"{', '.join('`' + a + '`' for a in api) or 'schema validation only'} |"
        )
    return "\n".join(lines)


# README.md per module -> the source files its Modules table lists (paths relative to the repo).
MODULES = OrderedDict(
    [(f"server/services/{p.name}", [f"server/services/{p.name}/src/**/*.rs"]) for p in sorted(SERVICES.iterdir()) if p.is_dir()]
    + [(f"server/crates/{p.name}", [f"server/crates/{p.name}/src/**/*.rs"]) for p in sorted((ROOT / "server" / "crates").iterdir()) if p.is_dir()]
    + [(f"server/tools/{p.name}", [f"server/tools/{p.name}/src/**/*.rs"]) for p in sorted((ROOT / "server" / "tools").iterdir()) if p.is_dir()]
    + [
        ("ui/mdm-ui-core", ["ui/mdm-ui-core/src/**/*.rs"]),
        ("ui/mdm-tray", ["ui/mdm-tray/src/**/*.rs", "ui/mdm-tray/src/store/*.js"]),
        ("ui/mdm-user-sync", ["ui/mdm-user-sync/src/**/*.rs"]),
        ("ui/mdm-credprov", ["ui/mdm-credprov/src/**/*.rs"]),
        ("ui/mdm-store", ["ui/mdm-store/*.cpp", "ui/mdm-store/*.ps1"]),
        ("agent/mdm-agent", ["agent/mdm-agent/src/**/*.rs"]),
        ("agent/pam-mydm", ["agent/pam-mydm/src/**/*.rs"]),
        ("agent/mdm-ebpf", ["agent/mdm-ebpf/src/**/*.rs", "agent/mdm-ebpf/*.sh"]),
        ("agent/mdm-ebpf-common", ["agent/mdm-ebpf-common/src/**/*.rs"]),
        ("agent/packaging", ["agent/packaging/*.sh", "agent/packaging/*.py", "agent/packaging/*.ps1", "agent/packaging/*.Containerfile", "agent/packaging/*.wxs"]),
        ("android/core", ["android/core/src/main/java/**/*.java"]),
        ("android/app", ["android/app/src/main/java/**/*.java"]),
    ]
)
SPDX = ("SPDX-FileCopyrightText", "SPDX-License-Identifier", "Additional terms apply")


def first_sentence(text: str, limit: int = 240) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    m = re.search(r"(?<=[.!?])\s+(?=[A-Z(`\"*])", text)
    s = text[: m.start()] if m else text
    if len(s) > limit:
        s = s[: limit].rsplit(" ", 1)[0] + " …"
    return s.replace("|", "\\|")


def describe(path: Path) -> str:
    """The file's own description: Rust `//!` lines, the first Javadoc block, or the comment lines
    under the licence header of other files."""
    src = path.read_text(encoding="utf-8", errors="replace")
    lines = src.split("\n")
    if path.suffix == ".rs":
        doc, started = [], False
        for line in lines:
            t = line.strip()
            if t.startswith("//!"):
                doc.append(t[3:].strip())
                started = True
            elif started and t:
                break
            elif started and not t:
                if doc:
                    break
        if doc:
            # The first paragraph only.
            para = []
            for d in doc:
                if not d and para:
                    break
                para.append(d)
            return first_sentence(" ".join(para))
        if path.name == "main.rs":
            return "Binary entry point: reads the environment and starts the program."
        return ""
    if path.suffix == ".java":
        m = re.search(r"/\*\*(.*?)\*/\s*(?:@\w+(?:\([^)]*\))?\s*(?://[^\n]*\s*)?)*(?:public|final|abstract|class|interface|enum)", src, re.S)
        if m:
            body = " ".join(l.strip().lstrip("*").strip() for l in m.group(1).split("\n"))
            body = re.sub(r"\{@(?:code|link) ([^}]*)\}", r"`\1`", body)
            return first_sentence(body)
        return ""
    if path.suffix == ".py":
        m = re.search(r'^[ \t]*(?:"""|\'\'\')(.*?)(?:"""|\'\'\')', src, re.S | re.M)
        if m:
            return first_sentence(m.group(1).split("\n\n")[0])
    if path.suffix in (".wxs", ".xml", ".html"):
        for m in re.finditer(r"<!--(.*?)-->", src, re.S):
            if not any(k in m.group(1) for k in SPDX):
                return first_sentence(m.group(1))
        return ""
    # Line comments of the file's own language, under the licence header.
    mark = "//" if path.suffix in (".cpp", ".h", ".js", ".ts", ".c") else "#"
    out = []
    for line in lines:
        t = line.strip()
        if t.startswith("#!") or (not t and not out):
            continue
        if not t.startswith(mark) or (mark == "#" and t.startswith("#include")):
            if out:
                break
            continue
        body = t[len(mark):].strip()
        if any(k in body for k in SPDX):
            continue
        if not body:
            if out:
                break
            continue
        out.append(body)
    return first_sentence(" ".join(out)) if out else ""


def posix(p):
    """Sort key for paths that is the same on every OS (Windows compares paths without case)."""
    return p.as_posix()


def module_table(globs):
    rows = []
    for g in globs:
        for f in sorted(ROOT.glob(g), key=posix):
            if "target" in f.parts or "tests" in f.parts or f.name == "tests.rs" or f.stem == "pch":
                continue
            rows.append((f, describe(f)))
    base = os.path.commonpath([str(f.parent) for f, _ in rows]) if rows else ""
    lines = ["| File | What it holds |", "| --- | --- |"]
    for f, d in rows:
        rel = os.path.relpath(f, base).replace("\\", "/")
        lines.append(f"| `{rel}` | {d or '—'} |")
    return "\n".join(lines)


OPENAPI = ROOT / "schema" / "openapi"
SOURCE = None


def source_code():
    """The server's Rust source, parsed once."""
    global SOURCE
    if SOURCE is None:
        SOURCE = openapi_schemas.Source(ROOT / "server")
    return SOURCE


def handler_doc(svc: str, route_file: Path, target: str) -> str:
    """First sentence of the handler function's `///` comment ('' when there is none)."""
    if "::" in target:
        parts = target.split("::")
        mod, name = parts[-2], parts[-1]
        src_dir = SERVICES / svc / "src"
        cands = [src_dir / f"{mod}.rs", src_dir / mod / "mod.rs"]
        f = next((c for c in cands if c.exists()), None)
    else:
        f, name = route_file, target
    if f is None or target == "|":
        return ""
    src = f.read_text(encoding="utf-8")
    m = re.search(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+" + re.escape(name) + r"\b", src, re.M)
    if not m:
        return ""
    lines = src[: m.start()].rstrip("\n").split("\n")
    doc = []
    for line in reversed(lines):
        t = line.strip()
        if t.startswith("#["):
            continue
        if t.startswith("///"):
            doc.insert(0, t[3:].strip())
            continue
        break
    if not doc:
        return ""
    # Many comments open with the route itself, which the document already says.
    route = r"`(?:" + "|".join(m.upper() for m in METHODS) + r")(?:\|[A-Z]+)* [^`]*`\s*(?:\([^)]*\)\s*)?(?::|\.|$)\s*"
    text = re.sub("^" + route, "", " ".join(doc))
    text = first_sentence(text, 200) if text else ""
    return text[:1].upper() + text[1:]


def openapi_doc(svc: str, base: str, title: str, perms):
    """OpenAPI 3.1 document of one versioned router, from the routes in the code (paths, methods,
    path and query parameters, bodies and answers, handler names and doc comments, mdm-api's
    permissions). Errors are always `Error`."""
    source = source_code()
    paths = OrderedDict()
    seen = set()
    for f in sorted((SERVICES / svc / "src").glob("*.rs"), key=posix):
        src = without_tests(f.read_text(encoding="utf-8"))
        for path, text, owner in split_routes(src):
            key = (svc, f"{f.name}:{owner}") if (svc, f"{f.name}:{owner}") in PREFIX else (svc, f.name)
            prefix = PREFIX.get(key, "")
            full = path if (not prefix or path.startswith(prefix + "/")) else prefix + path
            if not full.startswith(base + "/") and full != base:
                continue
            item = paths.setdefault(full, OrderedDict())
            params = re.findall(r"\{(\w+)\}", full)
            for method, _module, target in handlers(text, True):
                op_id = (target if target != "|" else f.stem + "_inline").replace("::", ".")
                n, base_id = 2, op_id
                while op_id in seen:
                    op_id, n = f"{base_id}_{n}", n + 1
                seen.add(op_id)
                op = OrderedDict()
                op["operationId"] = op_id
                summary = handler_doc(svc, f, target)
                if summary:
                    op["summary"] = summary
                op["tags"] = [area(full)]
                module = (svc.replace("-", "_"),) + (() if f.stem in ("lib", "main") else (f.stem,))
                shape = source.operation(source.modules[module], target, method, params)
                parameters = [
                    {"name": p, "in": "path", "required": True, "schema": s} for p, s in zip(params, shape["path"])
                ] + shape["query"]
                if parameters:
                    op["parameters"] = parameters
                if shape["body"]:
                    op["requestBody"] = shape["body"]
                op["responses"] = {
                    **shape["responses"],
                    "default": {"description": "Error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                }
                if perms is not None:
                    public = is_public(full)
                    op["x-mydm-permission"] = "public" if public else perms.get(full, "none (refused)").replace("`", "")
                    if public:
                        op["security"] = []
                item[method.lower()] = op
    doc = OrderedDict()
    doc["openapi"] = "3.1.0"
    doc["info"] = {
        "title": title,
        "version": base.rsplit("/", 1)[-1],
        "description": "Generated by scripts/doc-tables.py from the routers in "
        + f"server/services/{svc}; do not edit. Additive changes only within a version (AGENTS.md rule 1).",
        "license": {"name": "LGPL-3.0-only", "identifier": "LGPL-3.0-only"},
    }
    doc["servers"] = [{"url": "/"}]
    doc["security"] = [{"bearer": []}]
    doc["paths"] = OrderedDict(sorted(paths.items()))
    doc["components"] = {
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "schemas": {
            "Error": {
                "type": "object",
                "properties": {
                    "error": {
                        "type": "object",
                        "properties": {"code": {"type": "string"}, "message": {"type": "string"}},
                        "required": ["code"],
                    }
                },
            }
        },
    }
    return json.dumps(source.finish(doc), indent=1, ensure_ascii=False) + "\n"


def public_part(text: str) -> str:
    """The document shown to callers without a credential: public operations only."""
    doc = json.loads(text, object_pairs_hook=OrderedDict)
    paths = OrderedDict()
    for p, item in doc["paths"].items():
        ops = OrderedDict((m, o) for m, o in item.items() if o.get("x-mydm-permission") == "public")
        if ops:
            paths[p] = ops
    doc["paths"] = paths
    doc["info"]["description"] += " Public part: sign in for the full description."
    return json.dumps(openapi_schemas.prune(doc), indent=1, ensure_ascii=False) + "\n"


def openapi_files(perms):
    full = openapi_doc("mdm-api", "/api/v1", "MyDM admin API", perms)
    return [
        (OPENAPI / "api-v1.json", full),
        (OPENAPI / "api-v1-public.json", public_part(full)),
        (OPENAPI / "device-v1.json", openapi_doc("mdm-device", "/device/v1", "MyDM device API", None)),
    ]


def replace_block(text: str, name: str, body: str):
    begin, end = f"<!-- {name}:begin -->", f"<!-- {name}:end -->"
    if begin not in text or end not in text:
        return None
    a = text.index(begin) + len(begin)
    b = text.index(end)
    return text[:a] + "\n" + body + "\n" + text[b:]


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "--print"
    services = collect()
    perms = permissions()
    targets = [
        (SERVICES / svc / "README.md", "routes", table(rows, perms if svc == "mdm-api" else None))
        for svc, rows in services.items()
    ]
    targets.append((ROOT / "ARCHITECTURE.md", "route-areas", area_table(services)))
    targets.append((ROOT / "ARCHITECTURE.md", "plugins", plugin_table()))
    for module, globs in MODULES.items():
        targets.append((ROOT / module / "README.md", "modules", module_table(globs)))
    if mode == "--modules":
        for module, globs in MODULES.items():
            print(f"## {module}\n{module_table(globs)}\n")
        return 0
    if mode == "--print":
        for svc, rows in services.items():
            print(f"## {svc} ({len(rows)} routes)\n{table(rows, perms if svc == 'mdm-api' else None)}\n")
        print(f"## Setting types\n{plugin_table()}\n")
        return 0
    stale = []
    for path, body in openapi_files(perms):
        if not path.exists() or path.read_text(encoding="utf-8") != body:
            if mode == "--write":
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8", newline="\n")
                print(f"updated {path.relative_to(ROOT)}")
            else:
                stale.append(f"{path.relative_to(ROOT)}: out of date (python3 scripts/doc-tables.py --write)")
    for path, name, body in targets:
        if not path.exists():
            stale.append(f"{path.relative_to(ROOT)}: missing")
            continue
        old = path.read_text(encoding="utf-8")
        new = replace_block(old, name, body)
        if new is None:
            stale.append(f"{path.relative_to(ROOT)}: no {name} markers")
        elif new != old:
            if mode == "--write":
                path.write_text(new, encoding="utf-8", newline="\n")
                print(f"updated {path.relative_to(ROOT)}")
            else:
                stale.append(f"{path.relative_to(ROOT)}: generated table out of date (python3 scripts/doc-tables.py --write)")
    for s in stale:
        print(s)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
