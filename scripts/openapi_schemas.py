# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""JSON Schemas of the API's request and response bodies, read from the Rust source.

Used by scripts/doc-tables.py for schema/openapi/*.json (docs/design/rest-api-and-webhooks.md,
"Spec"). It reads the handlers' signatures (`Json<T>`, `Query<T>`, `Path<T>`, what they return) and
turns the types they name into schemas by serde's rules: rename, rename_all, default, skip,
skip_serializing_if, flatten, transparent and the four enum representations.

Rules:
  - A type whose wire form the source doesn't settle (a foreign type, `deserialize_with`) is left
    open (`{}`), never guessed.
  - Objects are never closed and enums in answers stay open: within a version the API only grows,
    and readers must ignore what they don't know (AGENTS.md rule 1).
  - Handlers that answer free-form JSON (`Json<Value>`) list the field names of their `json!({..})`
    literals, without types and without saying which are always there.
"""
import re
from collections import OrderedDict
from pathlib import Path

OPEN = {"(": ")", "[": "]", "{": "}", "<": ">"}
CLOSE = {v: k for k, v in OPEN.items()}


def blank(src: str):
    """(code, skel), both as long as `src`: comments blanked, and in `skel` string contents too."""
    code, skel = list(src), list(src)

    def wipe(a, b, both):
        for k in range(a, b):
            if src[k] != "\n":
                skel[k] = " "
                if both:
                    code[k] = " "

    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            wipe(i, j, True)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            wipe(i, j, True)
            i = j
        elif c in "rb" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")) and re.match(r'b?r#*"', src[i:i + 12]):
            hashes = re.match(r'b?r(#*)"', src[i:i + 12])
            end = src.find('"' + hashes.group(1), i + hashes.end())
            end = n if end < 0 else end
            wipe(i + hashes.end(), end, False)
            i = end + 1 + len(hashes.group(1))
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            wipe(i + 1, min(j, n), False)
            i = j + 1
        elif c == "'":
            m = re.match(r"'(\\(x..|u\{[^}]*\}|.)|[^\\'])'", src[i:i + 14])
            if m:
                wipe(i + 1, i + m.end() - 1, False)
                i += m.end()
            else:
                i += 1  # a lifetime
        else:
            i += 1
    return "".join(code), "".join(skel)


def match(skel: str, i: int) -> int:
    """Index of the bracket closing the one at `i` (counting only its own kind)."""
    o, c, depth = skel[i], OPEN[skel[i]], 0
    for k in range(i, len(skel)):
        if skel[k] == o:
            depth += 1
        elif skel[k] == c and not (c == ">" and skel[k - 1] in "-="):
            depth -= 1
            if depth == 0:
                return k
    raise ValueError(f"unbalanced {o}")


def pieces(skel: str, a: int, b: int, angles: bool = True):
    """Offsets of the comma-separated parts of skel[a:b], commas in brackets not counted."""
    out, depth, start = [], 0, a
    for k in range(a, b):
        c = skel[k]
        if c in "([{" or (angles and c == "<"):
            depth += 1
        elif c in ")]}" or (angles and c == ">" and skel[k - 1] not in "-="):
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, k))
            start = k + 1
    out.append((start, b))
    return [(x, y) for x, y in out if skel[x:y].strip()]


def docs(src: str) -> str:
    return " ".join(m.strip() for m in re.findall(r"^[ \t]*///(.*)$", src, re.M)).strip()


def sentence(text: str, limit: int = 240) -> str:
    """The first sentence of a doc comment, cut at `limit`."""
    m = re.match(r"(.+?[.!?])(?= [A-Z`(]|$)", text)
    s = m.group(1) if m else text
    return s if len(s) <= limit else s[: limit - 1].rsplit(" ", 1)[0] + "…"


def serde_attrs(attrs):
    """{name: value or True} of the `#[serde(..)]` attributes in a list of attribute texts."""
    out = {}
    for a in attrs:
        m = re.match(r"#\[\s*serde\s*\((.*)\)\s*\]$", a, re.S)
        if not m:
            continue
        for k, v in re.findall(r'(\w+)(?:\s*=\s*"([^"]*)")?', m.group(1)):
            if k == "alias":
                out.setdefault("alias", []).append(v)
            else:
                out[k] = v if v else True
    return out


class Item:
    """A struct, enum or type alias, with offsets into its module's text."""

    def __init__(self, mod, kind, name, generics, attrs, doc, body):
        self.mod, self.kind, self.name, self.generics = mod, kind, name, generics
        self.attrs, self.doc, self.body = attrs, doc, body
        self.serde = serde_attrs(attrs)
        self.derives = {d.strip().split("::")[-1] for a in attrs for m in re.findall(r"derive\s*\(([^)]*)\)", a) for d in m.split(",")}


class Module:
    def __init__(self, path, src):
        self.path = path  # ("mdm_db", "devices")
        self.src = src
        self.code, self.skel = blank(src)
        for m in reversed(list(re.finditer(r"#\[cfg\(test\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", self.skel))):
            e = match(self.skel, m.end() - 1) + 1
            gap = " " * (e - m.start())
            self.code = self.code[: m.start()] + gap + self.code[e:]
            self.skel = self.skel[: m.start()] + gap + self.skel[e:]
        self.items, self.uses, self.globs = {}, {}, []
        self._items()
        for m in re.finditer(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);", self.skel, re.M):
            self._use(re.sub(r"\s+", " ", m.group(1)).strip(), [])

    def _use(self, t, prefix):
        t = t.strip()
        b = t.find("{")
        if b >= 0:
            head = [s.strip() for s in t[:b].split("::") if s.strip()]
            for x, y in pieces(t, b + 1, match(t, b)):
                self._use(t[x:y], prefix + head)
            return
        path, _, alias = t.partition(" as ")
        segs = prefix + [s.strip() for s in path.split("::") if s.strip()]
        if not segs:
            return
        if segs[-1] == "*":
            self.globs.append(segs[:-1])
            return
        if segs[-1] == "self":
            segs = segs[:-1]
        self.uses.setdefault(alias.strip() or segs[-1], segs)

    def _before(self, start):
        """Attributes and doc text right above offset `start`."""
        attrs, i = [], start
        while True:
            j = len(self.skel[:i].rstrip())
            if j and self.skel[j - 1] == "]":
                depth, k = 0, j - 1
                while k >= 0:
                    depth += (self.skel[k] == "]") - (self.skel[k] == "[")
                    if depth == 0:
                        break
                    k -= 1
                if k > 0 and self.skel[k - 1] == "#":
                    attrs.insert(0, self.code[k - 1 : j])
                    i = k - 1
                    continue
            return attrs, docs(self.src[j:start])

    def _items(self):
        for m in re.finditer(r"(?:\bpub(?:\([^)]*\))?\s+)?\b(struct|enum|type)\s+(\w+)\s*", self.skel):
            i, generics = m.end(), []
            if i < len(self.skel) and self.skel[i] == "<":
                e = match(self.skel, i)
                generics = [self.skel[a:b].split(":")[0].strip() for a, b in pieces(self.skel, i + 1, e)]
                generics = [g for g in generics if not g.startswith("'")]
                i = e + 1
            while i < len(self.skel) and self.skel[i] not in "{(;=":
                i += 1
            if i >= len(self.skel):
                continue
            kind, name = m.group(1), m.group(2)
            if kind == "type":
                if self.skel[i] != "=":
                    continue
                body = (i + 1, self.skel.index(";", i))
            elif self.skel[i] in "{(":
                kind = "tuple" if self.skel[i] == "(" else kind
                body = (i + 1, match(self.skel, i))
            else:
                body = (i, i)
            attrs, doc = self._before(m.start())
            self.items.setdefault(name, Item(self, kind, name, generics, attrs, doc, body))

    def parts(self, a, b):
        """(attributes, doc, start offset after them, end) of each field or variant in [a, b)."""
        for x, y in pieces(self.skel, a, b):
            i, attrs = x, []
            while True:
                while i < y and self.skel[i].isspace():
                    i += 1
                if not self.skel.startswith("#[", i):
                    break
                e = match(self.skel, i + 1) + 1
                attrs.append(self.code[i:e])
                i = e
            yield attrs, docs(self.src[x:i]), i, y

    def function(self, name):
        """(parameter types by pattern, return type, body offsets) of a function, or None."""
        m = re.search(r"\bfn\s+" + re.escape(name) + r"\s*(?=[<(])", self.skel)
        if not m:
            return None
        i = m.end()
        if self.skel[i] == "<":
            i = match(self.skel, i) + 1
            i = self.skel.index("(", i)
        e = match(self.skel, i)
        params = []
        for a, b in pieces(self.skel, i + 1, e):
            depth = 0
            for k in range(a, b):
                c = self.skel[k]
                depth += (c in "([{<") - (c in ")]}>")
                if c == ":" and depth == 0 and self.skel[k + 1] != ":" and self.skel[k - 1] != ":":
                    params.append((self.skel[a:k].strip(), self.skel[k + 1 : b].strip()))
                    break
        open_ = self.skel.index("{", e)
        ret = self.skel[e + 1 : open_].strip()
        ret = re.split(r"\bwhere\b", ret)[0].strip()
        ret = ret[2:].strip() if ret.startswith("->") else "()"
        return params, ret, (open_, match(self.skel, open_))


def parse_type(t: str):
    """('path', segments, arguments) | ('tuple', items) | ('array', item) | ('other',)"""
    t = t.strip()
    while True:
        u = re.sub(r"^(&\s*('\w+\s*)?(mut\s+)?)", "", t).strip()
        if u == t:
            break
        t = u
    if not t or re.match(r"(impl|dyn)\b|\|", t):
        return ("other",)
    if t[0] == "(":
        return ("tuple", [parse_type(t[a:b]) for a, b in pieces(t, 1, match(t, 0))])
    if t[0] == "[":
        return ("array", parse_type(t[1 : match(t, 0)].split(";")[0]))
    m = re.match(r"(?:::)?([\w]+(?:\s*::\s*\w+)*)\s*", t)
    if not m:
        return ("other",)
    segs, args = re.split(r"\s*::\s*", m.group(1)), []
    if m.end() < len(t) and t[m.end()] == "<":
        args = [t[a:b].strip() for a, b in pieces(t, m.end() + 1, match(t, m.end()))]
        args = [parse_type(a) for a in args if not a.startswith("'")]
    return ("path", segs, args)


SCALARS = {
    "String": {"type": "string"},
    "str": {"type": "string"},
    "char": {"type": "string"},
    "PathBuf": {"type": "string"},
    "IpAddr": {"type": "string"},
    "bool": {"type": "boolean"},
    "f32": {"type": "number"},
    "f64": {"type": "number"},
    "Uuid": {"type": "string", "format": "uuid"},
    "DateTime": {"type": "string", "format": "date-time"},
    "NaiveDate": {"type": "string", "format": "date"},
    **{k: {"type": "integer"} for k in ("i8", "i16", "i32", "i64", "isize")},
    **{k: {"type": "integer", "minimum": 0} for k in ("u8", "u16", "u32", "u64", "usize")},
}
LISTS = {"Vec", "VecDeque", "HashSet", "BTreeSet"}
MAPS = {"HashMap", "BTreeMap", "IndexMap", "Map"}
THROUGH = {"Box", "Arc", "Rc", "Cow", "Json"}  # the last one is sqlx::types::Json


def rename(name: str, rule, variant: bool) -> str:
    """serde's rename_all for a field (snake_case in Rust) or a variant (PascalCase)."""
    if not isinstance(rule, str):
        return name
    if variant:
        snake = re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower()
    else:
        snake = name
    pascal = "".join(w[:1].upper() + w[1:] for w in snake.split("_"))
    if variant:
        pascal = name
    return {
        "lowercase": name.lower() if variant else name,
        "UPPERCASE": name.upper(),
        "snake_case": snake,
        "SCREAMING_SNAKE_CASE": snake.upper(),
        "kebab-case": snake.replace("_", "-"),
        "camelCase": pascal[:1].lower() + pascal[1:],
        "PascalCase": pascal,
    }[rule]


def nullable(s):
    if not s or (isinstance(s.get("type"), list) and "null" in s["type"]):
        return s
    if isinstance(s.get("type"), str) and "enum" not in s and "const" not in s:
        return {**s, "type": [s["type"], "null"]}
    return {"anyOf": [s, {"type": "null"}]}


class Source:
    """Every module of the server workspace, and the schemas made from their types."""

    def __init__(self, server: Path):
        self.modules = {}
        for group in ("crates", "services"):
            for crate in sorted((server / group).iterdir()):
                root = crate / "src"
                for f in sorted(root.rglob("*.rs")) if root.is_dir() else []:
                    rel = f.relative_to(root).with_suffix("").parts
                    if rel == ("main",):
                        continue
                    rel = () if rel == ("lib",) else rel[:-1] if rel[-1] == "mod" else rel
                    path = (crate.name.replace("-", "_"),) + rel
                    self.modules[path] = Module(path, f.read_text(encoding="utf-8"))
        self.reset()

    def reset(self):
        self.components = {}  # (item path, mode) -> schema

    # --- names -------------------------------------------------------------------------------

    def resolve(self, mod: Module, segs, seen=()):
        """The Item or Module a path names as written in `mod`, or None for a foreign one."""
        key = (mod.path, tuple(segs))
        if key in seen:
            return None
        seen = seen + (key,)
        first, rest = segs[0], segs[1:]
        if first == "crate":
            cur = self.modules.get(mod.path[:1])
        elif first == "self":
            cur = mod
        elif first == "super":
            cur = self.modules.get(mod.path[:-1])
        else:
            cur = self.member(mod, first, seen)
            if cur is None:
                cur = self.modules.get((first,))
        for s in rest:
            if not isinstance(cur, Module):
                return None
            cur = self.modules.get(cur.path[:-1]) if s == "super" else self.member(cur, s, seen)
        return cur

    def member(self, mod: Module, name: str, seen):
        if name in mod.items:
            return mod.items[name]
        if mod.path + (name,) in self.modules:
            return self.modules[mod.path + (name,)]
        if name in mod.uses:
            return self.resolve(mod, mod.uses[name], seen)
        for g in mod.globs:
            m = self.resolve(mod, g, seen)
            if isinstance(m, Module):
                r = self.member(m, name, seen + ((m.path, (name, "*")),)) if (m.path, (name, "*")) not in seen else None
                if r is not None:
                    return r
        return None

    # --- types -------------------------------------------------------------------------------

    def schema(self, mod: Module, t, mode: str, env=None):
        """Schema of a parsed type as `mod` writes it; `mode` is `in` (read) or `out` (written)."""
        env = env or {}
        if t[0] == "tuple":
            if not t[1]:
                return {"type": "null"}
            return {"type": "array", "prefixItems": [self.schema(mod, x, mode, env) for x in t[1]], "minItems": len(t[1]), "maxItems": len(t[1])}
        if t[0] == "array":
            return {"type": "array", "items": self.schema(mod, t[1], mode, env)}
        if t[0] == "other":
            return {}
        _, segs, args = t
        if len(segs) == 1 and segs[0] in env:
            m, a = env[segs[0]]
            return self.schema(m, a, mode)
        item = self.resolve(mod, segs)
        if isinstance(item, Item):
            return self.ref(item, [(mod, a) for a in args], mode)
        name = segs[-1]
        if name == "Option" and args:
            return nullable(self.schema(mod, args[0], mode, env))
        if name in LISTS and args:
            return {"type": "array", "items": self.schema(mod, args[0], mode, env)}
        if name in MAPS:
            s = {"type": "object"}
            if len(args) > 1:
                v = self.schema(mod, args[1], mode, env)
                if v:
                    s["additionalProperties"] = v
            return s
        if name in THROUGH and args:
            return self.schema(mod, args[0], mode, env)
        return dict(SCALARS.get(name, {}))

    def ref(self, item: Item, args, mode: str):
        if item.kind == "type":
            env = dict(zip(item.generics, args))
            return self.schema(item.mod, parse_type(item.mod.skel[slice(*item.body)]), mode, env)
        if ("Serialize" if mode == "out" else "Deserialize") not in item.derives:
            return {}
        if item.generics:
            return self.build(item, mode, dict(zip(item.generics, args)))
        key = (item.mod.path + (item.name,), mode)
        if key not in self.components:
            self.components[key] = None  # being built: a recursive type refers to itself
            self.components[key] = self.build(item, mode, {})
        return {"$ref": key}

    def build(self, item: Item, mode: str, env):
        mod, sd = item.mod, item.serde
        if item.kind == "enum":
            s = self.enum(item, mode, env)
        elif item.kind == "tuple":
            fields = [parse_type(re.sub(r"^pub(\([^)]*\))?\s+", "", mod.skel[a:b].strip())) for _, _, a, b in mod.parts(*item.body)]
            s = self.schema(mod, fields[0] if len(fields) == 1 else ("tuple", fields), mode, env)
        else:
            fields = list(self.fields(mod, *item.body, sd, mode, env))
            if "transparent" in sd and len(fields) == 1:
                s = fields[0][1]
            else:
                s = self.object(fields)
        if item.doc and "$ref" not in s:
            s = {"description": sentence(item.doc), **s}
        return s

    def fields(self, mod, a, b, container, mode, env):
        """(name, schema, required, flattened) of each named field."""
        for attrs, doc, x, y in mod.parts(a, b):
            m = re.match(r"(?:pub(?:\([^)]*\))?\s+)?(?:r#)?(\w+)\s*:(?!:)\s*", mod.skel[x:y])
            if not m:
                continue
            sd = serde_attrs(attrs)
            if "skip" in sd or ("skip_serializing" if mode == "out" else "skip_deserializing") in sd:
                continue
            t = parse_type(mod.skel[x + m.end() : y])
            own = "with" in sd or ("serialize_with" if mode == "out" else "deserialize_with") in sd
            optional = t[0] == "path" and t[1][-1] == "Option"
            # `Option<Option<T>>` with a helper tells "absent" from "null": the wire type is T or null.
            twice = optional and t[2] and t[2][0][0] == "path" and t[2][0][1][-1] == "Option"
            if own and not twice:
                s = {}
            else:
                s = self.schema(mod, t[2][0] if twice else t, mode, env)
            if "flatten" in sd:
                yield None, s, not optional, True
                continue
            name = sd.get("rename") if isinstance(sd.get("rename"), str) else rename(m.group(1), container.get("rename_all"), False)
            if mode == "out":
                required = "skip_serializing_if" not in sd
            else:
                required = not ("default" in sd or "alias" in sd or "default" in container or (optional and not own))
            if doc:
                s = {**s, "description": sentence(doc)}
            yield name, s, required, False

    def object(self, fields):
        props = OrderedDict((n, s) for n, s, _, flat in fields if not flat)
        s = {"type": "object"}
        if props:
            s["properties"] = props
        req = [n for n, _, r, flat in fields if r and not flat]
        if req:
            s["required"] = req
        # A flattened map or `Value` only says that more fields may follow, which is always so.
        more = [f for _, f, must, flat in fields if flat and must and ("$ref" in f or "properties" in f or "anyOf" in f)]
        for k, m in enumerate(more):
            # A field of the same name as one of the embedded type is written after it and wins.
            whole = self.components.get(m["$ref"]) if "$ref" in m else m
            twice = set(props) & set((whole or {}).get("properties", {}))
            if twice:
                more[k] = {
                    **whole,
                    "properties": OrderedDict((n, v) for n, v in whole["properties"].items() if n not in twice),
                    "required": [n for n in whole.get("required", []) if n not in twice],
                }
        return {"allOf": more + [s]} if more else s

    def enum(self, item: Item, mode: str, env):
        mod, sd = item.mod, item.serde
        tag, content = sd.get("tag"), sd.get("content")
        plain, shaped = [], []
        open_ = mode == "out"  # answers may carry values added later
        for attrs, doc, x, y in mod.parts(*item.body):
            v = serde_attrs(attrs)
            open_ |= "other" in v
            if "other" in v or "skip" in v or ("skip_serializing" if mode == "out" else "skip_deserializing") in v:
                continue
            m = re.match(r"(\w+)\s*", mod.skel[x:y])
            name = v.get("rename") if isinstance(v.get("rename"), str) else rename(m.group(1), sd.get("rename_all"), True)
            i = x + m.end()
            body = None
            if i < y and mod.skel[i] == "{":
                body = self.object(list(self.fields(mod, i + 1, match(mod.skel, i), v, mode, env)))
            elif i < y and mod.skel[i] == "(":
                ts = [parse_type(mod.skel[a:b]) for _, _, a, b in mod.parts(i + 1, match(mod.skel, i))]
                body = self.schema(mod, ts[0] if len(ts) == 1 else ("tuple", ts), mode, env)
            if "untagged" in sd:
                shaped.append(body if body is not None else {"type": "null"})
            elif tag:
                head = {"type": "object", "properties": {tag: {"const": name}}, "required": [tag]}
                if content:
                    if body is not None:
                        head["properties"][content] = body
                        head["required"] = [tag, content]
                elif body is not None and "properties" in body and "allOf" not in body:
                    head["properties"] = OrderedDict([(tag, {"const": name}), *body["properties"].items()])
                    head["required"] = [tag] + body.get("required", [])
                elif body:
                    head = {"allOf": [head, body]}
                if doc:
                    head = {"description": sentence(doc), **head}
                shaped.append(head)
            elif body is None:
                plain.append(name)
                if mode == "in":
                    plain += v.get("alias", [])
            else:
                shaped.append({"type": "object", "properties": {name: body}, "required": [name]})
        kinds = ([{"type": "string", "enum": plain}] if plain else []) + shaped
        if open_ and "untagged" not in sd:
            kinds.append({"type": "string"} if not shaped else {"type": "object"})
        return kinds[0] if len(kinds) == 1 else {"anyOf": kinds} if kinds else {}

    # --- handlers ----------------------------------------------------------------------------

    def handler(self, mod: Module, target: str):
        """The module and name of the function a route names, or None."""
        segs = target.split("::")
        m = self.resolve(mod, segs[:-1]) if len(segs) > 1 else mod
        if not isinstance(m, Module):
            return None
        fn = m.function(segs[-1])
        if fn is None and segs[-1] in m.uses:
            path = m.uses[segs[-1]]
            m = self.resolve(m, path[:-1]) if len(path) > 1 else None
            fn = m.function(path[-1]) if isinstance(m, Module) else None
        return (m, fn) if fn else None

    def operation(self, mod: Module, target: str, method: str, path_names):
        """{parameters, requestBody, responses} of the function behind a route."""
        found = self.handler(mod, target)
        strings = [{"type": "string"}] * len(path_names)
        out = {"path": strings, "query": [], "body": None, "responses": OrderedDict([("200", {"description": "Success."})])}
        if not found:
            return out
        m, (params, ret, body) = found
        for _, ptype in params:
            t, required = parse_type(ptype), True
            if t[0] == "path" and t[1][-1] in ("Option", "Result") and t[2]:
                t, required = t[2][0], False
            if t[0] != "path":
                continue
            name, args = t[1][-1], t[2]
            if name == "Path" and args:
                ts = args[0][1] if args[0][0] == "tuple" else [args[0]]
                if len(ts) == len(path_names):
                    out["path"] = [self.schema(m, x, "in") or {"type": "string"} for x in ts]
            elif name == "Query" and args:
                out["query"] += self.query(m, args[0])
            elif name in ("Json", "Form") and args:
                kind = "application/json" if name == "Json" else "application/x-www-form-urlencoded"
                out["body"] = {"required": required, "content": {kind: {"schema": self.schema(m, args[0], "in")}}}
            elif name in ("Bytes", "Body", "Request") and method in ("POST", "PUT", "PATCH"):
                out["body"] = {"required": required, "content": {"application/octet-stream": {}}}
        out["responses"] = self.responses(m, parse_type(ret), body)
        return out

    def query(self, mod: Module, t):
        """Query parameters from the fields of the type in `Query<T>`."""
        item = self.resolve(mod, t[1]) if t[0] == "path" else None
        if not isinstance(item, Item) or item.kind != "struct":
            return []
        out = []
        for attrs, _, x, y in item.mod.parts(*item.body):
            if "flatten" in serde_attrs(attrs):
                out += self.query(item.mod, parse_type(item.mod.skel[x:y].split(":", 1)[1]))
        for name, s, required, flat in self.fields(item.mod, *item.body, item.serde, "in", {}):
            if flat:
                continue
            s = dict(s)
            p = OrderedDict([("name", name), ("in", "query"), ("required", required)])
            if "description" in s:
                p["description"] = s.pop("description")
            if isinstance(s.get("type"), list):  # a query has no null: leave the parameter out
                s["type"] = next(x for x in s["type"] if x != "null")
            elif len(s.get("anyOf", [])) == 2 and s["anyOf"][1] == {"type": "null"}:
                s = s["anyOf"][0]
            p["schema"] = s
            out.append(p)
        return out

    def responses(self, mod: Module, t, body):
        skel = mod.skel[slice(*body)]
        while t[0] == "path" and t[1][-1] in ("ApiResult", "Result") and t[2]:
            t = t[2][0]
        parts = t[1] if t[0] == "tuple" else [t]
        names = [p[1][-1] if p[0] == "path" else "" for p in parts]
        codes = ["200"]
        if "StatusCode" in names:
            found = re.findall(r"Ok\(\s*\(?\s*(?:[\w]+::)*StatusCode::(\w+)", skel) or re.findall(r"StatusCode::(\w+)", skel)
            codes = sorted({CODES[c] for c in found if c in CODES}) or ["2XX"]
        if names and names[-1] == "Json" and parts[-1][2]:
            inner = parts[-1][2][0]
            s = self.schema(mod, inner, "out")
            if inner[0] == "path" and inner[1][-1] == "Value" and not s:
                s = self.literal(mod, body)
            answer = {"description": "Success.", "content": {"application/json": {"schema": s}}}
            return OrderedDict((c, answer if c != "204" else {"description": "Success, no body."}) for c in codes)
        if names == ["Held"] and parts[0][2]:
            # mdm-api `key_approval::Held<T>`: done with one of the function's codes, or 202 with the
            # request that waits for a second admin.
            def answer(t, text):
                return {"description": text, "content": {"application/json": {"schema": self.schema(mod, t, "out")}}}

            found = sorted({CODES[c] for c in re.findall(r"StatusCode::(\w+)", skel) if c in CODES}) or ["200"]
            out = OrderedDict((c, answer(parts[0][2][0], "Success.")) for c in found)
            out["202"] = answer(parse_type("crate::key_approval::WaitingAnswer"), "Waits for a second admin.")
            return out
        if names == ["RoleHeld"] and parts[0][2]:
            # mdm-api `role_approval::RoleHeld<T>`: done with one of the function's codes, or 202 with
            # the request that waits for a second admin.
            def held(t, text):
                return {"description": text, "content": {"application/json": {"schema": self.schema(mod, t, "out")}}}

            found = sorted({CODES[c] for c in re.findall(r"StatusCode::(\w+)", skel) if c in CODES}) or ["200"]
            out = OrderedDict((c, held(parts[0][2][0], "Success.") if c != "204" else {"description": "Success, no body."}) for c in found)
            out["202"] = held(parse_type("crate::role_approval::RoleWaiting"), "Waits for a second admin.")
            return out
        if names == ["StatusCode"] or t == ("tuple", []):
            return OrderedDict((c, {"description": "Success, no body."}) for c in codes)
        # A hand-made answer: its status codes as far as the function names them.
        found = {CODES[c] for c in re.findall(r"StatusCode::(\w+)", skel) if c in CODES}
        if re.search(r"\bRedirect\b|StatusCode::(FOUND|SEE_OTHER|TEMPORARY_REDIRECT)|\bLOCATION\b", skel):
            return OrderedDict([("2XX", {"description": "Success."}), ("3XX", {"description": "Redirect."})])
        return OrderedDict((c, {"description": "Success."}) for c in sorted(found | {"2XX"}))

    def literal(self, mod: Module, body):
        """What the `Json(json!({..}))` answers of a function say: their field names."""
        skel, names, n = mod.skel, OrderedDict(), 0
        for m in re.finditer(r"\bJson\(\s*(?:serde_json::)?json!\(\s*\{", skel[slice(*body)]):
            n += 1
            i = body[0] + m.end() - 1
            for a, b in pieces(skel, i + 1, match(skel, i), angles=False):
                k = re.match(r'\s*"([^"]*)"\s*:', mod.code[a:b])
                if k:
                    names[k.group(1)] = {}
        if not names:
            return {}
        s = {"description": "Field names only; their types are not described.", "properties": names}
        if n == len(re.findall(r"\bJson\(", skel[slice(*body)])):
            s = {"type": "object", **s}
        return s

    # --- components --------------------------------------------------------------------------

    def finish(self, doc):
        """Name the components used in `doc`, point every `$ref` at them and add them to it."""
        names = {}
        for (path, mode) in self.components:
            name = ".".join((path[0].removeprefix("mdm_"),) + path[1:])
            other = self.components.get((path, "out" if mode == "in" else "in"))
            names[(path, mode)] = name + ("-Input" if mode == "in" and other is not None else "")

        def walk(x):
            if isinstance(x, dict):
                return OrderedDict((k, "#/components/schemas/" + names[v] if k == "$ref" and isinstance(v, tuple) else walk(v)) for k, v in x.items())
            if isinstance(x, (list, tuple)):
                return [walk(v) for v in x]
            return x

        doc = walk(doc)
        made = {names[k]: walk(s) for k, s in self.components.items()}
        doc["components"]["schemas"] = OrderedDict(sorted({**doc["components"]["schemas"], **made}.items()))
        self.reset()
        return prune(doc)


CODES = {"OK": "200", "CREATED": "201", "ACCEPTED": "202", "NO_CONTENT": "204", "PARTIAL_CONTENT": "206"}


def prune(doc):
    """Drop the components no operation of `doc` refers to, directly or through another one."""
    prefix = "#/components/schemas/"
    schemas = doc["components"]["schemas"]
    used, todo = set(), [doc["paths"]]
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            r = x.get("$ref")
            if isinstance(r, str) and r.startswith(prefix) and r[len(prefix):] not in used:
                used.add(r[len(prefix):])
                todo.append(schemas[r[len(prefix):]])
            todo += list(x.values())
        elif isinstance(x, list):
            todo += x
    doc["components"]["schemas"] = OrderedDict((k, v) for k, v in schemas.items() if k in used)
    return doc
