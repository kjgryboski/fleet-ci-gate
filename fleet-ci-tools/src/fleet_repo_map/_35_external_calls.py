# --- DEFER: _30_external ---
# Source expressions are transient. Only normalized paths, tables and exported
# client bindings survive in the graph, never origins, query strings or headers.
_EXTERNAL_SOURCE_EXTS = (".ts", ".tsx", ".js", ".mjs", ".swift", ".py", ".ps1", ".go")
_EXTERNAL_MAX_BYTES = 256 * 1024
_ENV_SERVICE = {prefix: svc for svc, config in FLEET_SERVICE_REGISTRY.items()
                for prefix in config["env_prefixes"]}
_HOST_SERVICE = {host: svc for svc, config in FLEET_SERVICE_REGISTRY.items() for host in config["hosts"]}
_SUPABASE_ENV = {prefix + "_SUPABASE_URL": svc for prefix, svc in _ENV_SERVICE.items()}
_FLEET_ENV_NAME = re.compile(r"(" + "|".join(map(re.escape, sorted(_ENV_SERVICE, key=len, reverse=True))) + r")(?:_[A-Z0-9]+)*_(?:URL|ORIGIN)")
_ENV_MARK = "\x00env:"
_TABLE_LITERAL = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", re.ASCII)


def _external_source(rel: str, text: str) -> bool:
    if not rel.endswith(_EXTERNAL_SOURCE_EXTS) or len(text) > _EXTERNAL_MAX_BYTES:
        return False
    low = rel.lower()
    if (_is_test_file(rel) or _is_nonprod_fixture_file(rel) or _in_archive_snapshot(rel)
            or low.endswith(".d.ts") or re.search(r"(?:^|\.)(?:test|spec)\.", low.rsplit("/", 1)[-1])
            or any(d in {"docs", "e2e", "fixtures", "__mocks__", "archive", "archives", "__snapshots__"}
                   for d in low.split("/")[:-1])):
        return False
    return text.isascii() or len(text.encode("utf-8")) <= _EXTERNAL_MAX_BYTES


def _normalized_fleet_path(path: str, service: str) -> str | None:
    """Use segment boundaries for both mount removal and parameter alignment."""
    _check_cleanroom_strings((service, path), "fleet route")
    if not path.startswith("/") or path.startswith("//"):
        return None
    path = re.split(r"[?#]", path, maxsplit=1)[0].rstrip("/") or "/"
    mount = FLEET_SERVICE_REGISTRY.get(service, {}).get("mount_prefix")
    if mount and (path == mount or path.startswith(mount + "/")):
        path = path[len(mount):] or "/"
    if len(path) > 512 or path == "/":
        return None
    parts = path[1:].split("/")
    for i, segment in enumerate(parts):
        if re.fullmatch(r"\*|:\w+|\$?\{[^{}]+\}|\[\[?[\w.-]+\]\]?|\\\([^()]+\)", segment):
            parts[i] = "[param]"
        elif segment in (".", "..") or not re.fullmatch(r"[a-zA-Z0-9._~-]+", segment):
            return None
    return "/" + "/".join(parts)


def _fleet_destination(value: str) -> tuple[str, str] | None:
    """Resolve only the authority at the start of this specific request URL."""
    _check_cleanroom_strings(value, "request URL")
    if value.startswith(_ENV_MARK):
        name, _, tail = value[len(_ENV_MARK):].partition("/")
        match = _FLEET_ENV_NAME.fullmatch(name)
        if not match or "_SUPABASE_" in name:
            return None
        return _ENV_SERVICE[match[1]], "/" + tail
    url = re.fullmatch(r"(https?)://([^/?#\s]+)(/[^?#]*)?(?:[?#].*)?", value, re.I)
    if not url:
        return None
    host = url[2].lower().removesuffix(":443" if url[1].lower() == "https" else ":80")
    service = _HOST_SERVICE.get(host)
    if not service:
        return None
    path = url[3] or "/"
    mount = FLEET_SERVICE_REGISTRY[service].get("mount_prefix")
    if mount and path != mount and not path.startswith(mount + "/"):
        return None
    return service, path


def _http_call(rel: str, url: str, method: str | None = None) -> dict | None:
    _check_cleanroom_strings((rel, method), "external request")
    dest = _fleet_destination(url)
    if not dest:
        return None
    service, raw_path = dest
    path = _normalized_fleet_path(raw_path, service)
    if not path or rel.endswith(".swift") and path.lower().endswith((".htm", ".html")):
        return None
    call = {"kind": "mobile" if rel.endswith(".swift") else "http",
            "target_service": service, "file": rel, "path": path}
    if method and method.lower() in HTTP_METHODS_LOWER:
        call["method"] = method.upper()
    _check_cleanroom_strings(call, "external call")
    return call


def _external_call_key(call: dict) -> tuple:
    return (call["file"], call["kind"], call["target_service"], call.get("path", ""),
            call.get("method", ""), tuple(call.get("tables", ())))


def _project_external_calls(calls: list[dict]) -> list[dict]:
    """Deduplicate by call site and target before applying the repository cap."""
    _check_cleanroom_strings(calls, "external calls")
    unique = {_external_call_key(c): c for c in calls}
    return [unique[key] for key in sorted(unique)[:EXTERNAL_CALL_LIMIT]]


def _python_fleet_requests(tree) -> list:
    """Resolve simple module and function-local bindings without executing Python."""
    import ast
    rows = []

    def attr(node):
        return getattr(node, "attr", getattr(node, "id", ""))

    def string(node, names):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return None if "\x00" in node.value else node.value
        if isinstance(node, ast.Name):
            return names.get(node.id)
        if isinstance(node, ast.JoinedStr):
            if any(isinstance(n, ast.Constant) and "\x00" in n.value for n in node.values):
                return None
            return "".join((string(n.value, names) or "*") if isinstance(n, ast.FormattedValue)
                           else n.value for n in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return (string(node.left, names) or "*") + (string(node.right, names) or "*")
        if isinstance(node, ast.Subscript) and attr(node.value) == "environ":
            return _ENV_MARK + (string(node.slice, names) or "")
        if isinstance(node, ast.Call) and node.args:
            if attr(node.func) == "getenv" or (attr(node.func) == "get" and attr(getattr(node.func, "value", None)) == "environ"):
                return _ENV_MARK + (string(node.args[0], names) or "")
            if attr(node.func) in ("rstrip", "format") and isinstance(node.func, ast.Attribute):
                return (string(node.func.value, names) or "").rstrip("/")
        return None

    def walk(node, names):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = names.copy()
            for p in (*node.args.args, *node.args.kwonlyargs, *node.args.posonlyargs):
                names.pop(p.arg, None)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    names[target.id] = string(node.value, names)
        if isinstance(node, ast.Call):
            fn = attr(node.func)
            owner = attr(getattr(node.func, "value", None))
            if (fn in ("urlopen", "Request", "fetch") or owner in ("requests", "httpx", "session", "client", "http")
                    and fn in (*HTTP_METHODS_LOWER, "request")):
                kw = {k.arg: k.value for k in node.keywords}
                index = int(fn == "request")
                url = string(kw.get("url") or (node.args[index] if index < len(node.args) else None), names)
                verb = fn if fn in HTTP_METHODS_LOWER else string(
                    kw.get("method") or (node.args[0] if index and node.args else None), names)
                if url:
                    rows.append((url, verb))
        for child in ast.iter_child_nodes(node):
            walk(child, names)

    walk(tree, {})
    return rows


# Lexical fallback for simple Go, PowerShell and JS/TS request expressions.
# Search only outside quoted strings, then consume the URL from the original.
_FLEET_QUOTE = re.compile(r"""'([^'\\\n]|\\.)*'|"([^"\\\n]|\\.)*"|`([^`\\]|\\.)*`""")
_ENV_ACCESS = re.compile(
    r"""(?:(?:process|import\.meta)\.env(?:\.|\[['"])|os\.Getenv\(\s*["']|\$env:)([A-Z][A-Z0-9_]+)"""
)
_BIND_URL = re.compile(r"(?:\$|\b)(\w+)\s*(?::\s*(?:string|URL)\s*)?:?=(?!=|>)")
_REQUEST_CALL = re.compile(
    r"\b(?:fetch(?:Json|WithTimeout)?|axios|(?:axios|http|https|client|got|ky)\.(get|post|put|patch|delete|head|options|request)"
    r"|http\.(NewRequest(?:WithContext)?))\s*\(", re.I
)
_SIMPLE_FUNCTION = re.compile(
    r"\b(?:export\s+)?(?:async\s+)?(?:func(?:\s*\([^(){}]*\))?\s+\w+|function\s+[\w-]+)\s*\([^{};]*\{"
    r"|\bfunction\s+[\w-]+\s*\{"
    r"|(?:\([^(){};]*\)|\b\w+)\s*=>\s*\{"
)


def _function_regions(text: str, signature: re.Pattern) -> tuple[str, list]:
    """Keep local URL names in their declaring function, even with sibling clients."""
    outer, functions = [], []
    code = _FLEET_QUOTE.sub(lambda m: " " * len(m[0]), text)
    start = 0
    for match in signature.finditer(code):
        if match.start() < start:
            continue
        outer.append(text[start:match.start()])
        start = _find_go_brace_end(code, match.end() - 1) + 1
        functions.append((text[match.start():match.end()], text[match.end():start-1]))
    outer.append(text[start:])
    return "\n".join(outer), functions


def _simple_url(expr: str, bindings: dict, depth: int = 0) -> str | None:
    if depth > 4:
        return None
    expr = expr.strip()
    is_url = expr.startswith("new URL(")
    formatted = expr.startswith("fmt.Sprintf(")
    if expr.startswith(("new URL(", "fmt.Sprintf(")):
        expr = expr.split("(", 1)[1].lstrip()
    env = _ENV_ACCESS.match(expr)
    if env:
        val = _ENV_MARK + env[1]
        default = re.search(r"(?:\|\||\?\?)\s*(.+)", expr)
        if default:
            fallback = _simple_url(default[1], bindings, depth+1)
            if fallback and fallback.startswith("http") and _fleet_destination(fallback):
                return fallback
        expr = expr[env.end():].lstrip("'\"!]) ")
    elif literal := _FLEET_QUOTE.match(expr):
        def subst(match):
            name = match[1] or match[2]
            if name.startswith("env:"):
                return _ENV_MARK + name[4:]
            if name.startswith("process.env."):
                return _ENV_MARK + name[12:]
            return bindings.get(name) or "*"
        val = literal[0][1:-1]
        if literal[0][0] != "'":
            val = re.sub(r"\$\{([^}]+)\}|\$((?:env:)?\w+)", subst, val)
        expr = expr[literal.end():].lstrip()
        if formatted:
            if val.startswith("%s/") and expr.startswith(","):
                base = _simple_url(expr[1:], bindings, depth+1)
                if not base:
                    return None
                val = base.rstrip("/") + val[2:]
            val = re.sub(r"%[sdv]", "*", val)
    elif var := re.match(r"\$?(\w+)(?:\.toString\(\))?", expr):
        val = bindings.get(var[1])
        expr = expr[var.end():].lstrip()
    else:
        return None
    if not val:
        return None
    while expr.startswith("+"):
        expr = expr[1:].lstrip()
        token = _FLEET_QUOTE.match(expr) or re.match(r"[\w.]+", expr)
        if not token:
            return None
        val += token[0][1:-1] if token[0][0] in "'\"`" else bindings.get(token[0]) or "*"
        expr = expr[token.end():].lstrip()
    if is_url and expr.startswith(",") and not val.startswith(("http:", "https:", "//")):
        base = _simple_url(expr[1:], bindings, depth+1)
        if not base:
            return None
        if val.startswith("/"):
            root = re.match(r"(?:https?://|\x00env:)[^/?#]+", base)
            return root[0] + val if root else None
        return base.rstrip("/") + "/" + val
    return val


def _request_scope(text: str, powershell: bool, bindings: dict) -> list:
    code = _FLEET_QUOTE.sub(lambda m: " " * len(m[0]), text)
    if powershell:
        code = re.sub(r"#[^\n]*", lambda m: " " * len(m[0]), code)
    rows = []
    # Consume bindings in source order. Keep arguments bounded even on long generated lines.
    events = [(m.start(), m, True) for m in _BIND_URL.finditer(code)]
    if powershell:
        calls = re.finditer(r"\bInvoke-(?:RestMethod|WebRequest)\b", code, re.I)
    else:
        calls = _REQUEST_CALL.finditer(code)
    events.extend((m.start(), m, False) for m in calls)
    for _, match, assignment in sorted(events, key=lambda event: event[0]):
        pos = match.end()
        expr = text[pos:pos+2048].strip().split("\n", 1)[0]
        if assignment:
            bindings[match[1]] = _simple_url(expr, bindings)
            continue
        verb = None if powershell else match[1]
        if powershell:
            if method := re.search(r"""-Method\s+['"]?(\w+)""", expr, re.I):
                verb = method[1]
            if uri := re.search(r"-Uri\s+", expr, re.I):
                expr = expr[uri.end():]
        if not powershell and match[2]:
            if match[2].endswith("WithContext"):
                expr = expr.partition(",")[2].strip()
            method, _, expr = expr.partition(",")
            verb = method.strip("\"' ").removeprefix("http.Method")
        if url := _simple_url(expr, bindings):
            rows.append((url, verb))
    return rows


def _simple_requests(text: str, powershell: bool = False) -> list:
    outer, functions = _function_regions(text, _SIMPLE_FUNCTION)
    bindings = {}
    rows = _request_scope(outer, powershell, bindings)
    for signature, body in functions:
        params = set(re.findall(r"\b\w+\b", signature))
        local = {key: value for key, value in bindings.items() if key not in params}
        rows.extend(_request_scope(body, powershell, local))
    return rows


_SWIFT_BINDING = r'\b(\w+)\s*(?::\s*URL\??)?\s*=\s*'
_SWIFT_LITERAL = r'(?:URL\s*\(\s*string\s*:\s*)?"(https?://[^"\n]+)"'
_SWIFT_ORIGIN = re.compile(r'\b(?:let|var)\s+' + _SWIFT_BINDING + _SWIFT_LITERAL)
_SWIFT_ASSIGN = re.compile(
    _SWIFT_BINDING + r'(?:' + _SWIFT_LITERAL + r'|ProcessInfo\.processInfo\.environment\["(\w+)"\]|(\w+\.\w+))'
)
_SWIFT_URL = re.compile(
    r'\bURL\s*\(\s*string:\s*"((?:\\.|[^"\\])*)"(?:\s*,\s*relativeTo:\s*([\w.]+))?'
)
_SWIFT_TYPE = re.compile(r"\b(?:class|struct|enum|actor|extension)\s+(\w+)[^{\n]*\{")
_SWIFT_FUNCTION = re.compile(r"\b(?:func\s+\w+|init[?!]?)\s*(?:<[^;{}]+>)?\s*\([^;{}]*\{")
_SWIFT_APPEND = re.compile(
    r"\b((?:\w+\.)?\w+)((?:\s*\.\s*appending(?:PathComponent)?\s*\(\s*(?:path:\s*)?"
    r'(?:"(?:\\.|[^"\\])*"|[\w.]+)\s*\))+)'
)
_SWIFT_COMPONENT = re.compile(r'\(\s*(?:path:\s*)?("(?:\\.|[^"\\])*"|[\w.]+)\s*\)')


def _swift_scopes(text: str):
    """Separate sibling clients, including files that also define their config."""
    start = 0
    for found in _SWIFT_TYPE.finditer(text):
        if found.start() < start:
            continue
        if found.start() > start:
            yield "", text[start:found.start()]
        start = _find_go_brace_end(text, found.end() - 1) + 1
        yield found[1], text[found.end():start-1]
    if start < len(text):
        yield "", text[start:]


def _swift_constants(text: str) -> dict:
    constants = {}
    for owner, body in _swift_scopes(text):
        body, _ = _function_regions(body, _SWIFT_FUNCTION)
        for match in _SWIFT_ORIGIN.finditer(body):
            prefix = owner + "." if owner else ""
            constants[prefix + match[1]] = match[2]
            if match[1] == "defaultOrigin" and re.search(r"\bvar\s+origin\s*:\s*URL\b.*?\bdefaultOrigin\b", body, re.S):
                constants[prefix + "origin"] = match[2]
    return constants


def _swift_requests(text: str, constants: dict) -> list:
    rows = []

    def scan(body, origins):
        def append_url(origin, path):
            base = origins.get(origin.removeprefix("self."))
            if base:
                rows.append((base.rstrip("/") + "/" + path.lstrip("/"), None))

        events = (m for pattern in (_SWIFT_ASSIGN, _SWIFT_APPEND, _SWIFT_URL) for m in pattern.finditer(body))
        for m in sorted(events, key=lambda match: match.start()):
            if m.re is _SWIFT_ASSIGN:
                name, literal, env, ref = m.groups()
                origins[name] = literal or (_ENV_MARK + env if env else constants.get(ref, ""))
                continue
            if m.re is _SWIFT_APPEND:
                parts = [p[1:-1].strip("/") if p.startswith('"') else "*"
                         for p in _SWIFT_COMPONENT.findall(m[2])]
                if any(p != "*" for p in parts):
                    append_url(m[1], "/".join(parts))
                continue
            literal = m[1]
            if m[2]:
                append_url(m[2], literal)
            elif source := re.match(r"\\\(([\w.]+)\)(/.*)", literal):
                append_url(source[1], source[2])
            elif literal.startswith(("https://", "http://")):
                rows.append((literal, None))

    for owner, body in _swift_scopes(text):
        origins = dict(constants)
        for key, value in constants.items():
            if owner and key.startswith(owner + "."):
                origins[key.split(".", 1)[1]] = value
        outer, functions = _function_regions(body, _SWIFT_FUNCTION)
        scan(outer, origins)
        for signature, block in functions:
            local = origins.copy()
            for param in re.findall(r"\b(\w+)\s*:\s*(?:URL|String)\b", signature):
                local.pop(param, None)
            scan(signature + block, local)
    return rows


def _fallback_remote_tables(text: str) -> dict:
    """Conservatively follow simple JS imports and factories without TypeScript."""
    clients, reads = [], []
    bindings = {}
    outer, functions = _function_regions(text, _SIMPLE_FUNCTION)
    code = _FLEET_QUOTE.sub(lambda m: " " * len(m[0]), outer)
    for imp in re.finditer(r"""\bimport\s+\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]""", outer):
        if code[imp.start()] != "i":
            continue
        for item in imp[1].split(","):
            parts = re.split(r"\s+as\s+", item.strip())
            if re.fullmatch(r"[\w$]+", parts[0]):
                bindings[parts[-1]] = {"mod": imp[2], "orig": parts[0]}

    def source(expr, scope):
        expr = re.sub(r"^(?:await\s+|\([^)]*\)\s*=>\s*)", "", expr.lstrip())
        if env := _ENV_ACCESS.match(expr):
            return {"env": env[1]}
        if create := re.match(r"createClient\s*\(\s*", expr):
            arg = expr[create.end():]
            env = _ENV_ACCESS.match(arg)
            var = re.match(r"\w+", arg)
            name = env[1] if env else scope.get(var[0], {}).get("env") if var else None
            return {"client": name} if name in _SUPABASE_ENV else {}
        match = re.match(r"(\w+)\s*(?=[(;,\n)]|$)", expr)
        return scope.get(match[1], {}) if match else {}

    events = re.compile(
        r"\b(?:(export)\s+)?(?:(?:const|let|var)\s+)?(\w+)\s*=(?![=>])"
        r"|\b(\w+)(?:\s*\(\s*\))?\s*\.from\s*\(|\b(return)\b"
    )

    def scan(body, scope):
        masked = _FLEET_QUOTE.sub(lambda m: " " * len(m[0]), body)
        returned = set()
        for event in events.finditer(masked):
            expr = body[event.end():event.end()+1024]
            if event[2]:
                ref = scope[event[2]] = source(expr, scope)
                if event[1] and ref.get("client"):
                    clients.append([event[2], ref["client"]])
            elif event[3]:
                ref = scope.get(event[3], {})
                literal = _FLEET_QUOTE.match(expr.lstrip())
                if literal and (ref.get("mod") or ref.get("client")):
                    reads.append([ref, literal[0][1:-1]])
            elif event[4]:
                returned.add(source(expr, scope).get("client"))
        return next(iter(returned)) if len(returned) == 1 else None

    scan(outer, bindings)
    for signature, body in functions:
        args = set(re.findall(r"\b\w+\b", signature.partition("(")[2]))
        env = scan(body, {k: v for k, v in bindings.items() if k not in args})
        fn = re.match(r"(?:(export)\s+)?(?:async\s+)?function\s+(\w+)", signature)
        if fn and env:
            bindings[fn[2]] = {"client": env}
            if fn[1]:
                clients.append([fn[2], env])
    return {"fleet_clients": clients, "fleet_reads": reads}


def _supabase_calls(records: dict, files: set[str], ts_ctx: dict, prior: dict, touched: set) -> tuple:
    """Match only a constructed client or its exact, directly imported export."""
    exported = {}
    for rel, rec in records.items():
        _check_cleanroom_strings((rel, rec.get("fleet_clients"), rec.get("fleet_reads")), "Supabase binding")
        for name, env in rec.get("fleet_clients", ()):
            if env in _SUPABASE_ENV:
                exported.setdefault(rel, {})[name] = _SUPABASE_ENV[env]
    _check_cleanroom_strings(exported, "Supabase clients")
    clients = {f: v for f, v in prior.items() if f not in touched}
    clients.update(exported)
    calls = []
    for rel, rec in records.items():
        tables = collections.defaultdict(set)
        for ref, table in rec.get("fleet_reads", ()):
            service = _SUPABASE_ENV.get(ref.get("client"))
            if ref.get("mod") and clients:
                target = _resolve_ts_spec(rel, ref["mod"], files, ts_ctx)
                service = clients.get(target, {}).get(ref["orig"])
            if service:
                _check_cleanroom_strings((ref, table), "Supabase read")
                if _TABLE_LITERAL.fullmatch(table) and len(table) <= 127:
                    tables[service].add(table)
        for service, names in tables.items():
            calls.append({"kind": "xrepo-supabase", "target_service": service,
                          "file": rel, "tables": sorted(names)})
    return exported, calls
# --- END DEFER ---
