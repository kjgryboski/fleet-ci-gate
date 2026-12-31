# --- DEFER: _30_env ---
# Scan only source already read by the code graph. Keep defaults, interpolated
# values and dynamic keys out of every graph, including its incremental facts.
_ENV_COMMENTS = r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"
_ENV_DOUBLE = r'"(?:\\[\s\S]|[^"\\])*"'
_ENV_QUOTED = _ENV_DOUBLE + r"""|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`"""
_ENV_JS = re.compile(
    _ENV_COMMENTS + _ENV_QUOTED +
    r"""|(?<![\w$.])process\s*\.\s*env\s*(?:\.\s*(\w+)(?![\w$])"""
    r"""|\[\s*(["'`])(\w+)\2\s*\])(?!\s*=(?!=))"""
)
_ENV_GO = re.compile(
    _ENV_COMMENTS + _ENV_QUOTED +
    r'|(?<![\w.])os\s*\.\s*Getenv\s*\(\s*(["`])(\w+)\1\s*\)'
)
_ENV_RUST = re.compile(
    _ENV_COMMENTS + r'r(#+)"[\s\S]*?"\1|' + _ENV_DOUBLE +
    r'|\b(?:std\s*::\s*)?env\s*::\s*var\s*\(\s*"(\w+)"\s*\)'
)
_ENV_SWIFT = re.compile(
    _ENV_COMMENTS + r'"""[\s\S]*?"""|' + _ENV_DOUBLE +
    r'|\bProcessInfo\s*\.\s*processInfo\s*\.\s*environment\s*\[\s*"(\w+)"\s*\]'
    r'|\bgetenv\s*\(\s*"(\w+)"\s*\)'
)
_ENV_PS = re.compile(
    r"""<#.*?(?:#>|\Z)|#[^\n]*|'(?:''|[^'])*'|"(?:`.|[^"`])*"|"""
    r"""(?<!`)\$(?i:env):(\w+)(?!\w|\s*=)""", re.S
)
_ENV_PS_INTERPOLATION = re.compile(r"(?<!`)\$(?i:env):(\w+)")


def _source_env_names(lang: str, text: str):
    """Yield static read operands. Quoted examples and comments are opaque."""
    if lang == "powershell":
        if "$env:" in text.lower():
            for match in _ENV_PS.finditer(text):
                if match[1]:
                    yield match[1]
                elif match[0].startswith('"'):
                    yield from _ENV_PS_INTERPOLATION.findall(match[0])
    elif lang == "js":
        if "process" in text and "env" in text:
            for match in _ENV_JS.finditer(text):
                if match[1] or match[3]:
                    yield match[1] or match[3]
                elif match[0].startswith("`"):
                    for expr in re.findall(r"(?<!\\)\$\{([^{}]*)\}", match[0]):
                        yield from _source_env_names("js", expr)
    elif lang == "go" and "Getenv" in text:
        yield from (match[2] for match in _ENV_GO.finditer(text) if match[2])
    elif lang == "rust" and "env" in text:
        yield from (match[2] for match in _ENV_RUST.finditer(text) if match[2])
    elif lang == "swift" and ("environment" in text or "getenv" in text):
        for match in _ENV_SWIFT.finditer(text):
            if match[1] or match[2]:
                yield match[1] or match[2]


def _python_env_names(tree):
    import ast

    def attribute(node, name):
        return isinstance(node, ast.Attribute) and node.attr == name

    def os_module(node):
        return isinstance(node, ast.Name) and node.id == "os"

    def environ(node):
        return attribute(node, "environ") and os_module(node.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and environ(node.value):
            key = node.slice
        elif (isinstance(node, ast.Call) and node.args and
              (attribute(node.func, "get") and environ(node.func.value)
               or attribute(node.func, "getenv") and os_module(node.func.value))):
            key = node.args[0]
        else:
            continue
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            yield key.value


def _environment_projection(callers: dict) -> dict:
    return {name: sorted(paths) for name, paths in sorted(callers.items()) if paths}


# --- END DEFER ---
