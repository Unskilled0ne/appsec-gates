"""Static checks for the bug classes the guards fix.

Each rule is deliberately narrow: it flags a pattern that is wrong in almost
every context, and names the guard whose proof shows both the exploit and the
fix. Data flow is shallow on purpose (one function, straight-line assignments),
which keeps false positives low and the output worth reading.
"""
from __future__ import annotations

import ast
import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("low", "medium", "high")

SECRETISH = re.compile(
    r"(?i)(token|secret|passw|nonce|salt|otp|csrf|api_?key|session_?id|reset_?code|signature|digest|hmac)"
)
COMPARED_SECRET = re.compile(
    r"(?i)((access|auth|api|bearer|session|reset|refresh|csrf|xsrf|verify|confirm)_?token|secret|signature|digest|hmac"
    r"|api_?key|csrf|password_?hash|(^|_)(otp|mac)($|_))"
)
LOGGED_SECRET = re.compile(r"(?i)(token|secret|passw|api_?key|private_?key|credential|authorization)")
LOGGERS = {"logging", "logger", "log", "LOG", "_log", "_logger", "LOGGER"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
REQUEST_ATTRS = {
    "args", "form", "values", "json", "data", "GET", "POST", "query_params",
    "path_params", "cookies", "headers", "files", "query_string",
}
SUPPRESS = re.compile(r"#\s*gates:\s*ignore(?:\[([A-Z0-9, ]+)\])?")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".c",
    ".h", ".cc", ".cpp", ".rb", ".php", ".sh", ".bash", ".yml", ".yaml", ".toml",
    ".json", ".cs", ".swift", ".sql",
}
DEFAULT_EXCLUDES = [
    ".git", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__", ".tox",
    ".mypy_cache", ".pytest_cache", "build", "dist", "site-packages", ".eggs",
    ".cache", "vendor", "staticfiles", "*.min.js", "*.min.css",
]


@dataclass(frozen=True)
class Rule:
    id: str
    guard: str
    severity: str
    title: str


RULES = {r.id: r for r in [
    Rule("AG001", "decant", "high", "yaml.load without a safe loader"),
    Rule("AG002", "golem", "high", "deserializing with pickle or an equivalent"),
    Rule("AG003", "attest", "high", "TLS certificate verification disabled"),
    Rule("AG004", "cleave", "high", "shell command built from a non-literal"),
    Rule("AG005", "reckon", "high", "eval/exec of a non-literal"),
    Rule("AG006", "entropy", "medium", "security value from the random module"),
    Rule("AG007", "pinion", "high", "JWT decoded without signature or algorithm pinning"),
    Rule("AG008", "cartouche", "high", "lxml parser resolving external entities"),
    Rule("AG009", "bellows", "low", "stdlib XML parser on possibly untrusted input"),
    Rule("AG010", "holdfast", "medium", "tar extraction without a filter"),
    Rule("AG011", "lacquer", "medium", "Jinja2 environment without autoescape"),
    Rule("AG012", "inert", "high", "template compiled from a non-literal string"),
    Rule("AG013", "bind", "high", "SQL built by string formatting"),
    Rule("AG014", "lockstep", "medium", "secret compared with == instead of compare_digest"),
    Rule("AG015", "mint", "low", "uuid1 leaks host MAC and timestamp"),
    Rule("AG016", "obscura", "high", "AES in ECB mode"),
    Rule("AG017", "brine", "high", "password hashed with a fast digest"),
    Rule("AG018", "veil", "medium", "debug mode enabled on the web app"),
    Rule("AG019", "tether", "medium", "redirect target taken from the request"),
    Rule("AG020", "moat", "medium", "outbound request to a URL from the request"),
    Rule("AG021", "bailey", "medium", "filesystem path built from the request"),
    Rule("AG022", "enclave", "medium", "cookie scoped to a parent domain"),
    Rule("AG023", "keystone", "high", "JWT signed with a short literal secret"),
    Rule("AG024", "axis", "high", "XPath built by string formatting"),
    Rule("AG025", "distil", "high", "LDAP filter built by string formatting"),
    Rule("AG026", "reveal", "high", "bidi or invisible control character in source"),
    Rule("AG027", "shroud", "medium", "secret-named value passed to a logger"),
    Rule("AG028", "sieve", "medium", "request body passed straight into a NoSQL query"),
    Rule("AG029", "cloister", "medium", "file made world-writable"),
    Rule("AG030", "relay", "low", "client IP read from X-Forwarded-For"),
]}


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    col: int
    detail: str = ""

    @property
    def meta(self) -> Rule:
        return RULES[self.rule]


@dataclass
class _Scope:
    assigned: dict[str, ast.AST] = field(default_factory=dict)


def _const_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _literal(node: ast.AST) -> bool:
    """True when the value is fixed at write time (no runtime input)."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_literal(e) for e in node.elts)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _literal(node.left) and _literal(node.right)
    return False


SANITIZER = re.compile(r"(?i)(^|_)(escape|quote|int|float|bool|len)")


def _sanitized(node: ast.AST) -> bool:
    if isinstance(node, ast.FormattedValue):
        node = node.value
    if isinstance(node, ast.Call):
        fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        return bool(SANITIZER.search(fn))
    return _literal(node)


def _formatted(node: ast.AST) -> bool:
    """A string assembled at runtime from parts that are neither literal nor escaped."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) and not _sanitized(v) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        args = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return _const_str(node.left) and not all(_sanitized(a) for a in args)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = _flatten_add(node)
        return any(_const_str(p) or isinstance(p, ast.JoinedStr) for p in parts) and not all(
            _sanitized(p) for p in parts
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _const_str(node.func.value)
    ):
        return not all(_sanitized(a) for a in list(node.args) + [k.value for k in node.keywords])
    return False


def _flatten_add(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


def _const_text(node: ast.AST) -> str:
    if _const_str(node):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant))
    if isinstance(node, ast.BinOp):
        return _const_text(node.left) + _const_text(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _const_text(node.func.value)
    return ""


def _from_request(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in REQUEST_ATTRS:
            base = sub.value
            if isinstance(base, ast.Attribute) and base.attr == "request":
                return True
            if isinstance(base, ast.Name) and base.id in {"request", "req"}:
                return True
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "get_json"
        ):
            return True
    return False


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_false(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _names(node: ast.AST) -> list[str]:
    out = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            out.append(sub.id)
        elif isinstance(sub, ast.Attribute):
            out.append(sub.attr)
    return out


def _target_names(stmt: ast.AST) -> list[str]:
    targets = []
    if isinstance(stmt, ast.Assign):
        targets = stmt.targets
    elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
        targets = [stmt.target]
    elif isinstance(stmt, ast.Return):
        return []
    out = []
    for t in targets:
        out.extend(_names(t))
    return out


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str):
        self.path = path
        self.aliases: dict[str, str] = {}
        self.findings: list[Finding] = []
        self.scopes: list[_Scope] = [_Scope()]
        self.stmt: ast.AST | None = None
        self.func_names: list[str] = []
        self.imports_tarfile = False
        self.imports_ldap = False

    # -- bookkeeping -------------------------------------------------------
    def add(self, rule: str, node: ast.AST, detail: str = "") -> None:
        self.findings.append(
            Finding(rule, self.path, getattr(node, "lineno", 1), getattr(node, "col_offset", 0) + 1, detail)
        )

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                self.aliases[top] = top
            self._note_module(a.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        self._note_module(mod)
        for a in node.names:
            self.aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name

    def _note_module(self, mod: str) -> None:
        if mod.split(".")[0] == "tarfile":
            self.imports_tarfile = True
        if mod.split(".")[0] in {"ldap3", "ldap"}:
            self.imports_ldap = True

    def qual(self, node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            parts.append(self.qual(node.func) + "()")
        else:
            return ""
        return ".".join(reversed(parts))

    def resolve(self, node: ast.AST) -> ast.AST:
        if isinstance(node, ast.Name):
            for scope in reversed(self.scopes):
                if node.id in scope.assigned:
                    return scope.assigned[node.id]
        return node

    def generic_visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.stmt):
            prev, self.stmt = self.stmt, node
            super().generic_visit(node)
            self.stmt = prev
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.scopes[-1].assigned[node.targets[0].id] = node.value
        else:
            super().generic_visit(node)

    def _visit_func(self, node: ast.AST) -> None:
        self.scopes.append(_Scope())
        self.func_names.append(node.name)
        self.generic_visit(node)
        self.func_names.pop()
        self.scopes.pop()

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func

    # -- rules on attributes and comparisons -------------------------------
    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "MODE_ECB":
            self.add("AG016", node)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for t in node.targets:
            if isinstance(t, ast.Attribute) and t.attr == "check_hostname" and _is_false(node.value):
                self.add("AG003", node, "check_hostname = False")
            if isinstance(t, ast.Attribute) and t.attr == "verify_mode" and self.qual(node.value).endswith("CERT_NONE"):
                self.add("AG003", node, "verify_mode = CERT_NONE")
            if isinstance(t, ast.Name) and t.id == "DEBUG" and _is_true(node.value) and not self.func_names:
                self.add("AG018", node, "DEBUG = True")
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left, right = node.left, node.comparators[0]
            same_field = (
                isinstance(left, ast.Attribute) and isinstance(right, ast.Attribute) and left.attr == right.attr
            )
            if not same_field and (self._secret_side(left, right) or self._secret_side(right, left)):
                self.add("AG014", node)
        self.generic_visit(node)

    def _secret_side(self, side: ast.AST, other: ast.AST) -> bool:
        if isinstance(other, ast.Constant) or (isinstance(other, ast.Call) and self.qual(other.func) in {"len", "type"}):
            return False
        other_name = other.id if isinstance(other, ast.Name) else other.attr if isinstance(other, ast.Attribute) else ""
        if other_name.isupper():
            return False
        if isinstance(side, ast.Call) and isinstance(side.func, ast.Attribute) and side.func.attr in {"hexdigest", "digest"}:
            return True
        if isinstance(side, (ast.Name, ast.Attribute)):
            ident = side.id if isinstance(side, ast.Name) else side.attr
            return bool(COMPARED_SECRET.search(ident)) and not ident.lower().endswith(("_len", "_count", "_type", "_at", "_id_type"))
        return False

    # -- rules on calls ----------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        q = self.qual(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        arg0 = node.args[0] if node.args else None
        arg0r = self.resolve(arg0) if arg0 is not None else None

        # AG001 yaml
        if q in {"yaml.load", "yaml.load_all"}:
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or not re.search(r"(Safe|CSafe|Base)Loader$", self.qual(loader)):
                self.add("AG001", node, q)
        elif q in {"yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all"}:
            self.add("AG001", node, q)

        # AG002 deserialization
        if q in {
            "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.loads",
            "dill.load", "dill.loads", "marshal.load", "marshal.loads", "jsonpickle.decode",
            "pandas.read_pickle", "joblib.load", "shelve.open",
        } or (q in {"pickle.Unpickler", "pickle.Unpickler()"}):
            self.add("AG002", node, q)
        if q == "torch.load" and not _is_true(_kw(node, "weights_only")):
            self.add("AG002", node, "torch.load without weights_only=True")

        # AG003 TLS
        if _is_false(_kw(node, "verify")):
            self.add("AG003", node, "verify=False")
        if q in {"ssl._create_unverified_context", "ssl._create_stdlib_context"}:
            self.add("AG003", node, q)

        # AG004 shell
        if q.startswith("subprocess.") and _is_true(_kw(node, "shell")) and arg0 is not None and not _literal(arg0r):
            self.add("AG004", node, f"{q}(shell=True)")
        if q in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"}:
            if arg0 is not None and not _literal(arg0r):
                self.add("AG004", node, q)

        # AG005 eval/exec
        if q in {"eval", "exec", "builtins.eval", "builtins.exec"} and arg0 is not None and not _literal(arg0r):
            self.add("AG005", node, q)

        # AG006 random for secrets
        if q.startswith("random.") and q.split(".", 1)[1] in {
            "random", "randint", "randrange", "choice", "choices", "getrandbits", "sample", "shuffle", "uniform", "randbytes",
        }:
            context = (_target_names(self.stmt) if self.stmt is not None else []) + self.func_names[-1:]
            if any(SECRETISH.search(n) for n in context):
                self.add("AG006", node, q)

        # AG007 / AG023 JWT
        if q in {"jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode"}:
            opts = _kw(node, "options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values):
                    if _const_str(k) and k.value == "verify_signature" and _is_false(v):
                        self.add("AG007", node, "verify_signature: False")
            if _is_false(_kw(node, "verify")):
                self.add("AG007", node, "verify=False")
            algs = _kw(node, "algorithms")
            if algs is None:
                self.add("AG007", node, "no algorithms= pin")
            elif isinstance(algs, (ast.List, ast.Tuple)) and any(
                _const_str(e) and e.value.lower() == "none" for e in algs.elts
            ):
                self.add("AG007", node, "'none' algorithm allowed")
        if q in {"jwt.encode", "jose.jwt.encode"} and len(node.args) > 1:
            key = self.resolve(node.args[1])
            if _const_str(key) and len(key.value) < 32:
                self.add("AG023", node, f"{len(key.value)}-character secret")

        # AG008 / AG009 XML
        if q in {"lxml.etree.XMLParser", "etree.XMLParser"} and (
            _is_true(_kw(node, "resolve_entities")) or _is_false(_kw(node, "no_network"))
        ):
            self.add("AG008", node, "resolve_entities=True / no_network=False")
        if re.match(r"xml\.(etree\.(c?ElementTree|cElementTree)|dom\.(minidom|pulldom)|sax)\.(parse|fromstring|XML|iterparse|parseString|make_parser)$", q):
            self.add("AG009", node, q)

        # AG010 tar
        if attr in {"extractall", "extract"} and self.imports_tarfile and "zip" not in q.lower():
            filt = _kw(node, "filter")
            if filt is None:
                self.add("AG010", node, f".{attr}() without filter=")
            elif _const_str(filt) and filt.value == "fully_trusted":
                self.add("AG010", node, "filter='fully_trusted'")

        # AG011 / AG012 templates
        if q in {"jinja2.Environment", "jinja2.Template"}:
            ae = _kw(node, "autoescape")
            if ae is None or _is_false(ae):
                self.add("AG011", node, q)
        if q in {"flask.render_template_string", "jinja2.Template"} and arg0 is not None and not _literal(arg0r):
            self.add("AG012", node, q)
        if attr == "from_string" and arg0 is not None and not _literal(arg0r) and not q.startswith(("datetime", "bytes", "uuid")):
            self.add("AG012", node, ".from_string() of a non-literal")

        # AG013 SQL
        if attr in {"execute", "executemany", "executescript", "raw", "extra"} or q == "sqlalchemy.text":
            if arg0r is not None and _formatted(arg0r):
                sql = _const_text(arg0r).upper()
                if attr in {"execute", "executemany", "executescript"} or re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY)\b", sql):
                    self.add("AG013", node, "ORDER BY" if "ORDER BY" in sql else "")

        # AG015 uuid1
        if q == "uuid.uuid1":
            self.add("AG015", node)

        # AG016 ECB via cryptography
        if q.endswith("modes.ECB"):
            self.add("AG016", node)

        # AG017 password hashing
        if q.startswith("hashlib.") and q.split(".", 1)[1] in {
            "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s", "new",
        }:
            if any(re.search(r"(?i)passw|pwd", n) for a in node.args for n in _names(a)):
                self.add("AG017", node, q)

        # AG018 debug server
        if attr == "run" and _is_true(_kw(node, "debug")):
            self.add("AG018", node, ".run(debug=True)")

        # AG019 open redirect
        if q in {"flask.redirect", "django.shortcuts.redirect", "redirect", "HttpResponseRedirect",
                 "django.http.HttpResponseRedirect", "starlette.responses.RedirectResponse", "fastapi.responses.RedirectResponse"}:
            if arg0r is not None and _from_request(arg0r):
                self.add("AG019", node, q)

        # AG020 SSRF
        if re.match(r"(requests|httpx|aiohttp|urllib\.request|urllib3)\.(get|post|put|patch|delete|head|request|urlopen|stream)$", q) or (
            attr in {"get", "post", "put", "patch", "delete", "request", "urlopen"} and q.split(".")[0] in {"session", "client", "http", "s"}
        ):
            url = _kw(node, "url") or (node.args[1] if q.endswith(".request") and len(node.args) > 1 else arg0)
            if url is not None and _from_request(self.resolve(url)):
                self.add("AG020", node, q)

        # AG021 path traversal
        if q in {"open", "io.open", "flask.send_file", "send_file",
                 "starlette.responses.FileResponse", "fastapi.responses.FileResponse", "FileResponse", "os.remove", "os.unlink", "shutil.rmtree"}:
            if any(_from_request(self.resolve(a)) for a in node.args):
                self.add("AG021", node, q)

        # AG022 cookie domain
        if attr == "set_cookie":
            dom = _kw(node, "domain")
            if _const_str(dom) and dom.value.startswith("."):
                self.add("AG022", node, f"domain={dom.value!r}")

        # AG024 XPath
        if attr in {"xpath", "XPath"} or q.endswith("etree.XPath"):
            if arg0r is not None and _formatted(arg0r):
                self.add("AG024", node)

        # AG025 LDAP
        if self.imports_ldap and attr in {"search", "search_s", "search_ext_s", "search_st"}:
            filt = _kw(node, "search_filter") or _kw(node, "filterstr") or (node.args[1] if len(node.args) > 1 else None)
            if attr != "search" and len(node.args) > 2:
                filt = filt or node.args[2]
            if filt is not None and _formatted(self.resolve(filt)) and "=" in _const_text(self.resolve(filt)):
                self.add("AG025", node)

        # AG027 secrets in logs
        head = q.split(".")[0]
        if attr in LOG_METHODS and (head in LOGGERS or q.startswith(("self.log.", "self.logger.", "self._log."))):
            for a in list(node.args) + [k.value for k in node.keywords if k.arg not in {"exc_info", "stack_info", "extra"}]:
                if any(
                    LOGGED_SECRET.search(n) and not n.lower().endswith(("_len", "_count", "_id", "_type", "_at", "_expired", "_name"))
                    for n in _names(a)
                ):
                    self.add("AG027", node)
                    break

        # AG028 NoSQL
        if attr in {"find", "find_one", "find_one_and_update", "update_one", "update_many", "delete_one", "delete_many", "count_documents", "aggregate"}:
            if arg0 is not None and _from_request(arg0r) and not isinstance(arg0r, ast.Dict):
                self.add("AG028", node, f".{attr}()")

        # AG029 permissions
        if q in {"os.chmod", "os.fchmod", "pathlib.Path.chmod"} or attr == "chmod":
            mode = node.args[-1] if node.args else _kw(node, "mode")
            if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
                self.add("AG029", node, oct(mode.value))

        # AG030 X-Forwarded-For
        if attr in {"get", "getlist"} and arg0 is not None and _const_str(arg0) and arg0.value.lower() in {"x-forwarded-for", "http_x_forwarded_for"}:
            self.add("AG030", node)

        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if _const_str(node.slice) and node.slice.value.lower() in {"x-forwarded-for", "http_x_forwarded_for"}:
            self.add("AG030", node)
        self.generic_visit(node)


def _suppressed(lines: list[str], f: Finding) -> bool:
    if not 0 < f.line <= len(lines):
        return False
    m = SUPPRESS.search(lines[f.line - 1])
    if not m:
        return False
    return m.group(1) is None or f.rule in {r.strip() for r in m.group(1).split(",")}


def scan_source(source: str, path: str = "<string>") -> list[Finding]:
    lines = source.splitlines()
    findings: list[Finding] = []
    for i, line in enumerate(lines, 1):
        m = BIDI.search(line)
        if m:
            findings.append(Finding("AG026", path, i, m.start() + 1, f"U+{ord(m.group()):04X}"))
    if path.endswith(".py") or path == "<string>":
        try:
            tree = ast.parse(source, filename=path)
        except SyntaxError:
            return [f for f in findings if not _suppressed(lines, f)]
        v = _Visitor(path)
        v.visit(tree)
        findings.extend(v.findings)
    unique = {(f.rule, f.line, f.col): f for f in findings}
    return sorted((f for f in unique.values() if not _suppressed(lines, f)), key=lambda f: (f.path, f.line, f.col))


def iter_files(paths: list[str], excludes: list[str]) -> list[Path]:
    out: list[Path] = []
    patterns = DEFAULT_EXCLUDES + excludes

    def skipped(p: Path) -> bool:
        return any(fnmatch.fnmatch(part, pat) for part in p.parts for pat in patterns) or any(
            fnmatch.fnmatch(str(p), pat) for pat in excludes
        )

    for raw in paths:
        root = Path(raw)
        if root.is_file():
            out.append(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            d = Path(dirpath)
            dirnames[:] = [n for n in dirnames if not skipped(d / n)]
            for name in filenames:
                p = d / name
                if p.suffix in TEXT_SUFFIXES and not skipped(p):
                    out.append(p)
    return sorted(set(out))


def scan_paths(paths: list[str], excludes: list[str] | None = None) -> tuple[list[Finding], int]:
    files = iter_files(paths, excludes or [])
    findings: list[Finding] = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        findings.extend(scan_source(text, str(p)))
    return findings, len(files)
