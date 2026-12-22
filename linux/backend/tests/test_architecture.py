"""Static architecture rules for ``frontend/`` and ``backend/`` (AST based, no source-text
regexes for imports).

**Validates: Requirements 15.12, 29.7, 29.8**
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_ROOT = PROJECT_ROOT / "frontend"
BACKEND_ROOT = PROJECT_ROOT / "backend"
TOOLS_ROOT = FRONTEND_ROOT / "tools"
FRONTEND_TESTS = FRONTEND_ROOT / "tests"
BACKEND_TESTS = BACKEND_ROOT / "tests"

QT_ROOTS = {"PySide6", "PyQt5", "PyQt6", "shiboken6"}
QT_FREE_PACKAGES = ("core", "storage", "services", "updater")
# Folders under backend/ that hold data files by design, not Python sources.
DATA_FOLDERS = (BACKEND_ROOT / "data", BACKEND_ROOT / "models")

NETWORK_ROOTS = {
    "socket", "ssl", "http", "requests", "httpx", "ftplib", "smtplib", "asyncio",
    "urllib3", "aiohttp", "telnetlib", "xmlrpc",
}
NETWORK_URLLIB = {"urllib.request", "urllib.error", "urllib.response", "urllib.robotparser"}
NETWORK_ALLOWLIST = {
    "backend/updater/fetcher.py",  # download-only threat feed updater
    "backend/services/web_verifier.py",  # optional online URL checks (own privacy notice)
}

# Files allowed to contain ``except Exception`` / ``except BaseException``: path -> (count, reason).
BROAD_EXCEPT_ALLOWLIST = {
    "frontend/workers.py": (1, "documented thread boundary: nothing may escape a QRunnable"),
    "backend/core/url.py": (1, "a faulty model must never break a scan; logged via log_unexpected"),
    "backend/services/scan_service.py": (
        1, "a hybrid-engine fault must never break a URL scan; logged via "
           "log_unexpected, then falls back to URLAnalyzer.analyze()"),
    "backend/core/ml_features.py": (
        1, "feature extraction must never break a scan; a malformed URL yields a zero vector"),
    "backend/storage/trust_marks.py": (
        1, "atomic write cleans up its temp file on any failure, then re-raises"),
    "backend/core/hybrid_engine.py": (
        3, "a model artifact or prediction must never break a scan (corrupt joblib raises many"
        " error types); the load and predict handlers fall back to the legacy model, and the"
        " optional fast-path shortcut falls back to pipeline.predict_proba; all log via"
        " log_unexpected"),
    "backend/services/web_verifier.py": (
        6, "online checks must never raise to the caller; failures mean 'not completed'"
        " (5x Exception, 1x BaseException handed to the caller thread in the DNS helper)"),
    "backend/services/gsb_client.py": (
        1, "a Safe Browsing lookup must never raise; any failure returns 'unreachable'"),
    "frontend/splash.py": (
        4, "splash must never crash startup; errors are stored via _fail and re-raised by run()"),
}

LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
LOG_BASES = {"log", "logger", "logging", "_log", "_logger", "LOG", "_LOG", "LOGGER"}
LOG_FUNCS = {"log_unexpected"}
FORBIDDEN_LOG_NAME = re.compile(r"^(?:.*_)?(?:url|text|body|payload|key)s?$", re.IGNORECASE)


def _py_files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def _rel(path: Path) -> str:
    return path.relative_to(PROJECT_ROOT).as_posix()


def _parse(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imported_names(tree: ast.AST) -> list[tuple[str, int]]:
    """Return (dotted module name, line) for every import, at any nesting depth."""
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((alias.name, node.lineno) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.module, node.lineno))
            # ``from urllib import request`` imports urllib.request.
            found.extend((f"{node.module}.{alias.name}", node.lineno) for alias in node.names)
    return found


def _is_network(name: str) -> bool:
    if name.split(".")[0] in NETWORK_ROOTS:
        return True
    return any(name == n or name.startswith(n + ".") for n in NETWORK_URLLIB)


# The trainer (backend/scripts/), the developer tools (frontend/tools/) and the tests
# (frontend/tests/, backend/tests/) were outside the scanned package before; keep them out.
SOURCE_FILES = [p for p in _py_files(FRONTEND_ROOT)
                if not (p.is_relative_to(TOOLS_ROOT) or p.is_relative_to(FRONTEND_TESTS))] + [
    p for p in _py_files(BACKEND_ROOT)
    if p.relative_to(BACKEND_ROOT).parts[0] not in ("scripts", "tests")
]
assert SOURCE_FILES, "no python files found under frontend/ or backend/"


@pytest.mark.parametrize("path", SOURCE_FILES, ids=_rel)
def test_qt_free_packages_import_no_qt(path):
    if (not path.is_relative_to(BACKEND_ROOT)
            or path.relative_to(BACKEND_ROOT).parts[0] not in QT_FREE_PACKAGES):
        pytest.skip("GUI or top-level module")
    hits = [(n, ln) for n, ln in _imported_names(_parse(path)) if n.split(".")[0] in QT_ROOTS]
    assert not hits, f"{_rel(path)} imports Qt: {hits}"


@pytest.mark.parametrize("path", SOURCE_FILES, ids=_rel)
def test_network_imports_only_in_allowlist(path):
    hits = [(n, ln) for n, ln in _imported_names(_parse(path)) if _is_network(n)]
    if _rel(path) in NETWORK_ALLOWLIST:
        return
    assert not hits, f"{_rel(path)} imports network modules: {hits}"


def test_urllib_parse_is_not_treated_as_network():
    assert not _is_network("urllib.parse")
    assert _is_network("urllib.request") and _is_network("http.client") and _is_network("ssl")


def test_network_allowlist_files_exist_and_use_network():
    for rel in NETWORK_ALLOWLIST:
        path = PROJECT_ROOT / rel
        assert path.is_file(), rel
        assert any(_is_network(n) for n, _ in _imported_names(_parse(path))), rel


def test_scan_service_imports_no_network_module():
    path = BACKEND_ROOT / "services" / "scan_service.py"
    hits = [(n, ln) for n, ln in _imported_names(_parse(path)) if _is_network(n)]
    assert not hits, hits


def _handlers(tree: ast.AST):
    return [n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler)]


def _handler_type_names(handler: ast.ExceptHandler) -> set[str]:
    node = handler.type
    if node is None:
        return set()
    elts = node.elts if isinstance(node, ast.Tuple) else [node]
    names = set()
    for elt in elts:
        if isinstance(elt, ast.Name):
            names.add(elt.id)
        elif isinstance(elt, ast.Attribute):
            names.add(elt.attr)
    return names


@pytest.mark.parametrize("path", SOURCE_FILES, ids=_rel)
def test_no_bare_except(path):
    bare = [h.lineno for h in _handlers(_parse(path)) if h.type is None]
    assert not bare, f"{_rel(path)} has bare except at lines {bare}"


def test_broad_except_only_in_allowlist_and_never_silent():
    seen: dict[str, int] = {}
    problems: list[str] = []
    for path in SOURCE_FILES:
        rel = _rel(path)
        for handler in _handlers(_parse(path)):
            if _handler_type_names(handler) & {"Exception", "BaseException"}:
                seen[rel] = seen.get(rel, 0) + 1
                if all(isinstance(stmt, ast.Pass) for stmt in handler.body):
                    problems.append(f"{rel}:{handler.lineno} silently swallows")
    for rel, count in seen.items():
        allowed = BROAD_EXCEPT_ALLOWLIST.get(rel)
        if allowed is None:
            problems.append(f"{rel}: unexpected broad except x{count}")
        elif count != allowed[0]:
            problems.append(f"{rel}: expected {allowed[0]} broad excepts, found {count}")
    for rel, (count, _reason) in BROAD_EXCEPT_ALLOWLIST.items():
        if rel not in seen:
            problems.append(f"{rel}: allowlisted but has no broad except (stale entry)")
    assert not problems, problems


def test_only_python_files_under_source_and_tools():
    stray = []
    for root in (FRONTEND_ROOT, BACKEND_ROOT, TOOLS_ROOT):
        for path in root.rglob("*"):
            if any(path.is_relative_to(folder) for folder in DATA_FOLDERS):
                continue
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".py":
                stray.append(_rel(path))
    assert not stray, stray


def test_backend_tests_import_no_qt_or_frontend():
    problems = []
    for path in _py_files(BACKEND_TESTS):
        for name, line in _imported_names(_parse(path)):
            root = name.split(".")[0]
            if root in QT_ROOTS or root == "frontend":
                problems.append(f"{_rel(path)}:{line} imports {name}")
    assert not problems, problems


def test_web_verifier_never_disables_tls_verification():
    tree = _parse(BACKEND_ROOT / "services" / "web_verifier.py")
    problems: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in {"CERT_NONE", "_create_unverified_context"}:
            problems.append(f"line {node.lineno}: {node.attr}")
        elif isinstance(node, ast.Name) and node.id in {"CERT_NONE", "_create_unverified_context"}:
            problems.append(f"line {node.lineno}: {node.id}")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (isinstance(target, ast.Attribute) and target.attr == "check_hostname"
                        and isinstance(node.value, ast.Constant) and node.value.value is False):
                    problems.append(f"line {node.lineno}: check_hostname = False")
    assert not problems, problems


def test_web_verifier_uses_default_context():
    tree = _parse(BACKEND_ROOT / "services" / "web_verifier.py")
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == "create_default_context"]
    assert calls


def _is_log_call(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id in LOG_FUNCS
    if isinstance(func, ast.Attribute):
        if func.attr in LOG_FUNCS:
            return True
        if func.attr in LOG_LEVELS:
            base = func.value
            return isinstance(base, ast.Name) and base.id in LOG_BASES
    return False


def _log_violations(tree: ast.AST) -> list[str]:
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_log_call(node):
            args = list(node.args) + [kw.value for kw in node.keywords]
            for arg in args:
                for sub in ast.walk(arg):
                    name = None
                    if isinstance(sub, ast.Name):
                        name = sub.id
                    elif isinstance(sub, ast.Attribute):
                        name = sub.attr
                    if name and FORBIDDEN_LOG_NAME.match(name):
                        out.append(f"line {node.lineno}: logs variable {name!r}")
    return out


@pytest.mark.parametrize("path", SOURCE_FILES, ids=_rel)
def test_logging_calls_never_pass_url_or_text_variables(path):
    hits = _log_violations(_parse(path))
    assert not hits, f"{_rel(path)}: {hits}"


def test_log_checker_detects_violations():
    tree = ast.parse("import logging\nlog = logging.getLogger('x')\nlog.warning('bad %s', url)\n"
                     "log_unexpected(exc, context=payload)\nlog.info('ok')\n")
    assert len(_log_violations(tree)) == 2
