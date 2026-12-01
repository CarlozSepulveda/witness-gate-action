#!/usr/bin/env python3
"""
Witness Gate v0.7 - Detector de deriva semántica con procedencia + dataclasses/Pydantic.
Niveles de procedencia:
 1. explicit_file    : el usuario pasa un archivo .py puntual.
 2. ast_file_binding : el AST detecta referencia literal al archivo de config (open / Path).
 3. directory_scoped : restringe el cruce a los .py dentro del mismo directorio/subárbol del config.
Extractor AST:
 - Subscript literal: cfg['clave']
 - .get() literal: cfg.get('clave')
 - Campos tipados de @dataclass
 - Campos tipados de modelos Pydantic (BaseModel / BaseSettings)
"""
import ast
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

NOISE_ROOTS = {"np", "numpy", "pd", "pandas", "sp", "scipy", "requests", "time", "os", "sys", "re", "math", "Path"}
DEFAULT_EXCLUDED_DIRS = {"tests", "examples", "fixtures", "test", "example", "__pycache__", ".venv", "venv"}
PYDANTIC_BASES = {"BaseModel", "BaseSettings"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_with_pyyaml(p: Path):
    import yaml
    with open(p, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def parse_with_ruamel(p: Path):
    from ruamel.yaml import YAML
    y = YAML(typ="safe")
    with open(p, "r", encoding="utf-8") as f:
        return y.load(f)


def to_unquoted_key_yaml(obj, indent: int = 0) -> str:
    sp = "  " * indent
    if isinstance(obj, dict):
        lines = []
        for k, v in obj.items():
            key_str = str(k)
            if isinstance(v, (dict, list)) and len(v) > 0:
                lines.append(f"{sp}{key_str}:")
                lines.append(to_unquoted_key_yaml(v, indent + 1))
            else:
                lines.append(f"{sp}{key_str}: {json.dumps(v, ensure_ascii=False)}")
        return "\n".join(lines)
    if isinstance(obj, list):
        lines = []
        for item in obj:
            if isinstance(item, (dict, list)) and len(item) > 0:
                lines.append(f"{sp}-")
                lines.append(to_unquoted_key_yaml(item, indent + 1))
            else:
                lines.append(f"{sp}- {json.dumps(item, ensure_ascii=False)}")
        return "\n".join(lines)
    return f"{sp}{json.dumps(obj, ensure_ascii=False)}"


def classify_drift(left_val, right_val) -> str:
    return "type_change" if type(left_val) != type(right_val) else "silent_value_drift"


def diff_trees(a, b, path="", out=None):
    if out is None:
        out = []
    if type(a) != type(b):
        out.append({
            "parent_path": ".".join(path.lstrip(".").split(".")[:-1]),
            "path": path.lstrip("."),
            "leaf_key": path.split(".")[-1].split("[")[0],
            "left_val": repr(a) if a is None else a,
            "left_type": type(a).__name__,
            "right_val": repr(b) if b is None else b,
            "right_type": type(b).__name__,
            "drift_kind": "type_change",
        })
        return out
    if isinstance(a, dict):
        all_keys = sorted(set(a.keys()) | set(b.keys()), key=lambda x: (str(type(x).__name__), str(x)))
        for k in all_keys:
            sub = f"{path}.{k}" if path else str(k)
            if k not in a:
                out.append({
                    "parent_path": path.lstrip("."),
                    "path": sub,
                    "leaf_key": str(k),
                    "left_val": "<missing>",
                    "left_type": "Missing",
                    "right_val": b[k] if not isinstance(b[k], (dict, list)) else f"<{type(b[k]).__name__}>",
                    "right_type": type(b[k]).__name__,
                    "drift_kind": "key_type_or_name_drift",
                })
            elif k not in b:
                out.append({
                    "parent_path": path.lstrip("."),
                    "path": sub,
                    "leaf_key": str(k),
                    "left_val": a[k] if not isinstance(a[k], (dict, list)) else f"<{type(a[k]).__name__}>",
                    "left_type": type(a[k]).__name__,
                    "right_val": "<missing>",
                    "right_type": "Missing",
                    "drift_kind": "key_type_or_name_drift",
                })
            else:
                diff_trees(a[k], b[k], sub, out)
    elif isinstance(a, list):
        for i in range(max(len(a), len(b))):
            av = a[i] if i < len(a) else "<missing>"
            bv = b[i] if i < len(b) else "<missing>"
            diff_trees(av, bv, f"{path}[{i}]", out)
    elif a != b:
        out.append({
            "parent_path": ".".join(path.lstrip(".").split(".")[:-1]),
            "path": path.lstrip("."),
            "leaf_key": path.split(".")[-1].split("[")[0],
            "left_val": a,
            "left_type": type(a).__name__,
            "right_val": b,
            "right_type": type(b).__name__,
            "drift_kind": classify_drift(a, b),
        })
    return out


def root_name(node: ast.AST) -> str:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Call):
        return root_name(node.func)
    return ""


def _decorator_name(dec: ast.AST) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def _base_name(base: ast.AST) -> str:
    if isinstance(base, ast.Name):
        return base.id
    if isinstance(base, ast.Attribute):
        return base.attr
    return ""


def collect_consumer_files(target: Path, exclude_tests: bool) -> tuple[list[Path], list[str]]:
    resolved_target = target.resolve()
    if resolved_target.is_file():
        return [resolved_target], []

    included, excluded = [], []
    for p in sorted(resolved_target.rglob("*.py")):
        rp = p.resolve()
        rel_parts = [part.lower() for part in rp.relative_to(resolved_target).parts]
        if ".git" in rel_parts:
            continue
        if exclude_tests and (set(rel_parts[:-1]) & DEFAULT_EXCLUDED_DIRS):
            excluded.append("/".join(rel_parts))
        else:
            included.append(rp)
    return included, excluded


def extract_referenced_config_strings(py_path: Path) -> set[str]:
    refs = set()
    try:
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    except Exception:
        return refs
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fname = root_name(node.func)
            if fname in {"open", "Path"} or (isinstance(node.func, ast.Attribute) and node.func.attr in {"open", "read_text"}):
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        refs.add(arg.value.replace("\\", "/"))
    return refs


def resolve_provenance_consumers(cfg_path: Path, candidate_py: list[Path], repo_root: Path) -> tuple[list[Path], str]:
    cfg_res = cfg_path.resolve()
    root_res = repo_root.resolve()
    try:
        cfg_rel = str(cfg_res.relative_to(root_res)).replace("\\", "/")
    except ValueError:
        cfg_rel = cfg_res.name

    ast_bound = []
    for py_p in candidate_py:
        refs = extract_referenced_config_strings(py_p)
        same_dir = (py_p.parent == cfg_res.parent)
        for r in refs:
            if r.endswith(cfg_rel) or (same_dir and r.endswith(cfg_res.name)):
                ast_bound.append(py_p)
                break
    if ast_bound:
        return ast_bound, "ast_file_binding"

    cfg_dir = cfg_res.parent
    dir_scoped = [p for p in candidate_py if p.parent == cfg_dir or cfg_dir in p.parents]
    return dir_scoped, "directory_scoped"


def extract_contract(py_files: list[Path]) -> dict:
    """Extrae claves consumidas por subscript literal, .get(), @dataclass y modelos Pydantic."""
    contract = {}
    for py_path in py_files:
        tree = ast.parse(py