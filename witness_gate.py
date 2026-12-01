#!/usr/bin/env python3
"""
Witness Gate v0.7 - Detector de deriva semántica con procedencia + dataclasses/Pydantic.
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
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            line = getattr(node, "lineno", 0)
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                if root_name(node.value) not in NOISE_ROOTS:
                    key = node.slice.value
                    contract.setdefault(key, []).append({
                        "file": py_path.name,
                        "line": line,
                        "severity": "HIGH",
                        "source_kind": "subscript",
                        "pattern": ast.unparse(node),
                    })
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                if root_name(node.func.value) not in NOISE_ROOTS:
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        key = node.args[0].value
                        contract.setdefault(key, []).append({
                            "file": py_path.name,
                            "line": line,
                            "severity": "MEDIUM",
                            "source_kind": "dict_get",
                            "pattern": ast.unparse(node),
                        })
            elif isinstance(node, ast.ClassDef):
                is_dc = any(_decorator_name(d) == "dataclass" for d in node.decorator_list)
                is_pyd = any(_base_name(b) in PYDANTIC_BASES for b in node.bases)
                if is_dc or is_pyd:
                    src_kind = "pydantic_field" if is_pyd else "dataclass_field"
                    for stmt in node.body:
                        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                            field_name = stmt.target.id
                            if field_name.startswith("_") or field_name == "model_config":
                                continue
                            contract.setdefault(field_name, []).append({
                                "file": py_path.name,
                                "line": getattr(stmt, "lineno", line),
                                "severity": "MEDIUM",
                                "source_kind": src_kind,
                                "pattern": f"{node.name}.{field_name}: {ast.unparse(stmt.annotation)}",
                            })
    return contract


def build_limitations(mode: str, consumer_desc: str, provenance_kind: str, exclude_tests: bool, excluded_count: int) -> dict:
    parsers_cov = (
        ["PyYAML (safe_load, YAML 1.1)", "ruamel.yaml (typ='safe', YAML 1.2)"]
        if mode == "parser-diff"
        else ["json.loads (RFC 8259)", "PyYAML (safe_load sobre YAML con claves sin comillas)"]
    )
    return {
        "parsers_covered": parsers_cov,
        "parsers_not_covered": ["L4YAML", "libyaml puro", "js-yaml", "ruamel typ='rt'", "ruamel typ='base'"],
        "provenance_resolution": {
            "active_level": provenance_kind,
            "semantics": "ast_file_binding = carga literal detectada en open()/Path(); directory_scoped = restringido al mismo directorio/subárbol del archivo de config.",
        },
        "consumer_extraction": {
            "scope_note": consumer_desc,
            "test_fixture_policy": (
                f"Excluidas carpetas de pruebas/ejemplos ({sorted(DEFAULT_EXCLUDED_DIRS)}); {excluded_count} archivo(s) omitidos."
                if exclude_tests
                else "Incluidas carpetas de pruebas/ejemplos (--include-tests)."
            ),
            "covers": [
                "Subscript con clave literal",
                ".get() con clave literal",
                "Campos tipados en clases @dataclass",
                "Campos tipados en modelos Pydantic (BaseModel / BaseSettings)",
            ],
            "does_not_cover": [
                "alias dinámicos en Pydantic Field(alias=...)",
                "getattr(config, campo, default) dinámico",
                "claves dinámicas cfg[variable]",
                "configuración leída de variables de entorno o secrets",
            ],
        },
        "reproducibility": "Reproducible recalculando SHA-256 del JSON canónico (sort_keys=True) sin 'certificate_sha256'.",
    }


def main() -> int:
    raw_args = sys.argv[1:]
    include_tests = "--include-tests" in raw_args
    args = [a for a in raw_args if a != "--include-tests"]
    exclude_tests = not include_tests

    if len(args) < 3:
        print(
            "Uso: python3 witness_gate.py <parser-diff|json-yaml-roundtrip> <config_o_json> <consumidor.py_o_carpeta> [salida_cert.json] [--include-tests]",
            file=sys.stderr,
        )
        return 1

    mode = args[0]
    cfg_path = Path(args[1])
    consumer_target = Path(args[2])
    out_path = Path(args[3]) if len(args) >= 4 else Path("witness_gate_certificate.json")

    candidate_py, excluded_files = collect_consumer_files(consumer_target, exclude_tests=exclude_tests)
    if consumer_target.is_file():
        py_files, provenance_kind = candidate_py, "explicit_file"
    else:
        py_files, provenance_kind = resolve_provenance_consumers(cfg_path, candidate_py, consumer_target)

    if mode == "parser-diff":
        left_tree = parse_with_pyyaml(cfg_path)
        right_tree = parse_with_ruamel(cfg_path)
        drift_mode = "parser_vs_parser_drift"
    elif mode == "json-yaml-roundtrip":
        import yaml
        left_tree = json.loads(cfg_path.read_text(encoding="utf-8"))
        right_tree = yaml.safe_load(to_unquoted_key_yaml(left_tree))
        drift_mode = "serialization_roundtrip_drift"
    else:
        print(f"Modo no soportado: {mode}", file=sys.stderr)
        return 1

    raw_diffs = diff_trees(left_tree, right_tree)
    contract = extract_contract(py_files)

    key_drifts_by_parent = {}
    for d in raw_diffs:
        if d["drift_kind"] == "key_type_or_name_drift":
            key_drifts_by_parent.setdefault(d["parent_path"], []).append(d)

    collapsed_mirror_paths = set()
    for parent, items in key_drifts_by_parent.items():
        exact_items = [x for x in items if x["leaf_key"] in contract]
        mirror_items = [x for x in items if x["leaf_key"] not in contract]
        if exact_items and mirror_items:
            for m in mirror_items:
                collapsed_mirror_paths.add(m["path"])

    impact_witnesses, ignored = [], []
    for d in raw_diffs:
        if d["path"] in collapsed_mirror_paths:
            continue
        leaf = d["leaf_key"]
        if leaf in contract:
            impact_witnesses.append({
                "field": d["path"],
                "matched_consumer_key": leaf,
                "drift_kind": d["drift_kind"],
                "provenance_kind": provenance_kind,
                "left_val": d["left_val"],
                "left_type": d["left_type"],
                "right_val": d["right_val"],
                "right_type": d["right_type"],
                "consumer_sites": contract[leaf],
            })
        else:
            ignored.append(d["path"])

    breakdown = {}
    for w in impact_witnesses:
        breakdown[w["drift_kind"]] = breakdown.get(w["drift_kind"], 0) + 1

    consumer_sha = sha256_bytes("".join(sha256_bytes(p.read_bytes()) for p in py_files).encode("utf-8"))

    cert = {
        "protocol": "WitnessGate-v0.7",
        "drift_mode": drift_mode,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            "config_file": str(cfg_path),
            "config_sha256": sha256_bytes(cfg_path.read_bytes()),
            "consumer_target": str(consumer_target),
            "consumer_sha256": consumer_sha,
            "provenance_kind": provenance_kind,
            "consumer_files_bound": len(py_files),
            "excluded_test_or_example_files_count": len(excluded_files),
        },
        "summary": {
            "raw_parser_diffs": len(raw_diffs),
            "distinct_drift_events": len(impact_witnesses),
            "impact_witnesses_count": len(impact_witnesses),
            "drift_kind_breakdown": breakdown,
            "diff_sides_collapsed": len(collapsed_mirror_paths),
            "filtered_noise_diffs": len(ignored),
            "filtered_noise_paths": ignored,
        },
        "limitations": build_limitations(
            mode,
            f"Análisis estático sobre {len(py_files)} archivo(s) vinculados ({provenance_kind}).",
            provenance_kind=provenance_kind,
            exclude_tests=exclude_tests,
            excluded_count=len(excluded_files),
        ),
        "impact_witnesses": impact_witnesses,
    }

    canonical = json.dumps(cert, indent=2, sort_keys=True, ensure_ascii=False)
    cert["certificate_sha256"] = sha256_bytes(canonical.encode("utf-8"))
    out_path.write_text(json.dumps(cert, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"=== CERTIFICADO WITNESS GATE v0.7 ({drift_mode} | {provenance_kind}) ===")
    print(f"Archivo salida      : {out_path}")
    print(f"Consumidores .py    : {len(py_files)} vinculados / {len(excluded_files)} excluidos")
    print(f"Certificado SHA-256 : {cert['certificate_sha256']}")
    print(f"Resumen             : raw={len(raw_diffs)} | distinct={len(impact_witnesses)} | filtradas={len(ignored)}")

    if len(impact_witnesses) > 0:
        print(f"Estado              : BLOQUEADO ({len(impact_witnesses)} deriva(s) de impacto detectada(s))")
        return 1

    print("Estado              : OK (sin derivas de impacto)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())