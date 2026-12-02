#!/usr/bin/env python3
"""
Witness Gate v0.9 (v1.2-cli) — Auditoría Formal Determinista en Cascada (AST Simbólico + MILP + Diagnóstico Mínimo)
=======================================================================================
Uso estándar:
    python witness_gate_cascade.py <archivo_v1.py> <archivo_v2.py>
    python witness_gate_cascade.py igc_acumulado.py igc_tabla_sii_ok.py --out cert.json

Novedades v1.1 (sobre v1.0-cli):
  - Variables locales (x = ...), asignaciones compuestas (+=, -=, *=, /=) y flujo
    secuencial tras bloques if/elif/else.
  - Funciones lineales por tramos nativas: min(), max(), abs() con poda inmediata
    de estados inalcanzables vía HiGHS (evita explosión exponencial 2^k).
  - Comparaciones encadenadas (ej. 13.5 < r <= 30.0).

Arquitectura en 3 capas deterministas (Zero-RNG + AST -> MILP HiGHS):
  Capa 1: Detección exacta de ramas muertas (inalcanzables) y solapamientos if/elif.
  Capa 2: Barrido determinista Zero-RNG (vértices + secuencia de Kronecker con primos).
  Capa 3: Verificador Adversario Exacto (AST -> MILP) que maximiza |v1(x) - v2(x)|
          o emite certificado matemático de equivalencia total (UNSAT).

Códigos de salida estándar (CI/CD):
  0 -> CERTIFIED_EQUIVALENT_UNSAT (equivalencia demostrada en todo el dominio)
  1 -> BLOCKED (divergencia demostrada con contraejemplo verificable)
  2 -> INCONCLUSIVE (regla no lineal sin contraejemplo en Capa 2; no certifica UNSAT)
"""

import argparse
import ast
import hashlib
import importlib.util
import inspect
import json
import math
import os
import sys
import time
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, get_args, get_origin, get_type_hints

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]


# ==============================================================================
# 1. UTILIDADES DE CARGA Y EXTRACCIÓN DE DOMINIO TIPADO
# ==============================================================================
class NonLinearExpressionError(Exception):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module_from_path(path: Path, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, str(path.resolve()))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"No se pudo cargar el archivo Python: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _is_pydantic_model(obj) -> bool:
    return inspect.isclass(obj) and hasattr(obj, "model_fields") and hasattr(obj, "model_validate")


def _extract_bounds_from_meta(meta_list, is_int: bool) -> tuple[float, float]:
    lb, ub = -1e6, 1e6
    for meta in meta_list:
        ge = getattr(meta, "ge", None)
        gt = getattr(meta, "gt", None)
        le = getattr(meta, "le", None)
        lt = getattr(meta, "lt", None)
        if ge is not None:
            lb = max(lb, float(ge))
        if gt is not None:
            lb = max(lb, float(gt) + (1.0 if is_int else 1e-4))
        if le is not None:
            ub = min(ub, float(le))
        if lt is not None:
            ub = min(ub, float(lt) - (1.0 if is_int else 1e-4))
    return lb, ub


def extract_domain(model_cls) -> list[dict]:
    vars_info = []
    if _is_pydantic_model(model_cls):
        for name, finfo in model_cls.model_fields.items():
            ann = finfo.annotation
            is_int = (ann is int)
            lb, ub = _extract_bounds_from_meta(finfo.metadata, is_int)
            vars_info.append({"name": name, "is_int": is_int, "lb": lb, "ub": ub})
        return vars_info

    if is_dataclass(model_cls):
        hints = get_type_hints(model_cls, include_extras=True)
        for f in fields(model_cls):
            hint = hints.get(f.name, f.type)
            base_type = hint
            meta_list = []
            if get_origin(hint) is Annotated:
                args = get_args(hint)
                base_type = args[0]
                meta_list = list(args[1:])
            is_int = (base_type is int)
            lb, ub = _extract_bounds_from_meta(meta_list, is_int)
            vars_info.append({"name": f.name, "is_int": is_int, "lb": lb, "ub": ub})
        return vars_info

    raise TypeError(f"El modelo '{model_cls}' debe ser un @dataclass o Pydantic BaseModel.")


def _local_functions(mod) -> dict[str, Any]:
    return {
        name: obj
        for name, obj in inspect.getmembers(mod, inspect.isfunction)
        if obj.__module__ == mod.__name__ and not name.startswith("_")
    }


def _local_models(mod) -> dict[str, Any]:
    out = {}
    for name, obj in inspect.getmembers(mod, inspect.isclass):
        if obj.__module__ != mod.__name__ or name.startswith("_"):
            continue
        if _is_pydantic_model(obj) or is_dataclass(obj):
            if name == "Range" and is_dataclass(obj):
                continue
            out[name] = obj
    return out


def discover_targets(mod1, mod2, func_name: str | None, model_name: str | None):
    funcs1 = _local_functions(mod1)
    funcs2 = _local_functions(mod2)

    if func_name:
        if func_name not in funcs1:
            raise ValueError(f"Función '{func_name}' no encontrada en v1. Disponibles: {list(funcs1)}")
        if func_name not in funcs2:
            raise ValueError(f"Función '{func_name}' no encontrada en v2. Disponibles: {list(funcs2)}")
        fn1, fn2 = funcs1[func_name], funcs2[func_name]
    else:
        shared = sorted(set(funcs1) & set(funcs2))
        if len(shared) == 1:
            fn1, fn2 = funcs1[shared[0]], funcs2[shared[0]]
        elif len(funcs1) == 1 and len(funcs2) == 1:
            fn1 = next(iter(funcs1.values()))
            fn2 = next(iter(funcs2.values()))
        else:
            raise ValueError(f"Ambigüedad al detectar función. Usa --func. v1={list(funcs1)}, v2={list(funcs2)}")

    def resolve_model(mod, fn, explicit_name):
        if explicit_name:
            if not hasattr(mod, explicit_name):
                raise ValueError(f"Modelo '{explicit_name}' no encontrado en {mod.__name__}.")
            return getattr(mod, explicit_name)
        try:
            hints = get_type_hints(fn)
            sig = inspect.signature(fn)
            params = list(sig.parameters.keys())
            if params and params[0] in hints:
                cand = hints[params[0]]
                if _is_pydantic_model(cand) or is_dataclass(cand):
                    return cand
        except Exception:
            pass
        mods = _local_models(mod)
        if len(mods) == 1:
            return next(iter(mods.values()))
        raise ValueError(f"No se pudo inferir el modelo de dominio en {mod.__name__}. Usa --model.")

    m1 = resolve_model(mod1, fn1, model_name)
    m2 = resolve_model(mod2, fn2, model_name)
    d1 = extract_domain(m1)
    d2 = extract_domain(m2)
    if d1 != d2:
        raise ValueError(f"Los dominios/campos de los modelos en v1 y v2 difieren. v1={d1} | v2={d2}")
    return fn1, fn2, m1, m2, d1


# ==============================================================================
# 2. SOLVER MILP (HiGHS) Y EJECUTOR SIMBÓLICO LINEAL POR TRAMOS CON PODA
# ==============================================================================
def solve_milp(conjs: list[tuple], vars_info: list[dict], c_obj=None):
    n = len(vars_info)
    lb = np.array([v["lb"] for v in vars_info], dtype=np.float64)
    ub = np.array([v["ub"] for v in vars_info], dtype=np.float64)
    integrality = np.array([1 if v["is_int"] else 0 for v in vars_info], dtype=np.int32)
    c_vec = np.zeros(n, dtype=np.float64) if c_obj is None else np.asarray(c_obj, dtype=np.float64)

    if len(conjs) == 0:
        res = milp(c=c_vec, integrality=integrality, bounds=Bounds(lb, ub))
    else:
        A = np.vstack([a for a, _ in conjs])
        b_u = np.array([b for _, b in conjs], dtype=np.float64)
        b_l = np.full(len(conjs), -np.inf, dtype=np.float64)
        res = milp(
            c=c_vec,
            integrality=integrality,
            bounds=Bounds(lb, ub),
            constraints=LinearConstraint(A, b_l, b_u),
        )
    if res.success and res.x is not None:
        return True, res.x
    return False, None


def _is_feasible(conjs: list[tuple], vars_info: list[dict]) -> bool:
    return solve_milp(conjs, vars_info)[0]


def _make_cmp_constraints(lv, lc, op, rv, rc, is_int_arr: list[bool], eps: float = 1e-4):
    """Retorna (pos_dnf, neg_dnf) para una comparación lineal atómica (lv.x+lc op rv.x+rc)."""
    a = lv - rv
    c0 = lc - rc
    n_vars = len(is_int_arr)
    all_int = (
        all(is_int_arr[i] and abs(a[i] - round(a[i])) < 1e-9 for i in range(n_vars) if abs(a[i]) > 1e-12)
        and abs(c0 - round(c0)) < 1e-9
    )
    gap = 1.0 if all_int else eps
    if isinstance(op, ast.Gt):
        return [[(-a, c0 - gap)]], [[(a, -c0)]]
    if isinstance(op, ast.GtE):
        return [[(-a, c0)]], [[(a, -c0 - gap)]]
    if isinstance(op, ast.Lt):
        return [[(a, -c0 - gap)]], [[(-a, c0)]]
    if isinstance(op, ast.LtE):
        return [[(a, -c0)]], [[(-a, c0 - gap)]]
    if isinstance(op, ast.Eq):
        return [[(a, -c0), (-a, c0)]], [[(a, -c0 - gap)], [(-a, c0 - gap)]]
    if isinstance(op, ast.NotEq):
        return [[(a, -c0 - gap)], [(-a, c0 - gap)]], [[(a, -c0), (-a, c0)]]
    raise NonLinearExpressionError(f"Operador no soportado: {op}")


def eval_pwl_expr(node: ast.AST, env: dict, conjs: list[tuple], vars_info: list[dict], var_idx: dict[str, int], is_int_arr: list[bool]):
    """
    Evalúa una expresión lineal por tramos en un estado (env, conjs).
    Retorna lista de ramas factibles: [(extra_conjs, (vec, const)), ...].
    Soporta variables locales, atributos del modelo, +, -, *const, /const, min(), max(), abs().
    """
    n_vars = len(vars_info)

    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return [(conjs, (np.zeros(n_vars, dtype=np.float64), float(node.value)))]

    if isinstance(node, ast.Name):
        if node.id in env:
            return [(conjs, env[node.id])]
        raise NonLinearExpressionError(f"Variable no definida en entorno simbólico: {node.id}")

    if isinstance(node, ast.Attribute) and node.attr in var_idx:
        vec = np.zeros(n_vars, dtype=np.float64)
        vec[var_idx[node.attr]] = 1.0
        return [(conjs, (vec, 0.0))]

    if isinstance(node, ast.UnaryOp):
        branches = eval_pwl_expr(node.operand, env, conjs, vars_info, var_idx, is_int_arr)
        if isinstance(node.op, ast.USub):
            return [(c, (-v, -k)) for c, (v, k) in branches]
        if isinstance(node.op, ast.UAdd):
            return branches

    if isinstance(node, ast.BinOp):
        left_b = eval_pwl_expr(node.left, env, conjs, vars_info, var_idx, is_int_arr)
        out = []
        for lc_conjs, (lv, lk) in left_b:
            right_b = eval_pwl_expr(node.right, env, lc_conjs, vars_info, var_idx, is_int_arr)
            for rc_conjs, (rv, rk) in right_b:
                if isinstance(node.op, ast.Add):
                    out.append((rc_conjs, (lv + rv, lk + rk)))
                elif isinstance(node.op, ast.Sub):
                    out.append((rc_conjs, (lv - rv, lk - rk)))
                elif isinstance(node.op, ast.Mult):
                    if np.all(np.abs(lv) < 1e-12):
                        out.append((rc_conjs, (lk * rv, lk * rk)))
                    elif np.all(np.abs(rv) < 1e-12):
                        out.append((rc_conjs, (rk * lv, lk * rk)))
                    else:
                        raise NonLinearExpressionError(f"Expresión no lineal o no soportada: {ast.unparse(node)}")
                elif isinstance(node.op, ast.Div):
                    if np.all(np.abs(rv) < 1e-12) and abs(rk) > 1e-12:
                        out.append((rc_conjs, (lv / rk, lk / rk)))
                    else:
                        raise NonLinearExpressionError(f"División no lineal o por cero: {ast.unparse(node)}")
                else:
                    raise NonLinearExpressionError(f"Operador binario no soportado: {ast.unparse(node)}")
        return out

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        fname = node.func.id
        if fname == "abs" and len(node.args) == 1:
            branches = eval_pwl_expr(node.args[0], env, conjs, vars_info, var_idx, is_int_arr)
            out = []
            for b_conjs, (v, k) in branches:
                # Rama 1: v.x + k >= 0  <=>  -v.x <= k
                c_pos = b_conjs + [(-v, k)]
                if _is_feasible(c_pos, vars_info):
                    out.append((c_pos, (v, k)))
                # Rama 2: v.x + k <= 0  <=>   v.x <= -k
                c_neg = b_conjs + [(v, -k)]
                if _is_feasible(c_neg, vars_info):
                    out.append((c_neg, (-v, -k)))
            return out

        if fname in {"min", "max"} and len(node.args) >= 2:
            # Reducción secuencial binaria con poda inmediata de politopos infactibles
            acc_branches = eval_pwl_expr(node.args[0], env, conjs, vars_info, var_idx, is_int_arr)
            for arg in node.args[1:]:
                next_acc = []
                for c_a, (va, ka) in acc_branches:
                    b_branches = eval_pwl_expr(arg, env, c_a, vars_info, var_idx, is_int_arr)
                    for c_b, (vb, kb) in b_branches:
                        diff_v = va - vb
                        diff_k = ka - kb
                        if np.all(np.abs(diff_v) < 1e-12):
                            # Constante exacta: sin ramificación
                            if fname == "min":
                                next_acc.append((c_b, (va, ka) if diff_k <= 0 else (vb, kb)))
                            else:
                                next_acc.append((c_b, (va, ka) if diff_k >= 0 else (vb, kb)))
                        else:
                            # a <= b <=> (va - vb).x <= -(ka - kb)
                            c_le = c_b + [(diff_v, -diff_k)]
                            c_ge = c_b + [(-diff_v, diff_k)]
                            if fname == "min":
                                if _is_feasible(c_le, vars_info):
                                    next_acc.append((c_le, (va, ka)))
                                if _is_feasible(c_ge, vars_info):
                                    next_acc.append((c_ge, (vb, kb)))
                            else:
                                if _is_feasible(c_ge, vars_info):
                                    next_acc.append((c_ge, (va, ka)))
                                if _is_feasible(c_le, vars_info):
                                    next_acc.append((c_le, (vb, kb)))
                acc_branches = next_acc
            return acc_branches

    raise NonLinearExpressionError(f"Expresión no lineal o no soportada: {ast.unparse(node)}")


def eval_cond_dnf(node: ast.AST, env: dict, conjs: list[tuple], vars_info: list[dict], var_idx: dict[str, int], is_int_arr: list[bool]):
    """
    Evalúa una condición booleana (incluyendo comparaciones encadenadas a < x <= b, and, or, not).
    Retorna (true_conjs_list, false_conjs_list) a partir de la conjunción actual conjs.
    """
    if isinstance(node, ast.Compare):
        # Descomponer comparaciones encadenadas (e0 op0 e1 op1 e2 ...) en conjunción de pares
        operands = [node.left] + list(node.comparators)
        pair_pos = [conjs]
        pair_neg = []
        for idx_op, op in enumerate(node.ops):
            left_node = operands[idx_op]
            right_node = operands[idx_op + 1]
            new_pos = []
            for base_c in pair_pos:
                lb_list = eval_pwl_expr(left_node, env, base_c, vars_info, var_idx, is_int_arr)
                for lc_c, (lv, lk) in lb_list:
                    rb_list = eval_pwl_expr(right_node, env, lc_c, vars_info, var_idx, is_int_arr)
                    for rc_c, (rv, rk) in rb_list:
                        p_dnf, n_dnf = _make_cmp_constraints(lv, lk, op, rv, rk, is_int_arr)
                        for p_add in p_dnf:
                            cand = rc_c + p_add
                            if _is_feasible(cand, vars_info):
                                new_pos.append(cand)
                        for n_add in n_dnf:
                            cand = rc_c + n_add
                            if _is_feasible(cand, vars_info):
                                pair_neg.append(cand)
            pair_pos = new_pos
        return pair_pos, pair_neg

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        t_list, f_list = eval_cond_dnf(node.operand, env, conjs, vars_info, var_idx, is_int_arr)
        return f_list, t_list

    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        pos_list = [conjs]
        neg_list = []
        for val in node.values:
            next_pos = []
            for c_cur in pos_list:
                t_sub, f_sub = eval_cond_dnf(val, env, c_cur, vars_info, var_idx, is_int_arr)
                next_pos.extend(t_sub)
                neg_list.extend(f_sub)
            pos_list = next_pos
        return pos_list, neg_list

    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        pos_list = []
        neg_list = [conjs]
        for val in node.values:
            next_neg = []
            for c_cur in neg_list:
                t_sub, f_sub = eval_cond_dnf(val, env, c_cur, vars_info, var_idx, is_int_arr)
                pos_list.extend(t_sub)
                next_neg.extend(f_sub)
            neg_list = next_neg
        return pos_list, neg_list

    raise NonLinearExpressionError(f"Condición booleana no soportada: {ast.unparse(node)}")


def extract_paths(fn, vars_info: list[dict]):
    """
    Ejecutor simbólico completo del AST de la función con poda de politopos infactibles.
    Retorna:
      - live_paths: [(label, conjs, (ret_vec, ret_const)), ...]
      - branch_audit: {"all_if_labels": [...], "reachable_if_labels": [...], "guards_info": [(str, dnf_from_entry), ...]}
    """
    var_idx = {v["name"]: i for i, v in enumerate(vars_info)}
    is_int_arr = [v["is_int"] for v in vars_info]
    src = inspect.getsource(fn)
    tree = ast.parse(src)
    fdef = tree.body[0]

    all_if_labels = []
    reachable_if_labels = set()
    guards_info = []  # (guard_str, list_of_conjs_satisfying_guard_in_domain)

    def exec_block(stmts, active_states):
        """
        active_states: lista de (label, env, conjs) que aún no han retornado.
        Retorna: (returned_paths, fallthrough_states)
        """
        returned = []
        states = active_states
        for stmt in stmts:
            if not states:
                break
            # Ignorar docstrings
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue

            if isinstance(stmt, ast.Return):
                for lbl, env, conjs in states:
                    res_b = eval_pwl_expr(stmt.value, env, conjs, vars_info, var_idx, is_int_arr)
                    for r_conjs, (rv, rk) in res_b:
                        returned.append((lbl, r_conjs, (rv, rk)))
                states = []
                break

            elif isinstance(stmt, ast.Assign):
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                    raise NonLinearExpressionError(f"Asignación no soportada: {ast.unparse(stmt)}")
                target_name = stmt.targets[0].id
                next_states = []
                for lbl, env, conjs in states:
                    val_b = eval_pwl_expr(stmt.value, env, conjs, vars_info, var_idx, is_int_arr)
                    for v_conjs, expr_val in val_b:
                        new_env = dict(env)
                        new_env[target_name] = expr_val
                        next_states.append((lbl, new_env, v_conjs))
                states = next_states

            elif isinstance(stmt, ast.AugAssign):
                if not isinstance(stmt.target, ast.Name):
                    raise NonLinearExpressionError(f"Asignación compuesta no soportada: {ast.unparse(stmt)}")
                target_name = stmt.target.id
                fake_binop = ast.BinOp(left=ast.Name(id=target_name, ctx=ast.Load()), op=stmt.op, right=stmt.value)
                next_states = []
                for lbl, env, conjs in states:
                    val_b = eval_pwl_expr(fake_binop, env, conjs, vars_info, var_idx, is_int_arr)
                    for v_conjs, expr_val in val_b:
                        new_env = dict(env)
                        new_env[target_name] = expr_val
                        next_states.append((lbl, new_env, v_conjs))
                states = next_states

            elif isinstance(stmt, ast.If):
                guard_str = ast.unparse(stmt.test)
                if_lbl = f"if({guard_str})"
                if if_lbl not in all_if_labels:
                    all_if_labels.append(if_lbl)

                # Registrar solapamiento directo de la guarda (usando el primer entorno disponible sin restricciones previas)
                sample_env = states[0][1]
                g_pos_uncond, _ = eval_cond_dnf(stmt.test, sample_env, [], vars_info, var_idx, is_int_arr)
                guards_info.append((guard_str, g_pos_uncond))

                true_states = []
                false_states = []
                for trail, env, conjs in states:
                    t_list, f_list = eval_cond_dnf(stmt.test, env, conjs, vars_info, var_idx, is_int_arr)
                    base_trail = [t for t in trail if t != "root"]
                    for tc in t_list:
                        true_states.append((base_trail + [if_lbl], dict(env), tc))
                    for fc in f_list:
                        false_states.append((base_trail + [f"else({guard_str})"], dict(env), fc))

                if true_states:
                    reachable_if_labels.add(if_lbl)

                ret_t, ft_t = exec_block(stmt.body, true_states)
                returned.extend(ret_t)
                if stmt.orelse:
                    ret_f, ft_f = exec_block(stmt.orelse, false_states)
                    returned.extend(ret_f)
                    states = ft_t + ft_f
                else:
                    states = ft_t + false_states

            else:
                raise NonLinearExpressionError(f"Sentencia no soportada en verificación lineal: {type(stmt).__name__}")

        return returned, states

    live_paths, _ = exec_block(fdef.body, [(["root"], {}, [])])
    dead_branches = sorted(lbl for lbl in all_if_labels if lbl not in reachable_if_labels)
    return live_paths, dead_branches, guards_info


def vec_to_payload(x: np.ndarray, vars_info: list[dict]) -> dict[str, Any]:
    return {
        v["name"]: (int(round(float(x[i]))) if v["is_int"] else round(float(x[i]), 6))
        for i, v in enumerate(vars_info)
    }


# ==============================================================================
# 3. CASCADA DE 3 CAPAS DETERMINISTAS
# ==============================================================================
def find_overlapping_guards(guards, vars_info) -> list[str]:
    overlaps = []
    for i in range(len(guards)):
        for j in range(i + 1, len(guards)):
            g_i, dnf_i = guards[i]
            g_j, dnf_j = guards[j]
            if any(_is_feasible(c1 + c2, vars_info) for c1 in dnf_i for c2 in dnf_j):
                overlaps.append(f"[{g_i}] ∩ [{g_j}]")
    return overlaps


def layer1_structural_audit(vars_info, dead1, guards1, dead2, guards2) -> dict:
    return {
        "dead_branches_v1": dead1,
        "dead_branches_v2": dead2,
        "overlapping_guards_v1": find_overlapping_guards(guards1, vars_info),
        "overlapping_guards_v2": find_overlapping_guards(guards2, vars_info),
    }


def layer2_zero_rng_scan(m1, m2, vars_info, fn1, fn2, n_quasi=2048, diff_tol=1e-2):
    t0 = time.perf_counter()
    d = len(vars_info)
    lbs = np.array([v["lb"] for v in vars_info], dtype=np.float64)
    ubs = np.array([v["ub"] for v in vars_info], dtype=np.float64)

    pts = []
    if d <= 8:
        for mask in range(1 << d):
            u = np.array([1.0 if (mask & (1 << j)) else 0.0 for j in range(d)])
            pts.append(lbs + u * (ubs - lbs))
    pts.append(0.5 * (lbs + ubs))

    alphas = np.array([math.sqrt(SMALL_PRIMES[j % len(SMALL_PRIMES)]) for j in range(d)], dtype=np.float64)
    ks = np.arange(1, n_quasi + 1, dtype=np.float64)[:, None]
    U = (ks * alphas[None, :]) % 1.0
    Q = lbs[None, :] + U * (ubs - lbs)[None, :]
    all_pts = np.vstack([np.array(pts), Q])

    best_diff = 0.0
    best_witness = None
    best_y = (0.0, 0.0)
    first_hit_eval = None

    for idx in range(all_pts.shape[0]):
        payload = vec_to_payload(all_pts[idx], vars_info)
        y1 = float(fn1(m1(**payload)))
        y2 = float(fn2(m2(**payload)))
        diff = abs(y1 - y2)
        if diff >= diff_tol and first_hit_eval is None:
            first_hit_eval = idx + 1
        if diff > best_diff:
            best_diff = diff
            best_witness = payload
            best_y = (round(y1, 6), round(y2, 6))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "evals": int(all_pts.shape[0]),
        "found": bool(best_diff >= diff_tol),
        "first_hit_eval": first_hit_eval,
        "max_diff_found": round(best_diff, 6),
        "y1": best_y[0],
        "y2": best_y[1],
        "witness": best_witness if best_diff >= diff_tol else None,
    }, elapsed_ms



def format_affine_expr(vec: np.ndarray, const: float, vars_info: list[dict]) -> str:
    terms = []
    for i, v in enumerate(vars_info):
        coeff = float(vec[i])
        if abs(coeff) < 1e-12:
            continue
        if abs(coeff - 1.0) < 1e-9:
            terms.append(v["name"])
        elif abs(coeff + 1.0) < 1e-9:
            terms.append(f"-{v['name']}")
        else:
            terms.append(f"{round(coeff, 6)}*{v['name']}")
    if abs(const) >= 1e-12 or not terms:
        terms.append(f"{round(float(const), 6)}")
    expr = " + ".join(terms).replace("+ -", "- ")
    return expr


def build_conflict_diagnosis(
    trail1: list[str],
    trail2: list[str],
    conjs_conflict: list[tuple],
    ret1: tuple[np.ndarray, float],
    ret2: tuple[np.ndarray, float],
    vars_info: list[dict],
    witness: dict[str, Any],
    y1: float,
    y2: float,
    diff: float,
) -> dict[str, Any]:
    """
    Extrae el par mínimo de condiciones en conflicto y calcula el ancho exacto
    de la ventana de divergencia por variable vía HiGHS.
    """
    windows = {}
    n_vars = len(vars_info)
    for i, v in enumerate(vars_info):
        c_min = np.zeros(n_vars, dtype=np.float64)
        c_min[i] = 1.0
        ok_lo, x_lo = solve_milp(conjs_conflict, vars_info, c_obj=c_min)
        ok_hi, x_hi = solve_milp(conjs_conflict, vars_info, c_obj=-c_min)
        if ok_lo and ok_hi:
            lo = float(x_lo[i])
            hi = float(x_hi[i])
            width = max(0.0, hi - lo)
            windows[v["name"]] = {
                "min": int(round(lo)) if v["is_int"] else round(lo, 6),
                "max": int(round(hi)) if v["is_int"] else round(hi, 6),
                "width": int(round(width)) if v["is_int"] else round(width, 6),
            }

    guard_v1 = " AND ".join(trail1) if trail1 else "root"
    guard_v2 = " AND ".join(trail2) if trail2 else "root"
    active_v1 = trail1[-1] if trail1 else "root"
    active_v2 = trail2[-1] if trail2 else "root"

    # Identificar la ventana más acotada (típica de brecha de frontera) para la frase plana
    window_phrases = []
    for vname, w in windows.items():
        window_phrases.append(f"{vname} en [{w['min']}, {w['max']}] (ancho {w['width']})")
    win_text = "; ".join(window_phrases) if window_phrases else str(witness)

    summary_es = (
        f"Conflicto entre rama v1 [{active_v1}] y rama v2 [{active_v2}]: "
        f"genera una ventana de divergencia en {win_text} "
        f"con exposición máxima {round(diff, 6)} (v1={round(y1, 6)}, v2={round(y2, 6)})."
    )

    return {
        "branch_v1_active": active_v1,
        "branch_v2_active": active_v2,
        "branch_v1_full_trail": guard_v1,
        "branch_v2_full_trail": guard_v2,
        "return_expr_v1": format_affine_expr(ret1[0], ret1[1], vars_info),
        "return_expr_v2": format_affine_expr(ret2[0], ret2[1], vars_info),
        "conflict_windows": windows,
        "summary_es": summary_es,
    }


def render_step_summary_md(canonical_payload: dict[str, Any], cert_sha256: str) -> str:
    verdict = canonical_payload["final_verdict"]
    exit_code = canonical_payload["exit_code"]
    inp = canonical_payload["inputs"]
    exposure = canonical_payload["max_exposure_found"]
    witness = canonical_payload["final_witness"]
    diag = canonical_payload.get("conflict_diagnosis")

    badge = "✅ APROBADO (UNSAT)" if exit_code == 0 else ("❌ BLOQUEADO (DIVERGENCIA)" if exit_code == 1 else "⚠️ NO CONCLUYENTE")
    lines = [
        f"## Witness Gate v0.9 — {badge}",
        "",
        "| Campo | Valor |",
        "| :--- | :--- |",
        f"| **Regla v1** | `{inp['file_v1_name']}` (`{inp['func_v1']}`) |",
        f"| **Regla v2** | `{inp['file_v2_name']}` (`{inp['func_v2']}`) |",
        f"| **Veredicto** | `{verdict}` (`exit={exit_code}`) |",
        f"| **Exposición máxima** | `{exposure}` (tolerancia `{inp['diff_tol']}`) |",
        f"| **Sello SHA-256** | `{cert_sha256}` |",
        "",
    ]
    if diag:
        lines.extend([
            "### Diagnóstico Mínimo de Conflicto",
            f"> {diag['summary_es']}",
            "",
            "| Dimensión | v1 (Referencia) | v2 (Candidato) |",
            "| :--- | :--- | :--- |",
            f"| **Condición activa** | `{diag['branch_v1_active']}` | `{diag['branch_v2_active']}` |",
            f"| **Expresión de retorno** | `{diag['return_expr_v1']}` | `{diag['return_expr_v2']}` |",
            "",
            f"**Punto testigo exacto:** `{witness}`",
            "",
        ])
    elif witness is not None:
        lines.extend([
            f"**Punto testigo exacto (Capa 2):** `{witness}`",
            "",
        ])
    return "\n".join(lines) + "\n"

def layer3_adversarial_milp(m1, m2, vars_info, live1, live2, fn1, fn2, diff_tol=1e-2):
    t0 = time.perf_counter()
    worst_diff = 0.0
    worst_witness = None
    worst_y = (0.0, 0.0)
    worst_meta = None
    pairs_checked = 0

    for trail1, c1, (rv1, rc1) in live1:
        for trail2, c2, (rv2, rc2) in live2:
            dv = rv1 - rv2
            dc = rc1 - rc2
            if np.all(np.abs(dv) < 1e-12) and abs(dc) < diff_tol:
                continue
            pairs_checked += 1
            for c_obj, extra in [(-dv, (-dv, dc - diff_tol)), (dv, (dv, -dc - diff_tol))]:
                conjs_all = c1 + c2 + [extra]
                ok, x_sol = solve_milp(conjs_all, vars_info, c_obj=c_obj)
                if ok:
                    payload = vec_to_payload(x_sol, vars_info)
                    y1 = float(fn1(m1(**payload)))
                    y2 = float(fn2(m2(**payload)))
                    diff = abs(y1 - y2)
                    if diff >= diff_tol * 0.5 and diff > worst_diff:
                        worst_diff = diff
                        worst_witness = payload
                        worst_y = (round(y1, 6), round(y2, 6))
                        worst_meta = (trail1, trail2, conjs_all, (rv1, rc1), (rv2, rc2))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if worst_witness is not None:
        t1, t2, c_conf, r1, r2 = worst_meta
        diag = build_conflict_diagnosis(
            t1, t2, c_conf, r1, r2, vars_info, worst_witness, worst_y[0], worst_y[1], worst_diff
        )
        return {
            "status": "ADVERSARIAL_COUNTEREXAMPLE_PROVED",
            "live_paths": [len(live1), len(live2)],
            "pairs_checked": pairs_checked,
            "worst_case_diff": round(worst_diff, 6),
            "y1": worst_y[0],
            "y2": worst_y[1],
            "witness": worst_witness,
            "conflict_diagnosis": diag,
        }, elapsed_ms

    return {
        "status": "PROVED_EQUIVALENT_UNSAT",
        "live_paths": [len(live1), len(live2)],
        "pairs_checked": pairs_checked,
        "worst_case_diff": 0.0,
        "witness": None,
        "conflict_diagnosis": None,
    }, elapsed_ms


# ==============================================================================
# 4. INTERFAZ CLI ESTÁNDAR
# ==============================================================================
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Witness Gate v1.1-cli: Auditoría formal en cascada (Zero-RNG + AST simbólico -> MILP)."
    )
    parser.add_argument("file_v1", help="Ruta al archivo Python de referencia (v1)")
    parser.add_argument("file_v2", help="Ruta al archivo Python candidato / modificado (v2)")
    parser.add_argument("--func", default=None, help="Nombre de la función a comparar (autodetectada si es única)")
    parser.add_argument("--model", default=None, help="Nombre de la clase de dominio (@dataclass / BaseModel)")
    parser.add_argument("--tol", type=float, default=1e-2, help="Tolerancia mínima de divergencia |v1 - v2| (default: 0.01)")
    parser.add_argument("--quasi", type=int, default=2048, help="Puntos deterministas Kronecker en Capa 2 (default: 2048)")
    parser.add_argument("--out", default="witness_gate_v1_certificate.json", help="Archivo JSON de salida")
    parser.add_argument("--summary-md", default=None, help="Ruta opcional para guardar resumen Markdown (además de GITHUB_STEP_SUMMARY)")
    args = parser.parse_args()

    t_all = time.perf_counter()
    p1 = Path(args.file_v1)
    p2 = Path(args.file_v2)
    if not p1.exists() or not p2.exists():
        print(f"ERROR: Archivo no encontrado ({p1} / {p2})", file=sys.stderr)
        return 1

    mod1 = load_module_from_path(p1, "_wg_mod_v1")
    mod2 = load_module_from_path(p2, "_wg_mod_v2")
    fn1, fn2, m1, m2, vars_info = discover_targets(mod1, mod2, args.func, args.model)

    linear_ok = True
    linear_reason = None
    live1 = dead1 = guards1 = live2 = dead2 = guards2 = None
    try:
        live1, dead1, guards1 = extract_paths(fn1, vars_info)
        live2, dead2, guards2 = extract_paths(fn2, vars_info)
    except NonLinearExpressionError as exc:
        linear_ok = False
        linear_reason = str(exc)

    l1 = layer1_structural_audit(vars_info, dead1, guards1, dead2, guards2) if linear_ok else {"skipped": True, "reason": linear_reason}
    l2, t_l2_ms = layer2_zero_rng_scan(m1, m2, vars_info, fn1, fn2, n_quasi=args.quasi, diff_tol=args.tol)
    if linear_ok:
        l3, t_l3_ms = layer3_adversarial_milp(m1, m2, vars_info, live1, live2, fn1, fn2, diff_tol=args.tol)
    else:
        l3, t_l3_ms = {"status": "SKIPPED_NONLINEAR_FALLBACK_TO_LAYER2", "reason": linear_reason}, 0.0

    if linear_ok and l3["status"] == "ADVERSARIAL_COUNTEREXAMPLE_PROVED":
        final_verdict = "BLOCKED_BY_ADVERSARIAL_MILP"
        final_witness = l3["witness"]
        max_exposure = l3["worst_case_diff"]
        exit_code = 1
    elif l2["found"]:
        final_verdict = "BLOCKED_BY_ZERO_RNG_SCAN"
        final_witness = l2["witness"]
        max_exposure = l2["max_diff_found"]
        exit_code = 1
    elif linear_ok and l3["status"] == "PROVED_EQUIVALENT_UNSAT":
        final_verdict = "CERTIFIED_EQUIVALENT_UNSAT"
        final_witness = None
        max_exposure = 0.0
        exit_code = 0
    else:
        final_verdict = "INCONCLUSIVE_NONLINEAR_NO_BUG_FOUND"
        final_witness = None
        max_exposure = 0.0
        exit_code = 2

    canonical_payload = {
        "protocol": "WitnessGate-v0.9 (v1.2-cli) | Cascade-3Layers + ConflictDiagnosis | Recallibra v3.2",
        "deterministic_zero_rng": True,
        "inputs": {
            "file_v1_name": p1.name,
            "file_v1_sha256": sha256_file(p1),
            "file_v2_name": p2.name,
            "file_v2_sha256": sha256_file(p2),
            "func_v1": fn1.__name__,
            "func_v2": fn2.__name__,
            "model_v1": m1.__name__,
            "model_v2": m2.__name__,
            "diff_tol": args.tol,
            "domain": vars_info,
        },
        "final_verdict": final_verdict,
        "exit_code": exit_code,
        "max_exposure_found": max_exposure,
        "final_witness": final_witness,
        "conflict_diagnosis": l3.get("conflict_diagnosis") if linear_ok else None,
        "layer1_structural": l1,
        "layer2_zero_rng": l2,
        "layer3_milp_adversarial": l3,
    }
    canonical_bytes = json.dumps(canonical_payload, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    cert_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    full_cert = {
        "canonical_payload": canonical_payload,
        "canonical_sha256": cert_sha256,
        "execution_metadata": {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "runtime_seconds": round(time.perf_counter() - t_all, 3),
            "layer2_ms": t_l2_ms,
            "layer3_ms": t_l3_ms,
        },
    }

    out_path = Path(args.out)
    out_path.write_text(json.dumps(full_cert, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=" * 88)
    print(f"WITNESS GATE v1.1-cli | {p1.name} ({fn1.__name__}) vs {p2.name} ({fn2.__name__})")
    print("=" * 88)
    print(f"Capa 1 (Estructural) : {l1}")
    l2_str = f"HIT @{l2['first_hit_eval']} (max={l2['max_diff_found']})" if l2["found"] else "NO_HIT"
    print(f"Capa 2 (Zero-RNG)    : {l2_str} ({t_l2_ms} ms)")
    print(f"Capa 3 (MILP Adv.)   : {l3['status']} ({t_l3_ms} ms)")
    print("-" * 88)
    print(f"VEREDICTO FINAL      : {final_verdict} (exit={exit_code})")
    print(f"Peor exposición      : {max_exposure}")
    if final_witness is not None:
        print(f"Witness exacto       : {final_witness}")
    if canonical_payload.get("conflict_diagnosis"):
        print(f"Diagnóstico mínimo   : {canonical_payload['conflict_diagnosis']['summary_es']}")
    print(f"Certificado JSON     : {out_path.resolve()}")
    print(f"SHA-256 determinista : {cert_sha256}")
    print("=" * 88)

    summary_md = render_step_summary_md(canonical_payload, cert_sha256)
    gh_summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary_path:
        with open(gh_summary_path, "a", encoding="utf-8") as sf:
            sf.write(summary_md)
    if args.summary_md:
        Path(args.summary_md).write_text(summary_md, encoding="utf-8")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
