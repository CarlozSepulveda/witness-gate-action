"""Impuesto Global Complementario (Chile, Art. 52 LIR / Ley 21.210) — Cálculo marginal acumulado en UTA."""
from dataclasses import dataclass
from typing import Annotated


@dataclass(frozen=True)
class Range:
    ge: float
    le: float


@dataclass
class ContribuyenteUTA:
    renta_uta: Annotated[float, Range(0.0, 500.0)]


def calcular_igc(c: ContribuyenteUTA) -> float:
    r = c.renta_uta
    impuesto = 0.0
    impuesto += max(0.0, min(r, 30.0) - 13.5) * 0.04
    impuesto += max(0.0, min(r, 50.0) - 30.0) * 0.08
    impuesto += max(0.0, min(r, 70.0) - 50.0) * 0.135
    impuesto += max(0.0, min(r, 90.0) - 70.0) * 0.23
    impuesto += max(0.0, min(r, 120.0) - 90.0) * 0.304
    impuesto += max(0.0, min(r, 310.0) - 120.0) * 0.35
    impuesto += max(0.0, r - 310.0) * 0.40
    return impuesto
