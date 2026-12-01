"""Impuesto Global Complementario — Bug de brecha de 0.05 UTA en frontera (120.0 < r <= 120.05 cae a else 40%)."""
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
    if r <= 13.5:
        return 0.0
    elif 13.5 < r <= 30.0:
        return r * 0.04 - 0.54
    elif 30.0 < r <= 50.0:
        return r * 0.08 - 1.74
    elif 50.0 < r <= 70.0:
        return r * 0.135 - 4.49
    elif 70.0 < r <= 90.0:
        return r * 0.23 - 11.14
    elif 90.0 < r <= 120.0:
        return r * 0.304 - 17.80
    elif 120.05 < r <= 310.0:
        return r * 0.35 - 23.32
    else:
        return r * 0.40 - 38.82
