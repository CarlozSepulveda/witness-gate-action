# Witness Gate (`v0.8.0`)

Compuerta determinista de auditoría y verificación formal para GitHub Actions y línea de comandos (CLI). Combina detección de deriva en archivos de configuración (`YAML`/`JSON`) con prueba de equivalencia o búsqueda adversarial de contraejemplos en reglas de negocio escritas en Python (`AST` + `Zero-RNG` + `MILP HiGHS`), emitiendo certificados JSON sellados con `SHA-256`.

---

## Qué resuelve

* **Derivas de configuración (`parser-diff` y `json-yaml-roundtrip`):** Detecta diferencias semánticas entre parsers YAML (`PyYAML` vs. `ruamel.yaml`) o transformaciones `JSON <-> YAML`, vinculando cada clave al código Python consumidor (`explicit_file`, `ast_file_binding`, `directory_scoped`) y excluyendo carpetas auxiliares (`tests/`, `examples/`, `fixtures/`, `.venv/`) salvo que se indique lo contrario.
* **Equivalencia formal de reglas en Python (`rule-equiv`):** Compara una función de referencia (`v1`) contra una versión modificada o refactorizada (`v2`) sobre un dominio tipado (`@dataclass` con `Range` o `Pydantic BaseModel` con cotas) mediante una cascada de tres capas 100% determinista:
  1. **Capa 1 (Estructural):** Identifica ramas inalcanzables (ramas muertas en el dominio) y solapamientos directos entre guardas `if`/`elif`.
  2. **Capa 2 (Barrido determinista `Zero-RNG`):** Evalúa vértices del dominio, centroide y una secuencia de Kronecker sobre raíces de números primos sin aleatoriedad; cubre también expresiones no lineales (como productos entre variables `x * y`).
  3. **Capa 3 (Verificador adversario `MILP HiGHS`):** Maximiza la divergencia de peor caso `|v1(x) - v2(x)|` para sintetizar un contraejemplo concreto (`exit 1`) o certifica imposibilidad de divergencia (`PROVED_EQUIVALENT_UNSAT`, `exit 0`). Soporta variables locales (`=`, `+=`, `-=`, `*=`, `/=`), comparaciones encadenadas y funciones lineales por tramos (`min()`, `max()`, `abs()`).

---

## Uso en GitHub Actions (`@v0.8.0`)

### 1. Auditoría de configuración YAML (`parser-diff`)

```yaml
name: "Auditoria Configuracion Witness Gate"

on:
  pull_request:
    branches: [ "main" ]
  push:
    branches: [ "main" ]

jobs:
  revisar-configuracion:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Auditar configuracion YAML con Witness Gate
        uses: CarlozSepulveda/witness-gate-action@v0.8.0
        with:
          mode: "parser-diff"
          config_file: "config.yaml"
          consumer_target: "."
          output_file: "witness_gate_certificate.json"
          include_tests: "false"
```

### 2. Verificación formal de reglas Python (`rule-equiv`)

```yaml
name: "Auditoria Reglas Witness Gate"

on:
  pull_request:
    branches: [ "main" ]
  push:
    branches: [ "main" ]

jobs:
  verificar-reglas-formales:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Verificar equivalencia formal de reglas
        uses: CarlozSepulveda/witness-gate-action@v0.8.0
        with:
          mode: "rule-equiv"
          rule_v1: "examples/igc_acumulado.py"
          rule_v2: "examples/igc_tabla_sii_ok.py"
          rule_tol: "0.01"
          output_file: "witness_gate_rule_certificate.json"
```

---

## Entradas de la Action (`action.yaml`)

| Entrada | Requerida | Por defecto | Descripción |
| :--- | :---: | :--- | :--- |
| `mode` | No | `parser-diff` | `parser-diff`, `json-yaml-roundtrip` o `rule-equiv`. |
| `config_file` | Condicional | `""` | Ruta al archivo `YAML` o `JSON` (modos `parser-diff` y `json-yaml-roundtrip`). |
| `consumer_target` | No | `.` | Archivo `.py` o carpeta a analizar en modos `YAML`/`JSON`. |
| `include_tests` | No | `false` | Si es `"true"`, incluye `tests/` y `examples/` en modos `YAML`/`JSON`. |
| `rule_v1` | Condicional | `""` | Archivo Python de referencia en modo `rule-equiv`. |
| `rule_v2` | Condicional | `""` | Archivo Python candidato o refactorizado en modo `rule-equiv`. |
| `rule_func` | No | `""` | Nombre de la función a auditar (se autodetecta si hay una compartida). |
| `rule_model` | No | `""` | Nombre de la clase de dominio (`@dataclass` o `BaseModel`) si hay ambigüedad. |
| `rule_tol` | No | `0.01` | Umbral mínimo de divergencia `|v1 - v2|` para reportar contraejemplo. |
| `output_file` | No | `witness_gate_certificate.json` | Ruta del certificado `JSON` generado con sello `SHA-256`. |

---

## Uso local por línea de comandos (CLI)

### Verificador formal de reglas (`witness_gate_cascade.py`)

Requiere Python `3.10+`, `numpy` y `scipy` (y opcionalmente `pydantic`):

```powershell
python witness_gate_cascade.py examples/igc_acumulado.py examples/igc_tabla_sii_ok.py --out cert_ok.json
```

Códigos de salida del verificador de reglas:
* `0` (`CERTIFIED_EQUIVALENT_UNSAT`): equivalencia verificada en todo el dominio acotado.
* `1` (`BLOCKED_BY_ADVERSARIAL_MILP` o `BLOCKED_BY_ZERO_RNG_SCAN`): divergencia detectada con testigo y peor exposición.
* `2` (`INCONCLUSIVE_NONLINEAR_NO_BUG_FOUND`): regla no lineal sin contraejemplo en Capa 2 (no certifica `UNSAT`).

---

## Alcance y límites técnicos

* El motor `MILP` (`rule-equiv`) está pensado para funciones numéricas con ramas condicionales y expresiones lineales o lineales por tramos (`min`, `max`, `abs`). Bucles (`for`/`while`), recursión, llamadas arbitrarias externas o productos entre variables (`a * b`) no se modelan exactamente en `MILP` (en productos entre variables, la Capa 2 `Zero-RNG` busca contraejemplos y devuelve `exit 2` si no encuentra ninguno).
* El hash `canonical_sha256` del certificado se calcula sobre `canonical_payload` serializado con `json.dumps(..., indent=2, sort_keys=True, ensure_ascii=False)` en `UTF-8`, excluyendo marcas de tiempo o tiempos de corrida para permitir verificación determinista.
