# Witness Gate v0.7

Auditoría automática de deriva semántica entre archivos de configuración (`YAML` / `JSON`) y código `Python` mediante análisis AST (`subscript`, `.get()`, `@dataclass` y `Pydantic BaseModel`), con vinculación de procedencia y certificado sellado con `SHA-256`.

## Uso rápido en cualquier repositorio

Crea el archivo `.github/workflows/witness-gate.yml` en tu proyecto con este contenido:

```yaml
name: "Auditoría Witness Gate"

on:
  pull_request:
    branches: [ "main" ]
  push:
    branches: [ "main" ]

jobs:
  revisar-configuracion:
    runs-on: ubuntu-latest
    steps:
      - name: Descargar código
        uses: actions/checkout@v4

      - name: Ejecutar Witness Gate v0.7
        uses: CarlozSepulveda/witness-gate-action@v0.7.0
        with:
          mode: "parser-diff"
          config_file: "config.yaml"
          consumer_target: "."
```