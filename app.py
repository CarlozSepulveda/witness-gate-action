import yaml

with open("config.yaml", "r", encoding="utf-8") as f:
    cfg = yaml.safe_load(f)

pais = cfg["country"]
print("País configurado:", pais)