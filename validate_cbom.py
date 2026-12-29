import json
import urllib.request
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker

try:
    from referencing import Registry, Resource
    HAS_REFERENCING = True
except ImportError:
    from jsonschema import RefResolver
    HAS_REFERENCING = False

SCHEMA_DIR = Path("schemas")
SCHEMA_FILES = ["bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"]
BASE_URL = "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/"


def ensure_schemas() -> dict:
    SCHEMA_DIR.mkdir(exist_ok=True)
    loaded = {}
    for name in SCHEMA_FILES:
        path = SCHEMA_DIR / name
        if not path.exists():
            print(f"[*] Downloading {name}...")
            urllib.request.urlretrieve(BASE_URL + name, path)
        loaded[name] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def build_validator(schemas: dict) -> Draft7Validator:
    root_schema = schemas["bom-1.6.schema.json"]

    if HAS_REFERENCING:
        registry = Registry()
        for name, schema in schemas.items():
            resource = Resource.from_contents(schema)
            for key in (
                name,
                f"http://cyclonedx.org/schema/{name}",
                f"https://cyclonedx.org/schema/{name}",
                schema.get("$id"),
            ):
                if key:
                    registry = registry.with_resource(key, resource)
        return Draft7Validator(
            root_schema,
            registry=registry,
            format_checker=FormatChecker(),
        )

    store = {}
    for name, schema in schemas.items():
        for key in (
            name,
            f"http://cyclonedx.org/schema/{name}",
            f"https://cyclonedx.org/schema/{name}",
            schema.get("$id"),
        ):
            if key:
                store[key] = schema

    base_uri = root_schema.get("$id") or "http://cyclonedx.org/schema/bom-1.6.schema.json"
    resolver = RefResolver(base_uri=base_uri, referrer=root_schema, store=store)
    return Draft7Validator(
        root_schema,
        resolver=resolver,
        format_checker=FormatChecker(),
    )


def main() -> None:
    schemas = ensure_schemas()
    validator = build_validator(schemas)

    cbom = json.loads(Path("cyclonedx_v1.6_cbom.json").read_text(encoding="utf-8"))
    errors = sorted(validator.iter_errors(cbom), key=lambda e: list(e.path))

    print(f"[+] Total CycloneDX v1.6 schema errors: {len(errors)}")
    for err in errors[:20]:
        loc = "/".join(str(p) for p in err.path)
        print(f"    - [{loc}] {err.message}")


if __name__ == "__main__":
    main()
