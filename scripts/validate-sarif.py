"""Validate SARIF files against the SARIF 2.1.0 JSON schema.

Usage: python3 validate-sarif.py SCHEMA FILE...

Used by CI. Needs the jsonschema package. Exits 1 if any file is invalid.
"""
import json
import sys

import jsonschema


def main(schema_path, paths):
    with open(schema_path, encoding="utf-8") as f:
        schema = json.load(f)
    cls = jsonschema.validators.validator_for(schema)
    validator = cls(schema, format_checker=cls.FORMAT_CHECKER)
    failed = False
    for path in paths:
        with open(path, encoding="utf-8") as f:
            errors = list(validator.iter_errors(json.load(f)))
        if errors:
            failed = True
            for e in errors[:5]:
                print(f"{path}: INVALID at {list(e.absolute_path)}: {e.message}")
        else:
            print(f"{path}: valid")
    if not paths:
        print("no SARIF files given")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
