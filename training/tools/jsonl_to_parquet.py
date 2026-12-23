#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Convert Vigil recordings (zstd JSON Lines, possibly multi-frame) to Parquet.

Usage: jsonl_to_parquet.py <in_dir> <out.parquet>

Every line is validated against training/schema/event.schema.json; invalid
lines are counted and skipped. Nested objects are flattened into dotted
columns (process.pid, file.ino, proto.other, ...).
"""
import io
import json
import sys
from pathlib import Path

import jsonschema
import pyarrow as pa
import pyarrow.parquet as pq
import zstandard

SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schema/event.schema.json").read_text())


def flatten(obj: dict, prefix: str = "") -> dict:
    out = {}
    for key, value in obj.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(flatten(value, name + "."))
        else:
            out[name] = value
    return out


def read_lines(path: Path):
    with path.open("rb") as fh:
        reader = zstandard.ZstdDecompressor().stream_reader(fh, read_across_frames=True)
        yield from io.TextIOWrapper(reader, encoding="utf-8")


def lines_of(path: Path) -> tuple[list[str], bool]:
    """Every line that can be read; damaged=True when the file is cut or corrupt
    (a crash mid-frame), keeping what came before the damage."""
    lines = []
    try:
        for line in read_lines(path):
            lines.append(line)
    except (zstandard.ZstdError, UnicodeDecodeError, OSError):
        return lines, True
    return lines, False


def convert(in_dir: Path, out: Path) -> tuple[int, int, int]:
    validator = jsonschema.Draft202012Validator(SCHEMA)
    rows, skipped, damaged = [], 0, 0
    for path in sorted(in_dir.glob("events-*.jsonl.zst")):
        lines, bad = lines_of(path)
        if bad:
            damaged += 1
            print(f"damaged: {path.name}", file=sys.stderr)
        for line in lines:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if not validator.is_valid(event):
                skipped += 1
                continue
            rows.append(flatten(event))
    columns = sorted({k for r in rows for k in r})
    table = pa.Table.from_pylist([{c: r.get(c) for c in columns} for r in rows])
    pq.write_table(table, out)
    return len(rows), skipped, damaged


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    rows, skipped, damaged = convert(Path(sys.argv[1]), Path(sys.argv[2]))
    print(f"rows {rows}, skipped {skipped}, damaged files {damaged}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
