# SPDX-License-Identifier: Apache-2.0
import json
import subprocess
import sys
from pathlib import Path

import pyarrow.parquet as pq
import zstandard

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates/vigil-proto/tests/fixtures/events.jsonl"
TOOL = ROOT / "training/tools/jsonl_to_parquet.py"


def write_two_frames(path: Path, lines: list[str]) -> None:
    """Like the agent: one file, several zstd frames."""
    half = len(lines) // 2
    c = zstandard.ZstdCompressor()
    with path.open("wb") as f:
        for chunk in (lines[:half], lines[half:]):
            f.write(c.compress(("\n".join(chunk) + "\n").encode()))


def run(in_dir: Path, out: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TOOL), str(in_dir), str(out)], capture_output=True, text=True, check=True)


def test_converts_valid_lines_and_skips_invalid(tmp_path):
    valid = [l for l in FIXTURE.read_text().splitlines() if l.strip()][:3]
    write_two_frames(tmp_path / "events-1-1.jsonl.zst", valid + ['{"type": "teleport"}'])
    res = run(tmp_path, tmp_path / "out.parquet")
    assert pq.read_table(tmp_path / "out.parquet").num_rows == 3
    assert "skipped 1" in res.stdout


def test_columns_are_flattened(tmp_path):
    lines = [l for l in FIXTURE.read_text().splitlines() if l.strip()]
    write_two_frames(tmp_path / "events-1-1.jsonl.zst", lines)
    run(tmp_path, tmp_path / "out.parquet")
    cols = set(pq.read_table(tmp_path / "out.parquet").column_names)
    assert {"type", "process.pid", "file.ino"} <= cols


def test_a_damaged_file_is_skipped_not_fatal(tmp_path):
    valid = [l for l in FIXTURE.read_text().splitlines() if l.strip()][:3]
    write_two_frames(tmp_path / "events-1-1.jsonl.zst", valid)
    (tmp_path / "events-2-1.jsonl.zst").write_bytes(b"\x28\xb5\x2f\xfd garbage, a crash mid-frame")
    res = run(tmp_path, tmp_path / "out.parquet")
    assert pq.read_table(tmp_path / "out.parquet").num_rows == 3
    assert "damaged files 1" in res.stdout
