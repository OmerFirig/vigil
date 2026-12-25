# SPDX-License-Identifier: Apache-2.0
"""Draws the figures: `uv run --with fonttools python docs/book/make.py`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import figures_basic
from draw import Fig

try:
    import figures_deep
    FIGS = {**figures_basic.FIGS, **figures_deep.FIGS}
except ImportError:
    FIGS = figures_basic.FIGS
OUT = Path(__file__).parent.parent / "img"


def draw(name, lang, form):
    fn, w, h = FIGS[name]
    f = Fig(w, h, lang, form)
    fn(f)
    return f.svg()


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    bad = 0
    for name in sys.argv[1:] or FIGS:
        for lang in ("tr", "en"):
            try:
                (OUT / f"{name}.{lang}.svg").write_text(draw(name, lang, "paths"))
            except ValueError as e:
                bad = 1
                print(name, e)
    sys.exit(bad)
