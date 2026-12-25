# SPDX-License-Identifier: Apache-2.0
"""Makes the PDF files from the Markdown files:

    uv run --with fonttools --with markdown --with pypdf python docs/book/pdf.py

Needs Chromium and the fonts Geologica, C059 (URW) and Hack.
"""
import re
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

import markdown
from pypdf import PdfReader, PdfWriter

sys.path.insert(0, str(Path(__file__).parent))
import covers
from draw import Fig
from make import draw

DOCS = Path(__file__).parent.parent
REPO = "https://github.com/OmerFirig/vigil/blob/main/"
BOOKS = {
    "HOW_IT_WORKS": (covers.night, {"tr": ("Güvenlik ve Linux bilmeyenler için resimli anlatım", "Vigil nasıl çalışır", "İçindekiler"), "en": ("An illustrated account for people who know neither security nor Linux", "How Vigil works", "Contents")}),
    "INTERNALS": (covers.plan, {"tr": ("Linux ve eBPF bilenler için, sürüm cd00a43, Aralık 2026", "Vigil'in içi", "İçindekiler"), "en": ("For people who know Linux and eBPF, version cd00a43, December 2026", "Inside Vigil", "Contents")}),
}


def absolute(link):
    if re.match(r"[a-z]+:|#", link):
        return link
    p, _, frag = link.partition("#")
    q = (DOCS / p).resolve().relative_to(DOCS.parent.resolve())
    if not (DOCS.parent / q).exists():
        raise SystemExit(f"broken link: {link}")
    return REPO + str(q) + (f"#{frag}" if frag else "")


def page(name, lang, pages):
    art, words = BOOKS[name]
    foot, running, contents = words[lang]
    src = (DOCS / f"{name}{'.tr' if lang == 'tr' else ''}.md").read_text()
    title, _, lead, body = src.split("\n\n", 3)
    title = title.lstrip("# ").replace("'", "’")
    running = running.replace("'", "’")
    plain = re.sub(r"[`*]", "", lead).replace("'", "’")
    f = Fig(794, 1123, lang, "text", panel=None)
    art(f, title, plain, foot, f.L) if art is covers.plan else art(f, title, plain, foot)
    body = re.sub(r"(?<!!)\[([^\]]*)\]\(([^)]*)\)", lambda m: f"[{m[1]}]({absolute(m[2])})", body)
    html = markdown.markdown(body, extensions=["tables", "fenced_code", "sane_lists", "smarty"], extension_configs={"smarty": {"smart_dashes": False, "smart_ellipses": False}})
    k = [0]

    def figure(m):
        k[0] += 1
        fig = re.search(r'src="img/(.*?)\.(..)\.svg"', m[0])
        assert fig and fig[2] == lang, m[0]
        alt = re.search(r'alt="(.*?)"', m[0])[1]
        return f'<figure>{draw(fig[1], lang, "text")}<figcaption>{"Şekil" if lang == "tr" else "Figure"} {k[0]}. {alt}</figcaption></figure>'
    html = re.sub(r"<p><img [^>]*></p>", figure, html)
    toc = []

    def chapter(m):
        toc.append((m[1], m[2]))
        return f'<h2 id="c{m[1]}"><span class="no">{m[1]}</span>{m[2]}</h2>'
    html = re.sub(r"<h2>(\d+)\. (.*?)</h2>", chapter, html)
    nav = "".join(f'<a href="#c{a}"><span class="k">{a}</span>{b}<span class="p">{pages.get("c" + a, "")}</span></a>' for a, b in toc)
    css = (Path(__file__).parent / "book.css").read_text().replace("RUNNING", running)
    return title, f'<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><title>{escape(title)}</title><style>{css}</style></head><body><div class="cover">{f.svg()}</div><nav><h2>{contents}</h2>{nav}</nav><main>{html}</main></body></html>'


def printed(html, out):
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "b.html").write_text(html)
        subprocess.run(["chromium", "--headless", "--disable-gpu", "--no-pdf-header-footer", "--generate-pdf-document-outline", f"--user-data-dir={d}/p", f"--print-to-pdf={out}", f"file://{d}/b.html"], check=True, capture_output=True)


for name in sys.argv[1:] or BOOKS:
    for lang in ("tr", "en"):
        out = DOCS / f"{name}{'.tr' if lang == 'tr' else ''}.pdf"
        pages = {}
        for _ in range(2):  # the second time with the page numbers of the first
            title, html = page(name, lang, pages)
            printed(html, out)
            r = PdfReader(out)
            pages = {k.lstrip("/"): r.get_destination_page_number(v) + 1 for k, v in r.named_destinations.items()}
        w = PdfWriter(clone_from=r)
        w.metadata = {"/Title": title, "/Subject": "Vigil", "/Creator": "docs/book/pdf.py"}
        w.write(out)
        print(out.name, len(r.pages), "pages", out.stat().st_size // 1024, "KiB", len(pages), "chapters")
