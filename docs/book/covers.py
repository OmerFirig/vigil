# SPDX-License-Identifier: Apache-2.0
"""The covers: one house, once at night and once as a plan."""
from draw import *

W_, H_ = 794, 1123


def frame(f, title, lead, ink, soft):
    y = 128
    for l in f.wrap(title, 640, 58, "b"):
        f.t(64, y, l, 58, "b", ink)
        y += 64
    f.para(66, y + 2, 560, lead, 19, "r", soft, lead=1.5)


def night(f, title, lead, foot):
    f.rect(0, 0, W_, H_, "#141C45", r=0)
    f.rect(0, 700, W_, 423, "#1A2455", r=0)
    for i in range(46):
        x, y = (i * 173 + 41) % 794, (i * 97 + 23) % 640
        if 40 < x < 620 and 60 < y < 300:
            continue
        f.circle(x, y, 1.2 if i % 3 else 2, "#8FA0DA")
    f.circle(676, 352, 44, "#F6E7B4")
    f.circle(658, 340, 40, "#141C45")
    frame(f, title, lead, WHITE, "#C6D0F5")
    # neighbours, the house
    f.rect(-10, 640, 130, 400, "#202B63", r=0)
    f.rect(684, 600, 130, 440, "#202B63", r=0)
    f.rect(150, 470, 450, 570, "#33418A", r=0)
    f.rect(138, 454, 474, 22, "#46559F", r=3)
    lit = {(0, 1): "game", (1, 3): "mail", (2, 0): "music", (3, 2): "read"}
    for r in range(4):
        for c in range(4):
            x, y = 184 + c * 104, 502 + r * 98
            on = (r, c) in lit
            f.rect(x, y, 70, 70, "#FFD978" if on else "#232E6A", "#5463B0", r=3, sw=3)
            if on:
                f.guy(x + 35, y + 69, [SEE, GOOD, ACT, "#B4552D"][r], 0.86)
            f.line(x + 35, y, x + 35, y + 70, "#5463B0", 2)
    f.rect(0, 1040, W_, 83, "#0E1433", r=0)
    f.path("M476 1040L250 1040L420 958Z", fill="#FFE9A6", op=0.42)
    f.rect(330, 912, 92, 128, "#7A4A22", "#C48A4A", r=4, sw=3)
    f.circle(408, 980, 4, "#F4C04E")
    f.rect(338, 884, 76, 22, "#FFE9A6", r=4)
    f.t(376, 900, "Vigil", 14, "b", INK, "middle")
    f.path("M560 1040L640 1040L690 1040L520 962Z", fill="#FFE9A6", op=0.5)
    f.guy(478, 1040, kind="guard", s=1.75, look=4)
    f.rect(506, 954, 16, 24, "#F4C04E", "#8B6B1E", r=3)
    f.guy(676, 1040, kind="thief", s=1.45, look=-4)
    f.t(64, 1090, foot, 15, "m", "#C6D0F5")


def plan(f, title, lead, foot, L):
    P, S = "#17358F", "#A9C0FF"
    f.rect(0, 0, W_, H_, P, r=0)
    for i in range(0, W_, 26):
        f.line(i, 0, i, H_, "#1F41A6", 1)
    for i in range(0, H_, 26):
        f.line(0, i, W_, i, "#1F41A6", 1)
    frame(f, title, lead, WHITE, "#D8E3FF")
    f.rect(150, 494, 400, 546, P, S, r=0, sw=2.5)
    f.rect(138, 478, 424, 16, P, S, r=0, sw=2.5)

    def cell(x, y, w, h, s, fill=None):
        f.rect(x, y, w, h, fill or P, S, r=0, sw=1.6)
        f.t(x + w / 2, y + h / 2 + 5, s, 14, "m", WHITE, "middle", w - 6)
    cell(170, 512, 360, 74, "vigil-core", "#2A4CB8")
    cell(170, 600, 172, 74, "vigil-sensor", "#2A4CB8")
    cell(358, 600, 172, 74, "vigil-responder", "#2A4CB8")
    f.arrow((256, 600), (256, 588), color=WHITE, sw=1.6, head=7)
    f.arrow((444, 588), (444, 600), color=WHITE, sw=1.6, head=7)
    f.rect(170, 698, 172, 26, P, S, r=13, sw=1.6)
    f.t(256, 716, "CRITICAL", 13, "m", WHITE, "middle")
    f.rect(358, 698, 172, 26, P, S, r=13, sw=1.6)
    f.t(444, 716, "EVENTS", 13, "m", WHITE, "middle")
    f.line(150, 744, 550, 744, S, 2.5)
    for i, s in enumerate(["bprm_check_security", "file_open", "mmap_file", "socket_bind", "task_alloc", "socket_connect"]):
        cell(170 + (i % 2) * 188, 762 + (i // 2) * 46, 172, 34, s)
    f.path("M256 762V724M444 762V724", stroke=S, sw=1.4, dash="3 4")
    f.rect(304, 914, 92, 126, P, S, r=0, sw=2.5)
    f.circle(382, 980, 4, P, S)
    f.path("M304 914A92 92 0 0 0 212 1006", stroke=S, sw=1.4, dash="5 5")
    f.line(0, 1040, W_, 1040, S, 2.5)
    for y1, y2, s in [(494, 744, L("kullanıcı alanı", "user space")), (744, 1040, L("çekirdek", "kernel"))]:
        f.line(586, y1, 586, y2, S, 1.4)
        f.line(579, y1, 593, y1, S, 1.4)
        f.line(579, y2, 593, y2, S, 1.4)
        f.t(602, (y1 + y2) / 2 + 5, s, 15, "m", "#D8E3FF")
    f.arrow((690, 990), (402, 990), color=WHITE, sw=2)
    f.t(700, 995, "execve()", 14.5, "m", WHITE)
    f.t(64, 1090, foot, 15, "m", "#D8E3FF")
