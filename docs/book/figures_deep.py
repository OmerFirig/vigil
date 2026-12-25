# SPDX-License-Identifier: Apache-2.0
"""Figures of the handbook for people who know Linux."""
from draw import *

NIGHT, CELL = "#22305F", "#33457F"


def arch(f):
    L = f.L
    f.rect(20, 20, 880, 142, NIGHT, r=10)
    f.t(38, 46, L("Çekirdek: vigil.bpf.c", "Kernel: vigil.bpf.c"), 15, "b", WHITE)
    for i, (a, b) in enumerate([("BPF LSM", L("reddet ve bildir", "refuse and report")), ("tp_btf", "fork, exit, cgroup"), ("iter/task", L("başlangıç görüntüsü", "snapshot at start")), (L("Haritalar", "Maps"), "DENY_*, WATCH, READERS")]):
        f.box(38 + i * 214, 60, 204, 52, a, b, fill=CELL, stroke="#5B70B5", size=14, bsize=12.5)
        # titles on a dark cell
        f.o.pop(); f.o.pop()
        f.t(52 + i * 214, 82, a, 14, "b", WHITE)
        f.t(52 + i * 214, 101, b, 12.5, "r", "#D5DEFA", fit=182)
    f.rect(38, 122, 418, 28, SEE, r=6)
    f.t(247, 141, L("CRITICAL 4 MiB: exec, port, dosya, kurcalama", "CRITICAL 4 MiB: exec, ports, files, tampering"), 13, "m", WHITE, "middle", 400)
    f.rect(466, 122, 418, 28, "#5B70B5", r=6)
    f.t(675, 141, L("EVENTS 4 MiB: fork, exit, connect, DNS, TLS", "EVENTS 4 MiB: fork, exit, connect, DNS, TLS"), 13, "m", WHITE, "middle", 400)
    P = [(20, SEE, "vigil-sensor", L("kullanıcı vigil\nBPF, PERFMON,\nDAC_READ_SEARCH", "user vigil\nBPF, PERFMON,\nDAC_READ_SEARCH")), (322, DECIDE, "vigil-core", L("kullanıcı vigil\nyetenek yok, ağ yok,\nseccomp", "user vigil\nno capabilities, no\nnetwork, seccomp")), (624, ACT, "vigil-responder", L("root\ntürü belli eylemler,\ngeri alma kayıtları", "root\ntyped actions,\nundo records"))]
    for x, c, a, b in P:
        f.box(x, 226, 276, 104, a, b, color=c, icon={SEE: "visibility", DECIDE: "psychology", ACT: "pan_tool"}[c], size=17, bsize=13, isize=38, sw=2)
    f.arrow((158, 164), (158, 224), color=SEE, sw=3)
    f.t(170, 200, L("halka tamponlar", "ring buffers"), 13, "m", MUTED)
    f.arrow((298, 278), (320, 278), color=INK)
    f.arrow((600, 278), (622, 278), color=INK)
    f.arrow((762, 224), (762, 194), (560, 194), (560, 166), color=ACT, sw=2.4)
    f.t(774, 200, L("sensör üzerinden", "through the sensor"), 13, "m", MUTED)
    f.t(309, 352, "sensor.sock", 12.5, "m", MUTED, "middle")
    f.t(611, 352, "responder.sock", 12.5, "m", MUTED, "middle")
    f.box(322, 392, 276, 58, L("Karar defteri", "Decision log"), L("JSONL, SHA-256 zinciri, zstd", "JSONL, SHA-256 chain, zstd"), icon="edit_note", size=14, bsize=12.5)
    f.arrow((460, 332), (460, 390), color=DECIDE, sw=2.4)
    f.box(624, 392, 276, 58, "cgroup v2, nftables", L("dondurma, port ve adres engeli", "freezing, port and address blocks"), icon="ac_unit", size=14, bsize=12.5)
    f.arrow((762, 332), (762, 390), color=ACT, sw=2.4)
    f.box(20, 392, 276, 58, "vigil-scan, vigil-execgate", L("özet listesi, YARA; core'a bildirir", "hash lists, YARA; report to core"), icon="search", size=14, bsize=12.5, pad=10)
    f.arrow((158, 390), (158, 366), (380, 366), (380, 333), color=GREY, dash="5 5")
    f.rect(20, 470, 880, 46, WHITE, LINE)
    f.icon("terminal", 46, 493, 24, GREY)
    f.t(66, 498, L("vigil, vigil tui, vigil-gui, vigil-notify", "vigil, vigil tui, vigil-gui, vigil-notify"), 14, "b")
    f.t(884, 498, L("core.sock: yalnız root değiştirir      view.sock: grup vigil-view okur, sırlar maskeli", "core.sock: only root changes      view.sock: group vigil-view reads, secrets masked"), 12.5, "r", MUTED, "end", 560)


def event_path(f):
    L = f.L
    lanes = [(L("Süreç", "Process"), GREY), (L("Çekirdek", "Kernel"), NIGHT), ("sensor", SEE), ("core", DECIDE), ("responder", ACT)]
    X = [96, 278, 460, 642, 824]
    for x, (s, c) in zip(X, lanes):
        f.line(x, 52, x, 548, c, 2, "2 6")
        f.tag(x, 34, s, c, 14.5, "middle")
    def msg(a, b, y, s, c=INK, dash=None):
        f.arrow((X[a] + (8 if b > a else -8), y), (X[b] - (8 if b > a else -8), y), color=c, dash=dash)
        f.t((X[a] + X[b]) / 2, y - 9, s, 12.5, "m", INK, "middle", abs(X[b] - X[a]) - 22)
    def note(i, y, w, h, s, c):
        f.rect(X[i] - w / 2, y, w, h, TINT.get(c, "#DDE4F8"), c, r=6)
        ls = f.wrap(s, w - 14, 12.5)
        y0 = y + h / 2 - (len(ls) - 1) * 8.2 + 4.4
        if len(ls) * 16.4 > h:
            raise ValueError(f"[{f.lang}] note {s!r}")
        for l in ls:
            f.t(X[i], y0, l, 12.5, "r", INK, "middle")
            y0 += 16.4
    msg(0, 1, 84, "execve()")
    note(1, 96, 164, 56, L("bprm_check_security: dosya yasaklı mı?", "bprm_check_security: is the file denied?"), NIGHT)
    note(1, 160, 164, 56, L("bprm_committed_creds: kim, ne, hangi argv", "bprm_committed_creds: who, what, which argv"), NIGHT)
    msg(1, 2, 240, L("kayıt, CRITICAL", "record, CRITICAL"), SEE)
    f.arrow((X[1] - 8, 262), (X[0] + 8, 262), color=GREY)
    f.t(187, 253, L("program çalışıyor", "program runs"), 12.5, "m", INK, "middle")
    note(2, 256, 164, 40, L("zamana göre sırala, JSON", "sort by time, JSON"), SEE)
    msg(2, 3, 318, L("Event", "Event"), SEE)
    note(3, 330, 170, 88, L("98 kural → bulgu\nvaka → hakem\nkayıt deftere yazılır, diske iner", "98 rules → finding\ncase → arbiter\nrecord goes into the log, onto the disk"), DECIDE)
    msg(3, 4, 440, "Freeze", ACT)
    note(4, 452, 164, 40, L("pidfd ile doğrula, taşı", "check by pidfd, move"), ACT)
    f.arrow((X[4] - 8, 518), (X[0] + 8, 518), color=ACT, sw=2.6)
    f.rect(180, 497, 560, 16, PANEL, r=0)
    f.t(460, 509, L("cgroup.freeze: süreç, çocukları ve belleğini ya da tablolarını paylaşanlar durur", "cgroup.freeze: the process, its descendants and those sharing its memory or tables stop"), 12.5, "m", INK, "middle", 700)
    f.rect(X[0] - 30, 270, 60, 236, TINT[BAD], BAD, r=6)
    f.icon("hourglass_top", X[0], 296, 26, BAD)
    f.para(X[0] - 27, 326, 54, L("Açık zaman: bu sırada yapılan geri alınmaz", "The gap: what is done here stays done"), 11.5, anchor="middle", bottom=500)


def rings(f):
    L = f.L
    f.t(24, 44, L("CRITICAL, 4 MiB: kaçırılmaması gerekenler", "CRITICAL, 4 MiB: what must not be missed"), 16, "b")
    f.rect(24, 62, 654, 76, TINT[SEE], SEE, r=0, sw=2)
    f.rect(678, 62, 218, 76, NIGHT, NIGHT, r=0, sw=2)
    for i in range(1, 12):
        f.line(24 + i * 54.5, 63, 24 + i * 54.5, 137, "#A9C9F0", 1)
    f.para(40, 94, 620, L("İlk dörtte üç: herkesin kayıtları. Kullanıcı başına 2 MiB birden, saniyede 2 MiB dolum.", "First three quarters: everybody's records. Each user 2 MiB at once, refilled with 2 MiB a second."), 14.5, "m", bottom=130)
    f.para(692, 94, 192, L("Son çeyrek: yalnız root'un kayıtları", "Last quarter: only root's records"), 14.5, "m", WHITE, "middle", bottom=130)
    f.arrow((350, 142), (350, 190), color=BAD)
    f.t(364, 172, L("bütçe bitti ya da doluluk 3 MiB'ın üstünde", "budget spent, or more than 3 MiB waiting"), 13.5, "m", MUTED)
    f.t(24, 216, L("EVENTS, 4 MiB: çok sık olanlar ve taşanlar", "EVENTS, 4 MiB: the frequent ones, and what overflows"), 16, "b")
    f.rect(24, 230, 872, 54, "#DDE2EE", GREY, r=0, sw=2)
    f.t(460, 262, L("fork, exit, connect, DNS, TLS; doluysa kayıt düşer, DROPS sayacı artar, core alarm verir", "fork, exit, connect, DNS, TLS; when full a record is dropped, DROPS counts it, core raises an alarm"), 14, "m", INK, "middle", 850)
    f.t(24, 324, L("Süreç başına sınır (belirteç kovası)", "Limit for each process (token bucket)"), 16, "b")
    for i, (a, b, c) in enumerate([("connect", "200/s", "1000"), (L("bind, listen, ham soket, dosya", "bind, listen, raw socket, file"), "50/s", "200"), ("DNS, TLS", "100/s", "500")]):
        x = 24 + i * 296
        f.rect(x, 338, 280, 62, WHITE, LINE)
        f.t(x + 14, 362, a, 14, "b", fit=256)
        f.t(x + 14, 386, L(f"saniyede {b[:-2]}, birden en çok {c}", f"{b[:-2]} a second, {c} at once"), 13.5, fill=MUTED)


def hooks(f):
    L = f.L
    G = [(L("Program çalıştırma", "Running code"), "play_arrow", ["bprm_check_security", "bprm_creds_for_exec", "bprm_committed_creds", "mmap_file", "file_mprotect"]),
         (L("Süreç ağacı", "Process tree"), "account_tree", ["task_alloc", "task_free", "sched_process_fork", "sched_process_exit"]),
         (L("Yetki", "Privilege"), "key", ["task_fix_setuid", "path_chmod", "path_mknod", "inode_setxattr"]),
         (L("Dosyalar", "Files"), "folder", ["file_open", "inode_rename", "inode_link", "inode_symlink", "inode_unlink", "inode_mkdir", "inode_free_security"]),
         (L("Ağ", "Network"), "public", ["socket_create", "socket_bind", "socket_listen", "socket_connect", "socket_sendmsg", "socket_setsockopt"]),
         (L("Çekirdeğe yükleme", "Loading into the kernel"), "memory", ["kernel_read_file", "kernel_load_data", "bpf"]),
         (L("Kendini koruma", "Self-protection"), "shield", ["task_kill", "ptrace_access_check", "bpf, bpf_map", "task_setrlimit", "task_setnice, _setioprio", "task_setscheduler", "cgroup_attach_task"])]
    deny = {"bprm_check_security", "mmap_file", "file_mprotect", "file_open", "inode_rename", "inode_link", "socket_create", "socket_bind", "socket_connect", "socket_sendmsg", "task_kill", "ptrace_access_check", "bpf, bpf_map", "task_setrlimit", "task_setnice, _setioprio", "task_setscheduler"}
    pos = [(24, 22, 5), (24, 210, 4), (24, 374, 4), (322, 22, 7), (322, 258, 6), (322, 470, 3), (620, 22, 7)]
    for (t, ic, hs), (x, y, k) in zip(G, pos):
        h = 46 + k * 24
        f.rect(x, y, 276, h, WHITE, LINE, r=8)
        f.icon(ic, x + 24, y + 22, 22, INK)
        f.t(x + 42, y + 27, t, 14.5, "b", fit=222)
        for i, s in enumerate(hs):
            yy = y + 52 + i * 24
            f.circle(x + 24, yy - 4.5, 5, BAD if s in deny else SEE)
            f.t(x + 42, yy, s, 13.5, fit=226)
    x = 620
    f.rect(x, 258, 276, 330, TINT[INK], None, r=8)
    f.circle(x + 24, 288, 6, BAD)
    f.para(x + 42, 293, 220, L("Vigil burada reddedebilir. Karar önce verilir, sonra bildirilir; dolu bir tampon bir reddi izne çeviremez.", "Vigil can refuse here. It decides first and reports afterwards; a full buffer cannot turn a refusal into a permission."), 13.5, bottom=396)
    f.circle(x + 24, 420, 6, SEE)
    f.para(x + 42, 425, 220, L("Yalnızca bildirir.", "Reports only."), 13.5)
    f.para(x + 16, 462, 246, L("sched_* ve cgroup_* izleme noktasıdır, geri kalanı LSM kancasıdır. İzleme noktalarını çekirdek atlayabilir, LSM kancalarını atlamaz.", "sched_* and cgroup_* are tracepoints, all others LSM hooks. The kernel may skip programs on tracepoints, not those on LSM hooks."), 13.5, fill=MUTED, bottom=580)


def refuse(f):
    L = f.L
    f.box(24, 24, 200, 54, "open()", "lsm/file_open", color=GREY, icon="folder_open" if "folder_open" in ICONS else "folder", size=16)
    Q = [(L("Dosya izleniyor mu?", "Is the file watched?"), L("WATCH, WATCH_NAMES, MOVED: inode, dizin ya da ad ile", "WATCH, WATCH_NAMES, MOVED: by inode, directory or name")),
         (L("Koruması açık mı?", "Is its guard on?"), L("yalnız uygulama modunda; core son 3 dakikada yeniledi", "only in enforce mode; renewed by core in the last 3 minutes")),
         (L("Açan, sensörden yeni mi?", "Is the opener newer than the sensor?"), L("PID 1, çekirdek iş parçacıkları ve Vigil hariç", "except PID 1, kernel threads and Vigil")),
         (L("Kendisi listede değil mi?", "Is it missing from the list?"), L("READERS: üst dizinin anahtarı + adın özeti", "READERS: key of the directory + hash of the name")),
         (L("Üç atası da yetkisiz mi?", "Do its three ancestors lack the right too?"), L("GUARD_WHO.above: pass → gpg gibi zincirler için", "GUARD_WHO.above: for chains such as pass → gpg"))]
    for i, (a, b) in enumerate(Q):
        y = 100 + i * 78
        f.box(24, y, 560, 62, a, b, icon=None, stroke=SEE, size=15, bsize=13, pad=52)
        f.step(50, y + 31, i + 1, SEE)
        f.arrow((124, y - 20 if i else 80), (124, y - 1), color=INK)
        if i:
            f.t(136, y - 5, L("evet", "yes"), 12, "m", MUTED)
        f.arrow((586, y + 31), (660, y + 31), color=GOOD)
        f.t(620, y + 24, L("hayır", "no"), 12, "m", MUTED, "middle")
    f.rect(662, 100, 234, 374, TINT[GOOD], GOOD, r=10, sw=2)
    f.icon("check_circle", 779, 236, 44, GOOD)
    f.t(779, 286, L("açılır", "it opens"), 19, "b", anchor="middle")
    f.para(676, 312, 206, L("İzlenen dosyaysa olay yine de bildirilir ve kurallar bakar.", "If the file is watched, the event is still reported and the rules look at it."), 13.5, anchor="middle", bottom=390)
    f.arrow((124, 475), (124, 494), color=BAD)
    f.t(136, 490, L("evet", "yes"), 12, "m", MUTED)
    f.box(24, 496, 872, 56, L("−EACCES: dosya tanımlayıcısı hiç oluşmaz", "−EACCES: no file descriptor ever exists"), L("Paylaşılacak, soketten geçirilecek ya da boruya yazılacak bir şey yoktur. Ardından süreç dondurulur.", "Nothing to share, to pass over a socket or to write into a pipe. Then the process is frozen."), color=BAD, icon="block", size=16, bsize=13.5)


def identity(f):
    L = f.L
    f.rect(24, 24, 872, 110, TINT[BAD], BAD, r=10, sw=2)
    f.t(44, 52, L("Kullanıcının değiştirebildikleri", "What a user can change"), 16, "b")
    for i, (a, b) in enumerate([("comm", "prctl(PR_SET_NAME)"), ("argv[0]", "execve()"), ("/proc/<pid>/exe", "PR_SET_MM_MAP"), (L("yol", "path"), L("özel bağlama alanı", "private mount namespace"))]):
        x = 44 + i * 212
        f.t(x, 86, a, 15, "m")
        f.t(x, 108, b, 13, fill=MUTED, fit=200)
    f.rect(24, 154, 872, 196, WHITE, GOOD, r=10, sw=2)
    f.t(44, 182, L("Vigil'in baktığı: exec anında çekirdeğin çözdüğü dosya", "What Vigil uses: the file the kernel resolved during the exec"), 16, "b")
    f.box(44, 200, 236, 62, "GUARD_EXEC", L("betik; yorumlayıcı değil", "the script, not its interpreter"), color=GREY, size=14, bsize=12.5)
    f.box(326, 200, 250, 62, "GUARD_WHO.self", L("süreç başına depo (task storage)", "storage of each task"), color=GOOD, size=14, bsize=12.5)
    f.box(622, 200, 256, 62, "GUARD_WHO.above[3]", L("fork sırasında ata zinciri kopyalanır", "the ancestors, copied at fork"), color=GOOD, size=14, bsize=12.5)
    f.arrow((282, 231), (324, 231), color=INK)
    f.arrow((578, 231), (620, 231), color=INK)
    f.para(44, 290, 830, L("Kimlik = (dizinin sürücüsü, inode'u, btrfs altbirimi; adın FNV-1a özeti). Paket güncellemesi inode'u değiştirir, dizini ve adı değiştirmez. Tek bir dosya için tanınan istisnada inode da eşleşmelidir.",
                           "Identity = (device, inode and btrfs subvolume of the directory; FNV-1a hash of the name). A package update changes the inode, not the directory or name. For an exception made for one file, the inode has to match as well."), 13.5, fill=MUTED, bottom=340)


def skipped(f):
    L = f.L
    f.t(24, 42, L("Bir CPU, Linux 7, tek bir tp_btf programı", "One CPU, Linux 7, a single tp_btf program"), 16, "b")
    for y, s in [(84, L("Görev A", "Task A")), (150, L("Görev B", "Task B"))]:
        f.t(24, y + 5, s, 14.5, "b")
        f.line(110, y, 896 if y < 100 else 470, y, LINE, 2)
    f.rect(140, 66, 150, 36, SEE, r=5)
    f.t(215, 89, L("program başlar", "program starts"), 13, "m", WHITE, "middle", 144)
    f.rect(290, 66, 340, 36, "#FFFFFF", SEE, r=5, dash="6 5")
    f.t(460, 89, L("CPU elinden alındı, sayaç yüksek kaldı", "lost the CPU, counter stays raised"), 13, "m", MUTED, "middle", 330)
    f.rect(630, 66, 130, 36, SEE, r=5)
    f.t(695, 89, L("program biter", "program ends"), 13, "m", WHITE, "middle", 124)
    f.rect(310, 132, 140, 36, TINT[DECIDE], DECIDE, r=5)
    f.t(380, 155, "fork()", 14, "m", INK, "middle")
    f.icon("visibility_off", 492, 150, 32, BAD)
    f.para(518, 146, 380, L("Aynı program B için çalışmaz: recursion_misses artar, halka tampon ve DROPS bir şey bilmez.", "The same program does not run for B: recursion_misses goes up, ring buffer and DROPS know nothing."), 13.5, "m", bottom=172)
    f.arrow((292, 130), (292, 106), color=GREY, sw=1.5, dash="4 4")
    f.line(24, 200, 896, 200, LINE, 1.5)
    f.t(24, 230, L("Vigil'in çözümü: çocuk kendini haber verir", "Vigil's answer: the child reports itself"), 16, "b")
    S = [("lsm/task_alloc", L("çocuğun deposuna atasını ve late = 1 yazar", "writes the parent and late = 1 into the child's storage")), (L("fork kopyaları", "fork copies"), L("iki tp_btf programından biri bildirir ya da ikisi de atlanır", "one of two tp_btf programs reports, or both are skipped")), ("fork_late()", L("çocuk ilk dosya, soket ya da exec işinde bir LSM programına girer", "at its first file, socket or exec the child enters an LSM program")), (L("tek kayıt", "one record"), L("ONCE haritası yinelenmeyi önler, zamanı asıl fork'undur", "the ONCE map avoids doubles; its time is that of the fork"))]
    for i, (a, b) in enumerate(S):
        x = 24 + i * 222
        f.box(x, 246, 206, 104, a, b, color=GOOD if i > 1 else SEE, size=14.5, bsize=12.8, pad=12)
        if i < 3:
            f.arrow((x + 207, 298), (x + 221, 298), color=INK, head=7)


def pipeline(f):
    L = f.L
    B = [("rules.toml", L("98 kural, listeler, makrolar", "98 rules, lists, macros"), "gavel", DECIDE), ("rules.d/*.toml", L("senin eklerin, kapattıkların", "your additions and switches"), "edit_note", DECIDE)]
    for i, (a, b, ic, c) in enumerate(B):
        f.box(24, 24 + i * 76, 240, 62, a, b, color=c, icon=ic, bsize=12.5)
    f.arrow((266, 55), (286, 55), (286, 93), (314, 93), color=INK)
    f.path("M266 131H286V93", stroke=INK, sw=2.2)
    f.box(316, 24, 270, 138, L("Derleme denetimi", "Checked when loaded"), L("bilinmeyen alan, tür hatası, bozuk düzenli ifade, kendini çağıran makro, sahte olabilen bir şeye dayanan muafiyet: hepsi reddedilir", "unknown field, type error, bad regular expression, recursive macro, an exemption that rests on something fakeable: all rejected"), icon=None, stroke=SEE, size=15.5, bsize=13)
    f.arrow((588, 93), (624, 93), color=INK)
    f.box(626, 24, 270, 138, L("Olay başına değerlendirme", "Evaluated for each event"), L("süreç ağacı bu olay uygulanmadan önceki hâliyle okunur; bulgu en çok birkaç öneri taşır", "the process tree is read as it was before this event; a finding carries a few proposals at most"), icon=None, stroke=SEE, size=15.5, bsize=13)
    f.rect(24, 186, 428, 132, TINT[GOOD], GOOD, r=10, sw=2)
    f.t(42, 214, L("Muaf tutmak için kullanılabilir", "May be used to exempt"), 15.5, "b")
    f.para(42, 240, 394, L("trusted_exe, root_exe, unit, uid: çekirdeğin çözdüğü yol, PID 1'in bağlama alanında ya da onaylı bir servis kum havuzunda", "trusted_exe, root_exe, unit, uid: the path the kernel resolved, in PID 1's mount namespace or in an attested service sandbox"), 13.8, bottom=308)
    f.rect(468, 186, 428, 132, TINT[BAD], BAD, r=10, sw=2)
    f.t(486, 214, L("Yalnız yakalamak için kullanılabilir", "May only be used to detect"), 15.5, "b")
    f.para(486, 240, 394, L("argv, cmdline, argv0 ve exe: kullanıcının seçebildiği her şey. Bir ad güven kazandırmaz, yalnız şüphe doğurur.", "argv, cmdline, argv0 and exe: whatever a user can choose. A name never earns trust, it only raises suspicion."), 13.8, bottom=308)


def arbiter(f):
    L = f.L
    f.t(24, 40, L("Etkin sınır = en küçüğü", "Effective ceiling = the lowest of"), 16, "b")
    for i, s in enumerate([L("profil sınırı", "the profile's"), L("kuralın sınırı", "the rule's"), L("modülün izni", "the module's grant")]):
        f.box(24 + i * 0, 54 + i * 50, 200, 40, None, s, color=DECIDE, bsize=14, pad=12)
    LV = [("Observe", L("yalnız kaydeder", "only records"), ""), ("Notify", "Notify", ""), ("Contain", "Freeze, DenyExec, DenyBind,", "BlockPort, BlockAddr, BlockSource"), ("Remediate", "Kill, QuarantineFile", ""), ("Full", L("şu an fazladan bir şey açmaz", "adds nothing today"), "")]
    for i, (a, b, c) in enumerate(LV):
        x, h = 250 + i * 131, 60 + i * 24
        f.rect(x, 204 - h, 125, h, ["#FBE9C6", "#F7D592", "#EFB94F", "#E39A1C", "#B96F00"][i], r=5)
        f.t(x + 62, 204 - h + 24, a, 14.5, "b", INK if i < 4 else WHITE, "middle")
    f.para(250, 226, 125, LV[0][1], 12.5, fill=MUTED, anchor="middle")
    f.para(381, 226, 125, L("bildirim", "message"), 12.5, fill=MUTED, anchor="middle")
    f.para(506, 226, 137, L("dondur, reddet, engelle", "freeze, deny, block"), 12.5, fill=MUTED, anchor="middle")
    f.para(643, 226, 125, L("öldür, karantina", "kill, quarantine"), 12.5, fill=MUTED, anchor="middle")
    f.para(774, 226, 125, L("bugün fazladan bir şey açmaz", "adds nothing today"), 12.5, fill=MUTED, anchor="middle")
    f.line(24, 262, 896, 262, LINE)
    f.t(24, 292, L("Sıralı denetimler; ilk takılan söyler", "Checks in order; the first that fails is named"), 16, "b")
    C = [("Catalogue", L("eylem türü modüle açık mı", "may the module propose this")), ("EntityExists", L("hedef vakanın içinde mi", "is the target part of the case")), ("NotProtected", L("oturum, sshd, systemd, Vigil, listen", "session, sshd, systemd, Vigil, your list")), ("ProfileCeiling", L("etkin sınırın altında mı", "below the effective ceiling")), ("RateLimit", L("tür başına 10/dk, kaynak başına 30/dk, vaka başına 5", "10/min for a type, 30/min for a source, 5 for a case"))]
    for i, (a, b) in enumerate(C):
        x = 24 + i * 176
        f.rect(x, 306, 164, 92, WHITE, DECIDE, r=8, sw=1.8)
        f.t(x + 12, 330, a, 14, "b", fit=145)
        f.para(x + 12, 350, 142, b, 12.5, fill=MUTED, bottom=392)
        if i < 4:
            f.arrow((x + 165, 352), (x + 175, 352), color=INK, head=7)
    f.box(24, 416, 284, 52, L("approved", "approved"), L("gölge modda yalnız yazılır", "in shadow mode only written down"), color=GOOD, icon="check_circle", size=14.5, bsize=12.5)
    f.box(318, 416, 284, 52, "rejected", L("hangi denetimde, kayda geçer", "the record names the check"), color=GREY, icon="cancel", size=14.5, bsize=12.5)
    f.box(612, 416, 284, 52, "approval_required", L("sınır aşıldı: vigil approve bekler", "over a limit: waits for vigil approve"), color=DECIDE, icon="hourglass_top", size=14.5, bsize=12.5)


def freeze(f):
    L = f.L
    S = [(L("Hedefi hazırla", "Prepare"), L("quarantine/<vaka> dizini açılır, cgroup.freeze = 1 baştan yazılır", "create quarantine/<case> and write cgroup.freeze = 1 first")),
         (L("Süreci sabitle", "Pin the process"), L("pidfd_open, sonra başlangıç zamanı karşılaştırılır", "pidfd_open, then compare the start time")),
         (L("Taşı", "Move"), L("cgroup.procs'a yazılan süreç girdiği anda durur", "written to cgroup.procs, it stops as it enters")),
         (L("Çocukları tara", "Look for children"), L("/proc'ta yeni doğanlar; en çok 8 tur, yeni çıkmayana dek", "newborns in /proc; up to 8 rounds, until none appear")),
         (L("Doğrula", "Verify"), L("cgroup.events frozen 1; bir saniyede olmazsa hepsi geri alınır", "cgroup.events frozen 1; if not within a second, all is rolled back"))]
    for i, (a, b) in enumerate(S):
        x = 24 + i * 176
        f.rect(x, 24, 164, 142, TINT[ACT], ACT, r=8, sw=1.8)
        f.step(x + 24, 48, i + 1, ACT)
        f.para(x + 44, 53, 116, a, 14, "b", lead=1.15, bottom=72)
        f.para(x + 12, 90, 144, b, 12.8, bottom=160)
        if i < 4:
            f.arrow((x + 165, 100), (x + 175, 100), color=INK, head=7)
    f.arrow((634, 168), (634, 186), (282, 186), (282, 169), color=ACT, dash="5 4")
    f.rect(24, 206, 428, 172, WHITE, BAD, r=10, sw=2)
    f.t(42, 234, "SIGSTOP", 16, "b")
    for i, s in enumerate([L("saldırgan SIGCONT ile kendini uyandırır", "the attacker wakes up with SIGCONT"), L("tek süreç; arada doğan çocuk kaçar", "one process; a child born meanwhile escapes"), L("program durdurulduğunu öğrenebilir", "the parent is told about the stop")]):
        f.icon("cancel", 56, 262 + i * 34, 22, BAD)
        f.t(76, 267 + i * 34, s, 13.8, fit=364)
    f.rect(468, 206, 428, 172, WHITE, GOOD, r=10, sw=2)
    f.t(486, 234, "cgroup.freeze", 16, "b")
    for i, s in enumerate([L("sinyalle çözülmez; çözmek cgroup yazma hakkı ister", "no signal thaws it; that takes write access"), L("doğan çocuk aynı cgroup'ta donmuş başlar", "a newborn starts in the same frozen cgroup"), L("cgroup.kill bütün grubu yarışsız bitirir", "cgroup.kill ends the whole group without a race")]):
        f.icon("check_circle", 500, 262 + i * 34, 22, GOOD)
        f.t(520, 267 + i * 34, s, 13.8, fit=366)


def unit(f):
    L = f.L
    f.path("M196 128H746Q758 128 758 140V352Q758 364 746 364H196Q184 364 184 352V140Q184 128 196 128Z", fill="#DCEFFA", stroke="#3C9BD0", sw=2.5, dash="8 6")
    f.icon("ac_unit", 212, 154, 28, "#2D87BC")
    f.t(232, 159, L("birlikte donar", "frozen together"), 14.5, "b")

    def b(x, y, a, s, c, ic):
        f.box(x, y, 208, 58, a, s, color=c, icon=ic, size=14, bsize=12.2, pad=10, isize=24)
    b(356, 22, L("Oturum ya da sunucu", "Session or server"), L("bir şey paylaşmaz", "parent, shares nothing"), GREY, "person")
    b(356, 176, L("Bulunan süreç", "The process found"), L("kuralın konusu", "subject of the rule"), BAD, "bug_report")
    b(200, 288, L("Çocuk", "Child"), L("sonradan doğanlar da", "also those born later"), BAD, "account_tree")
    b(522, 288, L("CLONE_FILES eşi", "CLONE_FILES partner"), L("aynı tanımlayıcı tablosu", "same descriptor table"), BAD, "hub")
    b(684, 22, L("Soketle alan", "Receiver by socket"), L("tanımlayıcı ona verildi", "was handed a descriptor"), GREY, "link")
    f.arrow((460, 82), (460, 174), color=GREY)
    f.arrow((430, 236), (304, 236), (304, 286), color=BAD)
    f.arrow((566, 205), (626, 205), (626, 286), color=BAD)
    f.arrow((566, 192), (788, 192), (788, 82), color=GREY, dash="6 5")
    f.para(24, 392, 872, L("Dışarıda kalanlar bilerek dışarıda: oturumun kendisi ya da bir sunucu olabilirler. Bu yüzden sırlar dondurmaya bırakılmaz, open() sırasında reddedilir.",
                           "What stays outside does so on purpose: it may be your session or a server. That is why secrets are not left to freezing but refused in open()."), 14, fill=MUTED, bottom=424)


def gate(f):
    L = f.L
    f.t(24, 42, "FAN_OPEN_EXEC_PERM", 16, "b")
    f.t(896, 42, L("çekirdek program başlatmayı bekletir", "the kernel holds the program start"), 13.5, "m", MUTED, "end")
    f.line(60, 130, 880, 130, GREY, 2)
    X = [(60, "0 ms", L("execve", "execve"), GREY), (200, "", L("okuyucu: tanıdık mı?", "reader: known already?"), SEE), (420, "", L("işçi: SHA-256 listesi", "worker: SHA-256 list"), DECIDE), (660, "200 ms", L("süre doldu: izin ver", "time is up: allow"), GOOD)]
    for x, a, b_, c in X:
        f.circle(x + 20, 130, 9, c)
        if a:
            f.t(x + 20, 112, a, 13.5, "b", anchor="middle")
        f.para(x - 60 if x > 100 else 30, 158, 160 if x > 100 else 100, b_, 13, anchor="middle", bottom=178)
    f.rect(80, 74, 600, 18, TINT[SEE], None, r=4)
    f.t(380, 88, L("program bekliyor", "the program waits"), 12.5, "m", INK, "middle")
    B = [("schedule", L("Süre sınırı", "Deadline"), L("ayrı bir iş parçacığı 200 ms sonunda FAN_ALLOW yazar", "a thread of its own writes FAN_ALLOW after 200 ms")), ("inbox", L("Dolu kuyruk", "Full queue"), L("128 bekleyen; fazlası taranmadan geçer, günlüğe yazılır", "128 waiting; more pass unscanned, which is logged")), ("emergency", L("Bekçi süreç", "Watchdog process"), L("4 saniye ses yoksa kapıyı öldürür; çekirdek bekleyenleri bırakır", "4 seconds of silence and it kills the gate; the kernel lets all go")), ("bolt" if "bolt" in ICONS else "check_circle", L("Temiz dosya", "Clean file"), L("çekirdeğe “bunu bir daha sorma” işareti; yazılınca silinir", "a mark tells the kernel not to ask again, until it is written to"))]
    for i, (ic, a, b_) in enumerate(B):
        f.box(24 + i * 222, 200, 206, 122, a, b_, stroke=LINE, icon=ic, size=14.5, bsize=12.8, anchor="middle", pad=10)


def logbook(f):
    L = f.L
    f.box(24, 28, 190, 70, L("Hakem kararı", "Arbiter decision"), L("kayıt oluşur", "a record is made"), color=DECIDE, icon="gavel", bsize=12.8)
    f.box(254, 28, 190, 70, "write()", L("öncekinin SHA-256'sı ile", "with SHA-256 of the last"), color=DECIDE, icon="edit_note", bsize=12.8, pad=10)
    f.box(484, 28, 190, 70, "fdatasync", L("diske indi", "on the disk"), color=DECIDE, icon="storage", bsize=12.8)
    f.box(714, 28, 182, 70, L("Eylem gider", "Action leaves"), L("ancak şimdi", "only now"), color=ACT, icon="pan_tool", bsize=12.8)
    for x in (215, 445, 675):
        f.arrow((x + 1, 63), (x + 37, 63), color=INK)
    f.path("M349 100V126H579", stroke=GREY, sw=2, dash="5 5")
    f.para(594, 124, 304, L("eylemsiz kayıtlar beklemez; saniyede bir topluca iner", "records without an action do not wait; synced together once a second"), 13, "m", MUTED, bottom=144)
    f.rect(24, 160, 872, 172, "#1C2747", r=10)
    J = ['{ "schema": "vigil.decision/1", "seq": 1204, "kind": "decision", "mode": "enforce",', '  "prev_hash": "9a42…", "case_id": 1198,', '  "verdict": { "label": "malicious", "severity": "critical" },', '  "signals": [ { "source": "rule", "id": "server_spawns_shell", … } ],', '  "arbiter": { "approved": […], "rejected": […], "approval_required": […], "shadow": false },', '  "summary": { "en": "…", "tr": "…" }, "actions": [ { "id": "a-1204-0", … } ] }']
    for i, s in enumerate(J):
        f.t(44 + (18 if s.startswith("  ") else 0), 190 + i * 25, s.strip(), 14, "r", WHITE, fit=840)
    f.para(24, 360, 872, L("Dolan bölüm zstd ile sıkıştırılır; bütçe (500 MB) aşılırsa en eski bölüm, bunu yazan bir alarm kaydından sonra silinir. Root bütün zinciri yeniden yazabilir; buna karşı tek çare bir özetin makine dışında durmasıdır (vigil alerts).",
                           "A full segment is compressed with zstd; over the budget (500 MB) the oldest goes, after an alarm record that says so. Root can rewrite the whole chain; the only remedy is a hash kept off the machine (vigil alerts)."), 13.8, fill=MUTED, bottom=402)


def blast(f):
    L = f.L
    R = [(DECIDE, "psychology", "vigil-core", L("en düşmanca veriyi o işler", "handles the most hostile data"), L("çoğu süreci dondurabilir, öldürebilir; ev dizinlerinde dosya reddettirebilir", "can freeze or kill most processes and have files in homes refused"), L("PID 1, Vigil servisleri ve oturum liderleri: responder kendi bakar. Root olarak kod çalıştırma yolu bilinmiyor.", "PID 1, Vigil's services and session leaders: the responder checks by itself. No way to run code as root is known.")),
         (SEE, "visibility", "vigil-sensor", L("BPF yükler, her dosyayı okur", "loads BPF, reads any file"), L("root'a denk sayılmalı", "treat as equal to root"), L("vigil kullanıcısını core ile paylaşır; responder yalnız uid'ye bakar. Açık bulgu.", "shares the user vigil with core; the responder looks only at the uid. An open finding.")),
         (ACT, "pan_tool", "vigil-responder", L("root", "root"), L("her şey", "everything"), L("yalnız türü belli eylemler okur, komut ya da betik kabul etmez; ağdan dinlemez", "it reads typed actions only, no commands or scripts; does not listen on the network")),
         (GREY, "search", "scan, execgate", L("root, üç yetenek, ağ yok", "root, three capabilities, no network"), L("okuduğu dosyalar düşmanca olabilir", "the files it reads may be hostile"), L("ayrıştırıcıların boyut ve iş sınırı var; bir gece fuzz edildi", "parsers are limited in size and work; fuzzed for one night"))]
    f.t(262, 38, L("Ele geçirilirse ne yapabilir", "What it could do if taken over"), 14.5, "b")
    f.t(560, 38, L("Ne sınırlar", "What limits it"), 14.5, "b")
    for i, (c, ic, a, s, w, lim) in enumerate(R):
        y = 52 + i * 88
        f.rect(24, y, 872, 78, WHITE, LINE)
        f.rect(24, y, 8, 78, c, r=3)
        f.icon(ic, 58, y + 39, 30, c)
        f.t(84, y + 32, a, 15, "b")
        f.para(84, y + 50, 166, s, 12.2, fill=MUTED, bottom=y + 70)
        for x, wd, tx in ((262, 280, w), (560, 324, lim)):
            k = len(f.wrap(tx, wd, 13.2))
            f.para(x, y + 44 - (k - 1) * 9, wd, tx, 13.2, bottom=y + 74)


def failing(f):
    L = f.L
    R = [("visibility_off", L("Sensör ölür", "The sensor dies"), L("programlar ve haritalar tutturulmamıştır: bütün redler kalkar", "nothing is pinned: every refusal is gone")),
         ("psychology", L("Core susar", "Core falls silent"), L("sır redleri 3 dakika sonra kendiliğinden biter", "refusals of secrets end by themselves after 3 minutes")),
         ("pan_tool", L("Responder çöker", "The responder crashes"), L("kayıtlı donmalar donuk kalır ve geri alınabilir; sahipsizler çözülür", "recorded freezes stay and can be undone; orphans are thawed")),
         ("storage", L("Disk dolar", "The disk is full"), L("ayrılmış 64 MB bırakılır, disk_full alarmı yine de yazılır", "64 MB held in reserve are released, the alarm still gets written")),
         ("speed", L("Olaylar yağar", "Events pour in"), L("fazlası sayılır, core geride kalırsa alarm verir", "the excess is counted, lag raises an alarm")),
         ("power_settings_new", L("Hiçbir şey çalışmaz", "Nothing works"), L("çekirdek satırına vigil.disable=1: hiçbir servis başlamaz", "vigil.disable=1 on the kernel command line: no service starts"))]
    for i, (ic, a, b) in enumerate(R):
        x, y = 24 + (i % 2) * 444, 22 + (i // 2) * 92
        f.box(x, y, 428, 80, a, b, icon=ic, size=15.5, bsize=13.5, isize=34)


def cost(f):
    L = f.L
    D = [(L("4 KiB oku", "read 4 KiB"), 0.35, 0.35), ("stat()", 0.82, 0.82), (L("dosya aç, kapat", "open and close a file"), 0.83, 1.13), (L("dosya oluştur, sil", "create and delete a file"), 12.1, 13.3), (L("iki kez yeniden adlandır", "rename a file twice"), 13.7, 15.6), (L("kendine UDP paketi", "UDP packet to itself"), 1.91, 2.01), (L("kendine TCP bağlantısı", "TCP connection to itself"), 22, 32), ("fork, exit, wait", 483, 645), (L("/usr/bin/true başlat", "start /usr/bin/true"), 220, 705)]
    f.t(24, 42, L("Bir çağrının süresi, Vigil'siz = 100", "Time of one call, without Vigil = 100"), 16, "b")
    f.t(24, 63, L("Arch, Linux 7.3, tek CPU'lu sanal makine, gölge mod, beş turun ortancası", "Arch, Linux 7.3, VM with one CPU, shadow mode, median of five rounds"), 13, fill=MUTED)
    x0, k = 270, 1.36
    for v in (100, 200, 300):
        f.line(x0 + v * k, 82, x0 + v * k, 402, "#B7C1D6" if v == 100 else LINE, 1.5 if v == 100 else 1)
        f.t(x0 + v * k, 420, str(v), 12.5, fill=MUTED, anchor="middle")
    num = lambda v: (f"{v:g}".replace(".", ",") if f.lang == "tr" else f"{v:g}")
    for i, (s, a, b) in enumerate(D):
        y = 88 + i * 35
        f.t(x0 - 12, y + 17, s, 13.8, anchor="end", fit=240)
        w = b / a * 100 * k
        f.path(f"M{x0} {y + 3}H{x0 + w - 4:.1f}q4 0 4 4V{y + 19}q0 4 -4 4H{x0}Z", fill=SEE)
        f.t(x0 + w + 8, y + 17, f"{num(a)} → {num(b)} µs" if a != b else L(f"{num(a)} µs, değişmedi", f"{num(a)} µs, no change"), 13, "m", INK)
    f.line(x0, 82, x0, 402, GREY, 1.5)


def rules_chart(f):
    L = f.L
    f.t(24, 42, L("98 kural, hangi olayda bakar", "98 rules, by the event they look at"), 16, "b")
    f.t(500, 42, L("ve ne yapar", "and by what they do"), 16, "b")
    A = [("exec", 42), ("file_access", 34), ("connect", 5), ("tls", 5), (L("diğer sekiz olay", "eight other events"), 12)]
    B = [(L("yalnız bildir", "only notify"), 47), (L("dondur", "freeze"), 35), (L("dondur ve öldür", "freeze and kill"), 8), (L("reddet ve dondur", "refuse and freeze"), 4), (L("dondur ve daha fazlası", "freeze and more"), 4)]
    assert sum(v for _, v in A) == sum(v for _, v in B) == 98
    for x0, d, wl, k, c in ((160, A, 128, 5.6, SEE), (680, B, 172, 3.6, ACT)):
        f.line(x0, 60, x0, 254, GREY, 1.5)
        for i, (s, v) in enumerate(d):
            y = 66 + i * 38
            f.t(x0 - 10, y + 17, s, 13.8, anchor="end", fit=wl)
            w = v * k
            f.path(f"M{x0} {y + 2}H{x0 + w - 4:.1f}q4 0 4 4V{y + 18}q0 4 -4 4H{x0}Z", fill=c)
            f.t(x0 + w + 8, y + 17, str(v), 13.5, "b")


def fileid(f):
    L = f.L
    P = [("dev", L("dosya sistemi", "file system")), ("ino", L("dosyanın numarası", "number of the file")), ("generation", L("numara yeniden kullanıldı mı", "was the number reused")), ("subvol", L("btrfs altbirimi", "btrfs subvolume"))]
    for i, (a, b) in enumerate(P):
        f.box(24 + i * 176, 24, 164, 66, a, b, color=SEE, size=15.5, bsize=12.6, pad=10, anchor="middle")
        if i < 3:
            f.t(24 + i * 176 + 170, 62, "+", 17, "b", MUTED, "middle")
    f.icon("arrow_forward" if "arrow_forward" in ICONS else "key", 746, 57, 26, INK)
    f.para(768, 52, 130, L("red listelerinin anahtarı", "key of the deny lists"), 13.8, "m", bottom=80)
    R = [("ctime", L("link() ve chmod() değiştirir; yalnız “temiz” önbelleğinde kullanılır", "link() and chmod() change it; used only in the cache of clean files")), ("mtime", L("touch -d ile herkes ayarlar; hiç kullanılmaz", "anyone sets it with touch -d; never used")), ("stat().st_dev", L("btrfs'te çekirdeğinkinden farklıdır; anahtar çekirdekten öğrenilir", "differs from the kernel's on btrfs; the key is learned from the kernel"))]
    for i, (a, b) in enumerate(R):
        y = 108 + i * 46
        f.rect(24, y, 872, 38, WHITE, LINE)
        f.icon("cancel", 46, y + 19, 22, BAD)
        f.t(66, y + 24, a, 14.5, "b")
        f.t(200, y + 24, b, 13.8, fit=680)



FIGS = {
    "x-arch": (arch, 920, 532), "x-event-path": (event_path, 920, 560), "x-rings": (rings, 920, 420), "x-hooks": (hooks, 920, 604), "x-refuse": (refuse, 920, 570),
    "x-identity": (identity, 920, 370), "x-skipped": (skipped, 920, 370), "x-pipeline": (pipeline, 920, 338), "x-arbiter": (arbiter, 920, 486), "x-freeze": (freeze, 920, 398),
    "x-unit": (unit, 920, 440), "x-gate": (gate, 920, 342), "x-logbook": (logbook, 920, 416), "x-blast": (blast, 920, 416), "x-failing": (failing, 920, 302),
    "x-cost": (cost, 920, 436), "x-rules": (rules_chart, 920, 274), "x-fileid": (fileid, 920, 254),
}
