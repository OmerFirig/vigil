# SPDX-License-Identifier: Apache-2.0
"""Figures of the handbook for beginners."""
from draw import *


def building(f):
    L = f.L
    f.rect(40, 40, 620, 400, "#DCE4F5", "#9FB0D3", r=6, sw=2)
    rooms = [(L("Tarayıcı", "Browser"), "language", SEE), (L("E-posta", "Mail"), "mail", GOOD), (L("Müzik", "Music"), "music_note", DECIDE), (L("Oyun", "Game"), "sports_esports", ACT)]
    for i, (name, ic, c) in enumerate(rooms):
        x = 56 + i * 149
        f.rect(x, 56, 141, 128, "#FFF7DF", "#C9B98A", r=4)
        f.t(x + 70, 78, name, 14, "b", anchor="middle", fit=130)
        f.guy(x + 48, 184, c, 1.1)
        f.icon(ic, x + 100, 136, 38, c)
    f.rect(56, 192, 588, 96, WHITE, "#B9C4DC", r=4)
    f.t(72, 216, L("Dosyalar: evdeki dolaplar", "Files: the cupboards"), 14, "b")
    for i, (ic, s, c) in enumerate([("photo", L("Fotoğraflar", "Photos"), GREY), ("description", L("Belgeler", "Documents"), GREY), ("cookie", L("Çerezler", "Cookies"), DECIDE), ("password", L("Parolalar", "Passwords"), DECIDE), ("settings", L("Ayarlar", "Settings"), GREY)]):
        x = 116 + i * 117
        f.icon(ic, x, 243, 30, c)
        f.t(x, 276, s, 12.5, anchor="middle", fit=112)
    f.rect(56, 296, 588, 128, "#22305F", r=4)
    f.t(350, 324, L("Çekirdek (kernel): bütün kapılar buradan geçer", "The kernel: every door leads through here"), 16, "b", WHITE, "middle", 570)
    for i, (ic, s) in enumerate([("folder", L("dosya aç", "open a file")), ("play_arrow", L("program başlat", "start a program")), ("send", L("internete bağlan", "go online")), ("memory", L("bellek iste", "get memory"))]):
        x = 128 + i * 148
        f.rect(x - 62, 342, 124, 68, "#33457F", r=6)
        f.icon(ic, x, 364, 26, "#BFD3FF")
        f.t(x, 399, s, 12.5, "m", WHITE, "middle", 118)
    f.rect(660, 424, 220, 16, "#AEB7C9", r=0)
    f.rect(647, 350, 26, 74, "#8B5A2B", "#5E3B19", r=3)
    f.circle(667, 390, 2.5, "#F4C04E")
    f.icon("public", 770, 150, 74, SEE)
    f.t(770, 212, L("İnternet: sokak", "The internet: the street"), 14, "b", anchor="middle", fit=215)
    f.arrow((770, 232), (770, 387), (680, 387), color=SEE)
    f.para(692, 262, 66, L("ağ kapısı (port)", "network door (port)"), 12.5, "m", MUTED)
    f.para(40, 470, 840, L("Bilgisayar bir apartmana benzer. Programlar içeride yaşar, dosyalar dolaplardadır. Hiçbir program dolaba ya da sokağa kendi başına ulaşamaz; her seferinde çekirdekten ister.",
                           "A computer is like an apartment house. Programs live inside, files are in cupboards. No program reaches a cupboard or the street by itself; each time it has to ask the kernel."), 14, fill=MUTED, bottom=505)


def stages(f):
    L = f.L
    S = [("door_front", L("İçeri gir", "Get in"), L("sahte bir ek, zayıf parola, açık bir sunucu", "a fake attachment, a weak password, an open server")),
         ("play_arrow", L("Çalış", "Run"), L("kendi programını başlat", "start a program of its own")),
         ("link", L("Yerleş", "Stay"), L("her açılışta yeniden başla", "start again at every boot")),
         ("search", L("Etrafa bak", "Look around"), L("dosyaları ve ağı tara, yetki ara", "search files and network, seek power")),
         ("upload", L("Al, boz", "Take, break"), L("parolaları gönder, dosyaları şifrele", "send passwords, encrypt files"))]
    for i, (ic, a, b) in enumerate(S):
        x = 28 + i * 175
        f.rect(x, 30, 160, 172, WHITE, LINE, r=10)
        f.circle(x + 80, 72, 27, TINT[BAD])
        f.icon(ic, x + 80, 72, 32, BAD)
        f.t(x + 80, 122, a, 15.5, "b", anchor="middle", fit=150)
        f.para(x + 10, 144, 140, b, 12.5, fill=MUTED, anchor="middle", bottom=194)
        if i < 4:
            f.arrow((x + 161, 116), (x + 174, 116), color=BAD, sw=2.6, head=8)
        f.path(f"M{x + 80} 206V232", stroke=SEE, sw=2, dash="3 5")
    f.rect(28, 236, 860, 46, SEE, r=10)
    f.icon("visibility", 56, 259, 26, WHITE)
    f.t(470, 264, L("Vigil her adımda iz arar. Saldırgan hepsini gizlemek zorunda, ona birini görmek yeter.", "Vigil looks for traces at every step. The attacker has to hide them all, it needs to see one."), 15, "m", WHITE, "middle", 790)


def two_ways(f):
    L = f.L
    for x, c, ic, a, b in [(24, GREY, "badge", L("Tanıdık yüz listesi", "A list of known faces"), L("Listedeki yüzü durdurur. Yüz biraz değişirse geçer.", "Stops the faces on the list. Change the face a little and it gets past.")),
                           (468, SEE, "visibility", L("Davranışa bakmak", "Watching what it does"), L("Kim olduğunu bilmez. Gece üçte bütün kapı kollarını denediğini görür.", "Does not know who it is. Sees that it tries every door handle at three in the morning."))]:
        f.rect(x, 24, 428, 290, WHITE, LINE, r=12)
        f.icon(ic, x + 34, 56, 30, c)
        f.t(x + 58, 62, a, 17, "b", fit=350)
        f.para(x + 20, 268, 390, b, 14, fill=MUTED, bottom=304)
    f.rect(44, 88, 150, 150, "#F7F0DC", "#CDBE93", r=4)
    f.t(119, 110, L("Aranıyor", "Wanted"), 14, "b", anchor="middle")
    for i in range(4):
        f.guy(82 + (i % 2) * 74, 170 + (i // 2) * 60, kind="thief", s=0.72)
    f.arrow((214, 160), (268, 160), color=GREY)
    f.guy(320, 226, "#7A8AAE", 1.7)
    f.path("M307 158Q313 153 320 158Q327 153 333 158", stroke="#5A3A1E", sw=4)
    f.icon("check_circle", 392, 160, 34, BAD)
    f.t(392, 196, L("geçti", "passed"), 13, "m", BAD, "middle")
    for i in range(4):
        x = 494 + i * 66
        f.rect(x, 104, 46, 118, "#8B5A2B", "#5E3B19", r=3)
        f.circle(x + 38, 166, 3.4, "#F4C04E")
    f.path("M530 236Q575 252 612 236Q650 252 690 236", stroke=BAD, sw=2.4, dash="5 6")
    f.guy(716, 240, kind="thief", s=1.45, look=-3)
    f.guy(828, 240, kind="guard", s=1.7, look=-4)
    f.path("M800 188L744 160V226Z", fill="#FFE59A", op=0.6)


def three_parts(f):
    L = f.L
    P = [(SEE, "visibility", L("Gözler", "Eyes"), "vigil-sensor", L("Çekirdekte olanı görür ve haber verir. Kapıda “olmaz” diyebilir.", "Sees what happens in the kernel and reports it. Can say “no” at the door."), L("Neyin suç olduğuna karar vermez.", "Does not decide what is wrong.")),
         (DECIDE, "psychology", L("Kafa", "Head"), "vigil-core", L("Olayları birleştirir, kurallara bakar, ne yapılacağına karar verir, deftere yazar.", "Puts events together, applies the rules, decides, writes the logbook."), L("Hiçbir yetkisi yok, internete çıkamaz.", "Has no powers and no network.")),
         (ACT, "pan_tool", L("Eller", "Hands"), "vigil-responder", L("Programı dondurur, kapıyı kapatır, dosyayı kaldırır. Nasıl geri alınacağını not eder.", "Freezes a program, shuts a door, puts a file away. Notes how to undo it."), L("Kendi başına bir şey yapmaz.", "Does nothing by itself."))]
    for i, (c, ic, a, prog, b, no) in enumerate(P):
        x = 24 + i * 304
        f.rect(x, 24, 264, 300, TINT[c], c, r=14, sw=2)
        f.circle(x + 132, 76, 36, c)
        f.icon(ic, x + 132, 76, 44, INK if c == DECIDE else WHITE)
        f.t(x + 132, 142, a, 21, "b", anchor="middle")
        f.t(x + 132, 163, prog, 13, "m", MUTED, "middle")
        f.para(x + 18, 192, 228, b, 14, anchor="middle", bottom=262)
        f.line(x + 30, 272, x + 234, 272, c, 1)
        f.para(x + 18, 293, 228, no, 13, "m", INK, "middle", bottom=314)
    f.arrow((290, 76), (326, 76), color=INK, sw=3, head=11)
    f.arrow((594, 76), (630, 76), color=INK, sw=3, head=11)
    f.t(308, 350, L("“şunu gördüm”", "“I saw this”"), 14, "m", MUTED, "middle")
    f.t(612, 350, L("“şunu yap”", "“do that”"), 14, "m", MUTED, "middle")
    f.path("M308 90V334", stroke=GREY, sw=1.2, dash="3 5")
    f.path("M612 90V334", stroke=GREY, sw=1.2, dash="3 5")


def at_the_door(f):
    L = f.L
    f.rect(330, 24, 250, 322, "#22305F", r=12)
    f.t(455, 54, L("Çekirdeğin kapısı", "The kernel's door"), 16, "b", WHITE, "middle")
    f.guy(455, 236, kind="guard", s=2.1)
    f.para(346, 270, 218, L("Vigil'in küçük programı burada oturur ve sorar: bu dosya kimin, sen kimsin?", "A small program of Vigil sits here and asks: whose file is this, and who are you?"), 13.5, fill="#DCE5FF", anchor="middle", bottom=334)
    for y, c, k, name, ok in [(130, SEE, None, L("Tarayıcı", "Browser"), True), (290, ACT, "thief", L("“Oyun”", "“Game”"), False)]:
        f.guy(80, y, c, 1.35, kind=k)
        f.t(80, y + 22, name, 14, "b", anchor="middle")
        f.arrow((124, y - 36), (326, y - 36), color=INK)
        f.t(225, y - 48, L("çerezleri aç", "open the cookies"), 13.5, "m", MUTED, "middle", 190)
        col = GOOD if ok else BAD
        if ok:
            f.arrow((584, y - 36), (724, y - 36), color=GOOD, sw=3)
            f.t(652, y - 50, L("buyur", "go ahead"), 14, "b", GOOD, "middle")
        else:
            f.path(f"M584 {y - 36}H640", stroke=BAD, sw=3)
            f.icon("block", 660, y - 36, 38, BAD)
            f.para(690, y - 52, 210, L("“Erişim engellendi.” Dosya açılmadı, okunacak bir şey yok.", "“Permission denied.” The file was not opened, there is nothing to read."), 13.5, "m", bottom=y + 8)
    f.rect(732, 48, 156, 92, WHITE, DECIDE, r=10, sw=2)
    f.icon("cookie", 768, 94, 42, DECIDE)
    f.para(796, 88, 88, L("Çerez dosyası", "Cookie file"), 14, "b")


def family(f):
    L = f.L
    for x, c, title in [(24, GOOD, L("Sıradan bir akşam", "An ordinary evening")), (468, BAD, L("Bir terslik var", "Something is wrong"))]:
        f.rect(x, 20, 428, 382, WHITE, c, r=12, sw=2)
        f.icon("check_circle" if c == GOOD else "warning", x + 32, 50, 28, c)
        f.t(x + 54, 56, title, 17, "b")

    def node(x, y, w, s, sub, c, ic):
        f.box(x, y, w, 58, s, sub, color=c, icon=ic, size=14.5, bsize=12.5, pad=10)
    node(60, 80, 230, L("Terminal", "Terminal"), L("sen açtın", "you opened it"), SEE, "terminal")
    node(100, 166, 230, L("Kabuk", "Shell"), L("komut satırı", "the command line"), SEE, "code")
    node(140, 252, 230, L("Yedekleme", "Backup"), L("yazdığın komut", "the command you typed"), SEE, "backup")
    for x, y in [(80, 138), (120, 224)]:
        f.arrow((x, y), (x, y + 57), (x + 18, y + 57), color=GREY)
    f.para(44, 346, 390, L("Kabuk bir terminalin çocuğu. Klavyenin başında bir insan var.", "The shell is a child of a terminal. A person sits at the keyboard."), 14, fill=MUTED, bottom=390)
    node(500, 80, 236, L("Web sunucusu", "Web server"), L("sayfa gösterir", "shows web pages"), GREY, "web_asset")
    node(540, 166, 236, L("Kabuk", "Shell"), L("burada ne işi var?", "what is it doing here?"), BAD, "code")
    node(580, 252, 236, L("Bilinmeyen program", "Unknown program"), L("internetten indi", "came from the internet"), BAD, "bug_report")
    for x, y in [(520, 138), (560, 224)]:
        f.arrow((x, y), (x, y + 57), (x + 18, y + 57), color=BAD)
    f.para(488, 346, 390, L("Aynı kabuk, başka bir anne. Web sunucusu komut satırı açmaz; açtıysa onu biri yönetiyor.", "The same shell, another parent. A web server does not open a command line; if it does, somebody is steering it."), 14, fill=MUTED, bottom=390)


def case_file(f):
    L = f.L
    C = [("search", L("Bütün dosyalarda yetki arıyor", "Searches all files for a way to more power")), ("history", L("Komut geçmişini siliyor", "Deletes the command history")), ("dns", L("Tuhaf adlar soruyor", "Asks for strange network names"))]
    for i, (ic, s) in enumerate(C):
        f.box(24, 34 + i * 92, 280, 74, None, s, color=SEE, icon=ic, bsize=14.5)
        f.arrow((308, 71 + i * 92), (374, 71 + i * 92), (374, 163), (420, 163), color=SEE) if i != 1 else f.arrow((308, 163), (420, 163), color=SEE)
    f.path("M424 70H500L516 90H664V260Q664 268 656 268H432Q424 268 424 260Z", fill="#FCE3B4", stroke=DECIDE, sw=2)
    f.t(544, 128, L("Vaka 42", "Case 42"), 20, "b", anchor="middle")
    f.para(440, 158, 208, L("Aynı program ailesi, aynı dakika. Üçü tek dosyaya konur.", "The same family of programs, the same minute. All three go into one file."), 14, anchor="middle", bottom=250)
    f.arrow((668, 163), (712, 163), color=INK, sw=3)
    f.box(716, 78, 180, 170, L("Artık ciddi", "Now it is serious"), L("Birer birer sadece bildirimdi. Birlikte “kritik” oldular.", "Each alone was only a note. Together they are “critical”."), color=BAD, icon="warning", anchor="middle", size=16, bsize=13.5, isize=32, pad=12)
    f.para(24, 332, 870, L("Tek başına her ipucunun masum bir açıklaması olabilir. Vigil bu yüzden acele etmez, ama ikinci farklı ipucu gelince beklemez.", "Each clue alone can have an innocent reason. So Vigil does not rush; but when a second, different clue arrives, it does not wait."), 14, fill=MUTED, bottom=362)


def five_gates(f):
    L = f.L
    G = [("menu_book", L("Böyle bir eylem var mı?", "Is there such an action?"), L("Yalnız kısa bir listedekiler yapılabilir.", "Only those on a short list can be done.")),
         ("person", L("Hedef bu vakadan mı?", "Is the target part of this case?"), L("Olayla ilgisi olmayana dokunulmaz.", "What has nothing to do with it is left alone.")),
         ("shield", L("Korunanlardan mı?", "Is it protected?"), L("Oturumun, giriş programları, sistemin kalbi, Vigil.", "Your session, login programs, the heart of the system, Vigil.")),
         ("tune" if "tune" in ICONS else "settings", L("Bu kadarına izin var mı?", "Is this much allowed?"), L("Masaüstünde ve sunucuda ayrı bir üst sınır vardır.", "There is an upper limit, for desktops and for servers.")),
         ("speed", L("Çok mu sık oldu?", "Too often lately?"), L("Çok fazlaysa durur ve sana sorar.", "If so it stops and asks you."))]
    f.box(24, 24, 160, 60, L("Öneri", "Proposal"), L("“bunu dondur”", "“freeze this”"), color=DECIDE, size=15, bsize=13)
    f.arrow((104, 86), (104, 118), color=INK)
    for i, (ic, a, b) in enumerate(G):
        x = 24 + i * 176
        f.rect(x, 122, 164, 176, WHITE, DECIDE, r=10, sw=2)
        f.step(x + 22, 144, i + 1, DECIDE)
        f.icon(ic, x + 138, 146, 28, DECIDE)
        y = f.para(x + 12, 184, 142, a, 14.5, "b", lead=1.25)
        f.para(x + 12, y + 4, 142, b, 12.5, fill=MUTED, bottom=292)
        if i < 4:
            f.arrow((x + 165, 210), (x + 175, 210), color=INK, head=7)
    f.arrow((810, 300), (810, 332), color=GOOD, sw=3)
    f.box(606, 336, 290, 56, L("Hepsinden geçti: yapılır", "Passed all: it is done"), L("önce deftere yazılır", "written into the logbook first"), color=GOOD, icon="check_circle")
    f.box(24, 336, 560, 56, L("Birine takıldı: yapılmaz", "Stopped by one: it is not done"), L("sana haber verilir, neden takıldığı deftere yazılır", "you are told, and the logbook says which question stopped it"), color=GREY, icon="notifications")


def before_after(f):
    L = f.L
    for y, c, a, b in [(30, GOOD, L("Önce: kapıda durdurmak", "Before: stopped at the door"), "x"), (200, ACT, L("Sonra: iş üstünde yakalamak", "After: caught in the act"), "y")]:
        f.rect(24, y, 872, 150, WHITE, c, r=12, sw=2)
        f.t(44, y + 30, a, 17, "b")
        f.line(60, y + 84, 860, y + 84, GREY, 2)
    f.t(876, 60, L("sır dosyaları, bilinen kötü dosyalar", "secret files, files known to be bad"), 13.5, "m", MUTED, "end")
    f.t(876, 230, L("geri kalan her davranış", "every other behaviour"), 13.5, "m", MUTED, "end")

    def ev(x, y, ic, s, c, w=150):
        f.circle(x, y, 17, c)
        f.icon(ic, x, y, 22, WHITE)
        f.para(x - w / 2, y + 36, w, s, 13, anchor="middle", bottom=y + 58)
    ev(150, 114, "folder", L("program dosyayı ister", "program asks for the file"), GREY)
    ev(400, 114, "block", L("çekirdek reddeder", "the kernel refuses"), GOOD)
    ev(700, 114, "ac_unit", L("ardından dondurulur; hiçbir şey okuyamadı", "then it is frozen; it has read nothing"), GOOD, 230)
    ev(150, 284, "play_arrow", L("program işe koyulur", "program gets to work"), GREY)
    ev(400, 284, "visibility", L("Vigil deseni tanır", "Vigil knows the pattern"), SEE)
    ev(700, 284, "ac_unit", L("dondurulur; ilk adımı atmış olabilir", "it is frozen; the first step may be done"), ACT, 230)
    f.rect(168, 272, 508, 22, TINT[BAD], r=4)
    f.t(422 + 120, 288, L("bu arada yaptığı yapılmıştır", "what it does here is done"), 12.5, "m", BAD, "middle")
    ev(400, 284, "visibility", "", SEE)


def comic(f):
    L = f.L
    P = [(24, 24), (468, 24), (24, 292), (468, 292)]
    T = [L("Cuma, 21.04. “Bedava oyun” iner ve açılır. Gerçekten de bir oyundur.", "Friday, 9:04 pm. A “free game” is downloaded and opened. It really is a game."),
         L("21.05. Ama arkada tarayıcının çerezlerini açmak ister. Onlarla hesaplarına parolasız girilir.", "9:05 pm. Behind the scenes it wants your browser's cookies. With them, one gets into your accounts without a password."),
         L("Aynı an. Çekirdek sorar: “Sen tarayıcı mısın?” Değil. Dosya açılmaz.", "The same moment. The kernel asks: “Are you the browser?” It is not. The file stays shut."),
         L("Göz açıp kapayana dek. Oyun dondurulur, sana bildirim gelir. Son sözü sen söylersin.", "A blink later. The game is frozen and you get a message. The last word is yours.")]
    for i, ((x, y), s) in enumerate(zip(P, T)):
        f.rect(x, y, 428, 250, WHITE, INK, r=6, sw=2.2)
        f.rect(x + 1, y + 1, 426, 172, ["#FFF7DF", "#E9E4F7", "#DDE6FA", "#E1F2FA"][i], r=5)
        f.step(x + 22, y + 22, i + 1)
        f.para(x + 16, y + 196, 396, s, 14, bottom=y + 242)
    f.rect(170, 60, 180, 112, "#2B2F45", r=8)
    f.rect(180, 70, 160, 84, "#8FD3A8", r=3)
    f.icon("sports_esports", 260, 112, 56, "#1C5B38")
    f.icon("download", 400, 80, 40, SEE)
    f.guy(110, 196, SEE, 1.5, look=3)
    f.guy(600, 196, kind="thief", s=1.8, look=4)
    f.path("M640 128Q690 100 730 122", stroke=BAD, sw=3, dash="6 6")
    f.rect(744, 64, 104, 124, "#B98A56", "#7A5227", r=4)
    f.icon("cookie", 796, 112, 52, "#5E3B19")
    f.t(796, 164, L("çerezler", "cookies"), 14, "b", "#3E2510", "middle")
    f.guy(110, 464, kind="thief", s=1.6, look=3)
    f.guy(250, 464, kind="guard", s=1.9, look=-4)
    f.icon("pan_tool", 186, 396, 44, BAD)
    f.rect(330, 340, 88, 122, "#B98A56", "#7A5227", r=4)
    f.icon("lock", 374, 402, 46, "#3E2510")
    f.guy(570, 464, kind="thief", s=1.6)
    f.ice(526, 330, 88, 136)
    f.rect(660, 330, 220, 106, WHITE, LINE, r=10)
    f.icon("notifications", 684, 354, 24, DECIDE)
    f.t(702, 360, "Vigil", 14, "b")
    f.para(676, 382, 196, L("Bir program tarayıcı çerezlerini okumak istedi. Durduruldu.", "A program wanted to read browser cookies. It was stopped."), 12.5, bottom=432)


def ransom(f):
    L = f.L
    cols, dx, dy = 20, 42, 46
    for i in range(80):
        x, y = 60 + (i % cols) * dx, 52 + (i // cols) * dy
        bad = i < 20
        f.rect(x - 15, y - 19, 30, 38, TINT[BAD] if bad else WHITE, BAD if bad else "#A9B6D0", r=4)
        f.icon("lock" if bad else ("photo" if i % 3 else "description"), x, y, 20, BAD if bad else GREY)
    f.line(40, 76, 878, 76, "#3C9BD0", 3, "8 6")
    f.rect(330, 228, 260, 2, PANEL)
    f.icon("ac_unit", 58, 252, 36, "#2D87BC")
    f.para(86, 246, 360, L("Yaklaşık 20 dosyadan sonra desen belli olur ve program dondurulur.", "After about 20 files the pattern is clear and the program is frozen."), 14.5, "m", bottom=270)
    f.icon("restart_alt", 494, 252, 36, GOOD)
    f.para(522, 246, 370, L("Kaybolanlar için yedek ya da Vigil'in anlık görüntüleri gerekir.", "For the lost ones you need a backup or Vigil's snapshots."), 14.5, "m", bottom=270)


def modes(f):
    L = f.L
    f.box(330, 20, 260, 60, L("Aynı olay", "The same event"), L("bir program çerezleri istiyor", "a program wants the cookies"), color=BAD, icon="warning")
    for x, c, a, st, note in [(24, GREY, L("Gölge mod (kurulduğunda)", "Shadow mode (after installing)"),
                               [("visibility", L("görür", "sees")), ("psychology", L("karar verir", "decides")), ("edit_note", L("deftere yazar: “dondururdum”", "writes: “I would have frozen it”")), ("pan_tool", L("hiçbir şeye dokunmaz", "touches nothing"))],
                               L("Yanlış alarm varsa zararsızca öğrenirsin.", "You learn about false alarms at no cost.")),
                              (468, ACT, L("Uygulama modu (sen açınca)", "Enforce mode (when you say so)"),
                               [("visibility", L("görür", "sees")), ("psychology", L("karar verir", "decides")), ("edit_note", L("deftere yazar", "writes it down")), ("ac_unit", L("reddeder ve dondurur", "refuses and freezes"))],
                               L("Korur, ama yanlış alarm bir programını durdurabilir.", "Protects, but a false alarm can stop a program of yours."))]:
        f.arrow((330 if x == 24 else 590, 50), (x + 214, 50), (x + 214, 98), color=INK)
        f.rect(x, 102, 428, 268, WHITE, c, r=12, sw=2)
        f.t(x + 22, 134, a, 17, "b", fit=390)
        for i, (ic, s) in enumerate(st):
            y = 166 + i * 38
            last = i == 3
            f.icon(ic, x + 38, y, 26, (GREY if x == 24 else ACT) if last else SEE)
            f.t(x + 62, y + 5, s, 15, "b" if last else "r", fit=350)
            if last and x == 24:
                f.line(x + 25, y + 12, x + 51, y - 12, BAD, 3)
        f.para(x + 22, 330, 388, note, 13.5, fill=MUTED, bottom=360)


def chain(f):
    L = f.L
    R = [("41", L("21.05 oyun çerezleri istedi", "9:05 pm game wanted cookies"), "7c1e", "9a42"), ("42", L("21.05 oyun donduruldu", "9:05 pm game was frozen"), "9a42", "c310"), ("43", L("21.20 geri alındı", "9:20 pm undone"), "c310", "04bd"), ("44", L("22.10 yeni bir port açıldı", "10:10 pm a new port opened"), "04bd", "e7f5")]
    for i, (k, s, a, b) in enumerate(R):
        x = 24 + i * 222
        bad = i == 1
        f.rect(x, 24, 196, 166, "#FFFDF3" if not bad else TINT[BAD], "#CDBE93" if not bad else BAD, r=6, sw=2)
        f.t(x + 16, 50, L("Kayıt ", "Record ") + k, 14, "b")
        f.para(x + 16, 74, 168, s, 14, bottom=100)
        f.line(x + 12, 112, x + 184, 112, LINE)
        f.icon("fingerprint", x + 26, 134, 20, GREY)
        f.t(x + 42, 139, L("öncekinin izi ", "previous ") + a, 12.5, fill=MUTED, fit=150)
        f.icon("fingerprint", x + 26, 166, 20, BAD if bad else DECIDE)
        f.t(x + 42, 171, L("bu sayfanın izi ", "this page ") + (b if not bad else "51f8"), 12.5, "m", BAD if bad else INK, fit=152)
        if i < 3:
            f.arrow((x + 197, 107), (x + 221, 107), color=BAD if bad else DECIDE, sw=3, head=9)
    f.icon("link_off", 460, 212, 28, BAD)
    f.para(150, 250, 620, L("Biri 42. sayfayı değiştirirse parmak izi de değişir ve 43. sayfada yazan ize uymaz. Zincirin nerede koptuğu görünür.",
                            "If somebody changes page 42, its fingerprint changes too and no longer matches the one on page 43. The place where the chain breaks shows."), 14, anchor="middle", bottom=290)


def rule_anatomy(f):
    L = f.L
    f.rect(24, 24, 470, 296, "#1C2747", r=10)
    rows = [("[[rule]]", "#9FB4E8"), ('id = "server_spawns_shell"', WHITE), (L('title_tr = "Bir sunucu süreci kabuk başlattı"', 'title = "A server process started a shell"'), WHITE), ('on = "exec"', WHITE), ('severity = "critical"', WHITE), ("when = 'shell and", WHITE), ("        ancestors(3).exe ~ @tier1_servers'", WHITE), ('respond = ["freeze", "kill"]', WHITE)]
    ys = []
    for i, (s, c) in enumerate(rows):
        y = 58 + i * 34
        ys.append(y)
        f.t(44 + (24 if s.startswith("  ") else 0), y, s.strip(), 15, "m", c, fit=440)
    N = [(1, L("kuralın adı", "the rule's name")), (2, L("deftere yazılacak cümle", "the sentence for the logbook")), (3, L("ne zaman bakılsın: bir program başlayınca", "when to look: a program starts")), (4, L("ne kadar ciddi", "how serious it is")),
         (5, L("koşul: başlayan bir kabuksa ve üç kuşak içindeki atalarından biri sunucuysa", "the condition: it is a shell, and one of its ancestors, three generations up, is a server")), (7, L("yanıt: önce dondur, sonra kapat", "the answer: freeze it, then end it"))]
    for i, s in N:
        y = ys[i] - 5
        f.path(f"M500 {y}H536", stroke=DECIDE, sw=2)
        f.circle(500, y, 4, DECIDE)
        f.para(546, y + 5, 350, s, 14.5, "m", bottom=y + 44)


def limits(f):
    L = f.L
    R = [("public", L("İnternetten, bir sunucu programı üzerinden gelen", "Someone from the internet, through a server program"), GOOD, L("davranışından tanınır; ilk komut o ana dek çalışmıştır", "known by behaviour; by then the first command has run")),
         ("person", L("Senin hesabınla çalışan zararlı program", "Malware running under your account"), GOOD, L("sırlar kapıda reddedilir; gerisi izlenir", "secrets are refused at the door; the rest is watched")),
         ("key", L("Yönetici (root) olmaya çalışan", "Someone trying to become administrator (root)"), DECIDE, L("izinsiz sıçrama görülürse dondurulur; hepsi görülmez", "frozen when the jump is seen; not every one is")),
         ("manage_accounts", L("Zaten yönetici (root) olan", "Someone who is administrator already"), DECIDE, L("Vigil'i açık açık durdurabilir; bu rapor edilir", "can switch Vigil off openly; that is reported")),
         ("memory", L("Çekirdeği ele geçiren", "Someone who controls the kernel"), BAD, L("Vigil yenilir", "Vigil is beaten"))]
    for i, (ic, a, c, b) in enumerate(R):
        y = 22 + i * 66
        f.rect(24, y, 872, 56, WHITE, LINE, r=8)
        f.icon(ic, 54, y + 28, 28, INK)
        f.para(82, y + (33 if len(f.wrap(a, 330, 14.5, "b")) == 1 else 24), 330, a, 14.5, "b", bottom=y + 48)
        f.icon({GOOD: "check_circle", DECIDE: "warning", BAD: "cancel"}[c], 446, y + 28, 30, c)
        f.para(472, y + (33 if len(f.wrap(b, 408, 14.5)) == 1 else 24), 408, b, 14.5, bottom=y + 48)


def undoing(f):
    L = f.L
    R = [("ac_unit", L("Program donduruldu", "Program frozen"), L("çözülür, kaldığı yerden sürer", "thawed, goes on where it stopped"), True), ("folder", L("Dosya karantinada", "File in quarantine"), L("eski yerine konur", "put back in its place"), True), ("door_front", L("Port kapatıldı", "Port shut"), L("yeniden açılır", "opened again"), True), ("skull", L("Program öldürüldü", "Program killed"), L("geri dönüşü yok", "no way back"), False)]
    for i, (ic, a, b, ok) in enumerate(R):
        x = 24 + i * 220
        c = GOOD if ok else BAD
        f.rect(x, 22, 208, 196, WHITE, c, r=12, sw=2)
        f.icon(ic, x + 104, 62, 50, "#2D87BC" if ic == "ac_unit" else BAD if not ok else INK)
        f.t(x + 104, 112, a, 15.5, "b", anchor="middle", fit=196)
        f.icon("undo" if ok else "block", x + 104, 142, 32, c)
        f.para(x + 12, 182, 184, b, 14, "m", c, "middle", bottom=206)


def layers(f):
    L = f.L
    R = [("update", L("Güncellemeler", "Updates"), L("bilinen delikleri kapatır", "close known holes")), ("lock", L("Güçlü parola, iki adımlı giriş", "Good passwords, two-step login"), L("anahtarı korur", "guard the key")), ("shield", L("Güvenlik duvarı, SELinux", "Firewall, SELinux"), L("kapıları ve odaları sınırlar", "limit doors and rooms")), ("visibility", "Vigil", L("içeri gireni fark eder, tutar", "notices who got in, and holds them")), ("backup", L("Yedek", "Backups"), L("her şey biterse geri getirir", "bring things back when all else failed"))]
    for i, (ic, a, b) in enumerate(R):
        x, w = 24 + i * 34, 872 - i * 68
        me = a == "Vigil"
        f.rect(x, 22 + i * 58, w, 50, SEE if me else WHITE, None if me else LINE, r=8)
        f.icon(ic, x + 32, 47 + i * 58, 28, WHITE if me else INK)
        f.t(x + 58, 52 + i * 58, a, 16, "b", WHITE if me else INK)
        f.t(x + w - 20, 52 + i * 58, b, 14, "r", WHITE if me else MUTED, "end")


FIGS = {
    "building": (building, 920, 520), "stages": (stages, 920, 300), "two-ways": (two_ways, 920, 336), "three-parts": (three_parts, 920, 368), "at-the-door": (at_the_door, 920, 370),
    "family": (family, 920, 420), "case-file": (case_file, 920, 372), "five-gates": (five_gates, 920, 412), "before-after": (before_after, 920, 372), "comic": (comic, 920, 564), "ransom": (ransom, 920, 290),
    "modes": (modes, 920, 388), "chain": (chain, 920, 296), "rule-anatomy": (rule_anatomy, 920, 344), "limits": (limits, 920, 362), "undoing": (undoing, 920, 240), "layers": (layers, 920, 326),
}
