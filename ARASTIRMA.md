# Vigil — Araştırma Notları

Tarih: 2026-12-07 · Tasarım belgesi (İngilizce): [DESIGN.md](DESIGN.md)

Bu belge, tasarım kararlarının arkasındaki araştırmayı, değerlendirmeleri ve karşılaştırmaları içerir.

---

## 1. Dürüst değerlendirme

### 1.1 Linux'ta güvenliği ne kadar artırır?

Kesin bir yüzde vermek dürüst olmaz. Ama nerede çok, nerede az işe yaradığı bellidir.

**Çok işe yaradığı yerler**
- **Saldırı sonrası davranış:** Ters kabuk, kalıcılık kurma, SSH anahtarı ve tarayıcı verisi çalma, kripto madenci, fidye yazılımı davranışı. eBPF ile davranış izleme burada güçlüdür.
- **Tedarik zinciri:** Kötü niyetli AUR, npm ve pip paketleri. Linux masaüstünde bugün en gerçekçi tehdit budur.
- **Açık port ve servisler:** Unutulmuş servisler ve yanlışlıkla dışarı açılmış veritabanları sunucuların en sık ele geçirilme yollarından biridir. Port koruması (DESIGN §8) bu yüzden çekirdek özelliktir.
- **Fark edilmeden kalma süresi:** Saldırganın sistemde fark edilmeden kaldığı süre günlerden dakikalara iner. Otomatik müdahale zararı küçültür.

**Az işe yaradığı yerler**
- Güncel, dışarıya servis açmayan ve güvenilmeyen kod çalıştırmayan bir masaüstünde ek kazanç sınırlıdır.
- Güncellemeler, sadece anahtarla SSH, güvenlik duvarı ve en az yetki gibi temel adımlar her tespit aracından daha çok koruma sağlar. Vigil bunların yerini tutmaz. Sertleştirme denetimi ile bunları otomatikleştirmeye yardım eder.

### 1.2 Gerçekten artırır mı?

Evet, ama üç koşulla:

1. **Kendisi saldırı yüzeyidir.** Root yetkili bir ajan hedef olur. Rust, yetki ayrımı, ağ portu açmamak ve imzalı güncellemeler şarttır.
2. **Kendisi kesinti kaynağı olabilir.** Tam yetkili bir ajanın yanlış kararı saldırgandan çok zarar verebilir. Temmuz 2024 CrowdStrike olayı, ayrıcalıklı bir güvenlik ajanının dünya çapında sistemleri çökertebildiğini gösterdi. Geri alma, korunan varlıklar ve ayarlanabilir yetki bu yüzden hayatidir.
3. **Model kalitesi veriye bağlıdır.** Başta etiketli veri yok. İlk dönemde korumanın çoğunu kurallar ve eBPF sağlar. Kendi modellerimizin katkısı veri biriktikçe artar.

### 1.3 Orta ölçekli sunucularda kullanmaya veya taban almaya değer mi?

Bitmiş haliyle değer. Ama bir ekibin güvenmesi için şunlar gerekir:

- Ölçülmüş düşük yanlış alarm oranı ve kararlılık.
- Mevcut izleme sistemlerine çıktı: syslog, OpenTelemetry, Elastic, Wazuh, Grafana.
- Varsayılan olarak sadece tespit veya onaylı mod. Operasyon ekipleri "dosya siler" ifadesinden korkar.
- Filo yönetimi (merkezi mod).
- Bağımsız güvenlik denetimi, tekrarlanabilir derleme ve açık sürüm politikası.

**Gerçekçi kitle:** Ayrı bir güvenlik ekibi olmayan küçük ve orta ekipler, kendi sunucusunu barındıranlar, homelab kullanıcıları, edge cihazlar.

**Taban olarak:** eBPF sensörü, karar logu şeması ve modül sistemi başkalarının üstüne inşa edeceği bir platform olabilir.

### 1.4 Gerekli mi? Açık kaynağa katkısı ne olur?

Boşluk gerçek. Hafif, masaüstü + sunucu, kendi ML'i olan, geri alınabilir otonom müdahale yapan ve modüler bir açık kaynak Linux EDR yok (§4).

Ürün yaygınlaşmasa bile değerli olacak yan çıktılar:

1. **Açık, etiketli Linux davranış veri seti.** Bu alanda veri çok az: BETH birkaç saatlik, DARPA TC eski.
2. **Açık, sıfırdan eğitilmiş güvenlik modelleri.**
3. **Modül standardı ve karar logu şeması.**
4. **Geri alınabilir otonom müdahale motoru.**

**Asıl risk:** Kapsam tek kişi için çok büyük. Bu yüzden yol haritası, her aşaması tek başına işe yarayan bir sırayla kuruldu.

---

## 2. Mimari ne kadar mantıklı?

**Genel karar: Mantıklı.** Modern EDR ürünlerinin (CrowdStrike, SentinelOne, Microsoft Defender for Endpoint) temel yapısıyla uyumlu: çekirdek seviyesinde sensör, hızlı yerel karar, merkezi öğrenme, yerel uyum.

**Güçlü yanlar**

- **Katmanlı karar:** Bilinen kötü davranış çekirdekte durdurulur. Modeller yavaş veya yanlış olsa bile koruma devam eder.
- **Tek hakem (arbiter):** Birçok ajan öneri yapar, sadece deterministik ve test edilmiş tek bileşen karar verir. Çoklu ajan sistemlerinin en büyük riski olan "ajanlar birbirini tetikleyip kontrolden çıkar" sorununu önler.
- **Metin üretmeyen eylem modeli:** Eylem seçen model sadece katalogdan seçer ve sadece vakadaki varlıkları hedefleyebilir. Halüsinasyon yapısal olarak engellenir.
- **LLM'siz çekirdek:** Daha küçük, daha hızlı, daha öngörülebilir. Prompt injection riskinin büyük kısmı ortadan kalkar.
- **Geri alma:** Ticari ürünlerde bile nadir bulunan bir özellik.

**Dikkat edilmesi gereken yanlar**

- **"Hepsi birden" karmaşıklığı.** Dört metafor birbiriyle çelişmiyor, çünkü her biri farklı bir soruya cevap veriyor (DESIGN §5.1). Ama uygulamada sınırlar net tutulmalı. Yoksa sistem anlaşılmaz hale gelir.
- **Tam yetki.** Teknik olarak savunulabilir, çünkü geri alma var. Ama silinen bir dosyanın geri gelmesi undo deposunun sağlıklı olmasına bağlı. Depo dolarsa yıkıcı eylemler onaya düşmeli (tasarımda var).
- **P2P paylaşım.** Ele geçirilmiş bir eş zehirli "antikor" gönderebilir. İmza, gölge mod ve hız sınırı şart (tasarımda var).
- **Kendi modellerimiz.** Mimari doğru, ama değeri tamamen veri fabrikasının kalitesine bağlı.

---

## 3. Windows Defender ile karşılaştırma

"Windows Defender" burada Windows'ta yerleşik gelen Microsoft Defender Antivirus ve ilgili korumalar anlamında kullanılıyor (Defender Antivirus, Firewall, SmartScreen, Controlled Folder Access, Tamper Protection). Kurumsal ürün Defender for Endpoint ayrıca anılıyor.

### 3.1 Yakın olabileceğimiz noktalar

| Windows Defender özelliği | Vigil karşılığı |
|---|---|
| Gerçek zamanlı koruma (çalıştırmadan önce tarama) | Çalıştırma öncesi tarama: BPF LSM (bilinen kötü) + fanotify (bilinmeyen) + imza + dosya modeli. Kütüphaneler `mmap_file` ile, yorumlayıcıya verilen betik dosyaları argümandan yakalanır. Pipe, `-c` veya `memfd` ile gelen kod dosya olarak taranamaz; komut modeli ve davranış izleme karşılar |
| Davranış izleme | eBPF sensörü + olay modeli |
| Controlled Folder Access (fidye yazılımı koruması) | `ransomware` modülü: toplu değişiklik tespiti + dondurma. Geri yükleme sadece saldırıdan önce alınmış btrfs/ZFS/LVM thin anlık görüntüleri varsa mümkün; ext4'te sadece dondurup zararı sınırlar |
| Tamper Protection | BPF LSM ile kendi dosyalarına yazma engeli, `task_kill` ile sinyal engeli, `bpf` hook'u ile eBPF programlarının sökülmesine engel, watchdog, kalp atışı. Çekirdek modülü yükleyebilen saldırgan bunları aşabilir |
| Windows Firewall | Kendi nftables tablosu + port koruması |
| AMSI (betik tarama) | Komut modeli (M2). Bash'te AMSI benzeri bir arayüz yok; bunun yerine exec ve betik içerikleri yakalanır |
| Karantina | Karantina deposu |
| Zamanlanmış tarama | Zamanlanmış tarama |

### 3.2 Daha iyi olabileceğimiz noktalar

| Alan | Neden |
|---|---|
| **Açıklanabilirlik** | Her karar: sinyaller, skorlar, kural ve model sürümleriyle yapılandırılmış logda. Defender çoğu zaman sadece tehdit adını gösterir |
| **Genel geri alma** | Sadece karantinadan geri yükleme değil; kapatılan port, durdurulan servis, kilitlenen kullanıcı ve silinen dosya dahil her durum değişikliği kurtarılabilir. Öldürülen bir süreç geri getirilemez; kanıtı saklanır |
| **Port ve açıklık yönetimi** | Dinleyen her portun sahibi, paket kökeni, erişilebilirliği ve otomatik kapatılması. Defender Firewall kural yönetir ama "gereksiz açık portları bul ve kapat" yapmaz |
| **Modülerlik** | Yeni yetenek, eylem ve öğrenilmiş model ağırlıkları takılıp çıkarılabilir |
| **Kullanıcı profilleri** | Evde, uzakta, tatil gibi profillere göre farklı yetki seviyeleri |
| **Kendini iyileştirme** | Yapılandırma kayması, kalıcılık ve değiştirilmiş sistem dosyalarının otomatik onarımı |
| **Gizlilik ve çevrimdışı çalışma** | Bulut zorunlu değil, veri bağışı varsayılan kapalı |
| **Kaynak kullanımı** | Sert 1 GB sınırı, cgroup ile zorlanır. Defender'ın tarama süreci yüksek CPU kullanımıyla bilinir |
| **Açık kaynak** | Kod, kurallar ve modeller denetlenebilir |
| **Sunucu otomasyonu** | Sertleştirme denetimi ve tek adımda düzeltme |

### 3.3 Geride kalacağımız noktalar (dürüst)

| Alan | Neden |
|---|---|
| **Tehdit istihbaratı ölçeği** | Microsoft milyarlarca cihazdan telemetri toplar. Bu ölçek açık kaynakla yakalanamaz |
| **Bulut koruması** | Bilinmeyen dosyaları saniyeler içinde bulutta analiz eder (bulut korumalı koruma, sandbox patlatma) |
| **İmza veritabanı** | Yılların birikimi |
| **İşletim sistemi entegrasyonu** | Microsoft işletim sistemini de yazıyor (ELAM, çekirdek seviyesinde özel arayüzler) |
| **Yanlış alarm ayarı** | Yıllarca ve milyonlarca cihazda ayarlanmış |
| **Kurumsal yönetim ve destek** | Merkezi konsol, profesyonel destek, uyumluluk raporları |

**Not:** Microsoft'un Linux için de ticari bir ürünü var (Defender for Endpoint on Linux). Vigil'in farkı yerel öğrenme, geri alma ve modülerlik olur (lisans 2026-12-18'den beri tescilli; eBPF programları GPL-2.0).

---

## 4. Mevcut açık kaynak araçlar

| Araç | Ne yapar | Eksik yanı | Vigil'deki rolü |
|---|---|---|---|
| **Falco** | eBPF ile çalışma zamanı tespiti | Kendisi müdahale etmez, uyarır | Kural fikirleri için ilham |
| **Tetragon** | eBPF ile çekirdekte engelleme | Kubernetes odaklı | Engelleme mimarisi için örnek |
| **Tracee** | eBPF izleme ve imzalar | Müdahale sınırlı | İmzalar için referans |
| **CrowdSec** | Log tabanlı engelleme, topluluk listeleri | Süreç davranışı yok | `intel` modülü için kaynak |
| **Wazuh** | SIEM / XDR | Ağır | Çıktı entegrasyonu hedefi |
| **OpenSnitch** | Uygulama bazlı güvenlik duvarı | Sadece ağ | Masaüstü deneyimi için fikir |
| **fail2ban** | Log tabanlı IP engelleme | Basit | Yerini alır |
| **ClamAV** | İmza tarama | Linux tehditlerinde zayıf, RAM'i yüksek | Gerekirse imza kaynağı |
| **Lynis** | Sertleştirme denetimi | Müdahale yok | `hardening` modülü için referans |
| **USBGuard** | USB politikası | Tek alan | `usb` modülü için referans |
| **AIDE** | Dosya bütünlüğü | Sadece tespit | Yerini alır |

---

## 5. Port koruması araştırması

### 5.1 Neden önemli?

- İnternete açık veritabanları (Redis, MongoDB, Elasticsearch) yıllardır toplu ele geçirmelerin ve fidye saldırılarının hedefi.
- Geliştirme sırasında açılıp unutulan servisler (debug sunucuları, yönetim panelleri) yaygın bir giriş yolu.
- Bind shell türü arka kapılar yeni bir port açarak dinler.

### 5.2 Sık atlanan noktalar

| Sorun | Açıklama | Tasarımdaki çözüm |
|---|---|---|
| **IPv6 açıklığı** | IPv4 güvenlik duvarıyla korunan servis `::` üzerinden IPv6'da açık kalabilir | Her kural iki adres ailesine de uygulanır |
| **Docker port yayınlama** | Docker'ın yayınladığı portlar NAT/forward zincirlerinden geçer ve `ufw` gibi araçların giriş (input) kurallarını atlayabilir | Forward/NAT yolu ve konteyner port eşlemeleri ayrıca denetlenir |
| **systemd socket activation** | Port, servis çalışmıyorken bile systemd tarafından dinlenir | Port sahibi olarak `.socket` birimi de kaydedilir |
| **`0.0.0.0` varsayılanı** | Birçok servis varsayılan olarak tüm arayüzlerde dinler | "Sadece localhost'a bağla" önerisi + yapılandırma yaması |
| **Mevcut güvenlik duvarı ile çakışma** | `ufw`/`firewalld` kurallarını bozmak | Vigil kendi ayrı nftables tablosunu kullanır |
| **Port açmayan arka kapılar** | BPFDoor gibi zararlılar raw/packet soket ve BPF filtresiyle port açmadan "sihirli" paket bekler; port tablosu onları görmez | `AF_PACKET`/`SOCK_RAW` soket açılması ve soket filtresi eklenmesi izlenir (DESIGN §8.7) |

### 5.3 Çekirdek mekanizmaları

- **Envanter:** `sock_diag` (netlink) ile ilk döküm, ardından eBPF ile `bind`/`listen` olayları.
- **Engelleme:** nftables (kendi tablomuz, netlink üzerinden).
- **Yeni dinlemeyi önleme:** BPF LSM `socket_bind` / `socket_listen` hook'ları. `bpf` LSM'in açık olması gerekir.

---

## 6. Linux tehdit ortamı (özet)

| Tehdit | Örnek | Tespit sinyali |
|---|---|---|
| Tedarik zinciri | Kötü niyetli AUR/npm/pip paketi, editör eklentisi | Kurulum sırasında beklenmeyen ağ bağlantısı, `~/.ssh` okuma, kalıcılık |
| Bilgi hırsızı | Tarayıcı verisi, SSH anahtarı çalma | Tarayıcı dışı sürecin tarayıcı profiline erişimi |
| Ters kabuk | `bash -i >& /dev/tcp/...` | Kabuğun girdi/çıktısının soket olması |
| Kripto madenci | Gizli `xmrig` | Uzun süreli yüksek CPU + madencilik havuzu bağlantısı |
| Fidye yazılımı | Toplu şifreleme | Kısa sürede çok sayıda yeniden adlandırma/yazma, entropi artışı |
| Kalıcılık | systemd birimi, cron, `.bashrc`, `ld.so.preload` | Bu yollara yazma |
| Yetki yükseltme | SUID kötüye kullanımı, çekirdek açığı | Beklenmeyen UID 0 geçişi |
| Kaba kuvvet | SSH, web giriş formları | Kimlik doğrulama hataları |
| Web açıkları | RCE, SQLi | Web sunucusu sürecinin kabuk başlatması |
| Rootkit | LKM, eBPF rootkit | Modül yükleme, `bpf()` çağrıları |

---

## 7. Kendi modellerimiz: veri ve hesap

### 7.1 Açık veri setleri

| Veri seti | İçerik | Not |
|---|---|---|
| **BETH** (Highnam vd., 2021) | 23 bal küpünden eBPF ile toplanmış ~8 milyon süreç ve DNS olayı | Bizim sensörümüze en yakın format; birkaç saatlik veri |
| **DARPA Transparent Computing** (E3, E5) | THEIA ve TRACE Linux makinelerinde sistem çağrısı seviyesinde köken verisi, APT senaryoları | Çok büyük (TRACE E5 ~710 GB); eski Ubuntu sürümleri |
| **ADFA-LD** | Linux sistem çağrısı dizileri | Eski ama klasik referans |

### 7.2 cgroup ile otomatik etiketleme

Laboratuvarda her senaryo kendi cgroup'u içinde başlatılır. Bir saldırının tüm alt süreçleri aynı cgroup'u miras alır. Sensör her olaya cgroup kimliğini eklediği için her olayın etiketi kendiliğinden ve kesin olarak bilinir. İstisna: başka süreçlere enjeksiyon (ptrace) bu sınırı aşar; bu teknikler ek etiketleme ister.

### 7.3 Hesap gücü tahmini

Formül: eğitim hesabı ≈ 6 × parametre × token (FLOP). %40 verim varsayıldı. Tek bir başarılı eğitim içindir; deneme-yanılmayla 5–10 kat artabilir.

| Model | Parametre | Token | Bu dizüstü (CPU) | RTX 4090 sınıfı | H100 sınıfı |
|---|---|---|---|---|---|
| M3 v0 (ağaç) | — | — | dakikalar | — | — |
| M2 Komut | 3 M | 1 milyar | ~1 gün | dakikalar | dakikalar |
| M1 Olay | 25 M | 5 milyar | pratik değil | ~3–4 saat | <1 saat |

**Sonuç:** Hesap gücü engel değil. Asıl iş veri.

**Sıradan bir geliştirici makinesi** (ayrı ekran kartı yok): veri hattı, küçük modeller, deneyler ve tüm çıkarım burada yapılabilir. Büyük eğitimler için saatlik GPU kiralanır.

### 7.4 Bash kod üretimi neden çıkarıldı? (2026-12-07)

- Tüm savunma eylemleri zaten Rust'ta tiplenmiş eylemler olarak var; bash ile yapmak daha yavaş ve daha riskli.
- Kendi ürettiği kodu çalıştırmak bir savunucunun yapabileceği en riskli şey; geri alma adımı güvenilir şekilde bilinemez.
- Bash modeli ayrı külliyat, lisans kontrolü ve 6–8 haftalık iş demek; korumaya katkısı yok.
- Bash'i **anlama ve tespit** çekirdekte kalıyor (komut modeli M2). Kod üretimi ileride ayrı bir modül olarak eklenebilir.

---

## 8. Donanım

Geliştirme sıradan bir masaüstünde yapılıyor: BPF LSM ve BTF açık yeni bir
çekirdek, KVM, ayrı ekran kartı yok. Test VM'leri için yeterli, büyük model
eğitimi için değil.

---

## 9. Tasarım güvenlik incelemesi (2026-12-07)

Kod yazılmadan önce tasarım üç turda incelendi. Üçüncü tur, tasarıma bir saldırgan gözüyle bakarak "bu sistemi nasıl atlatır veya kendisine karşı kullanırım?" sorusunu sordu. Bulunan 21 açığın hepsi DESIGN.md v5'e işlendi.

### 9.1 Kritik bulgular

| # | Açık | Düzeltme (DESIGN bölümü) |
|---|---|---|
| 1 | Kullanıcı olarak çalışan zararlı yerel API'den `panic-off`, `undo`, istisna ekleme çağırabilir; `SO_PEERCRED` sadece kullanıcıyı söyler | Korumayı azaltan her işlem için güçlü yeniden kimlik doğrulama (polkit + parola/TOTP/FIDO2); bildirim butonları onay vermez (§17.1). 2026-12-17: masaüstü uygulaması (`vigil-gui`) her değişiklikte `pkexec` ile yönetici parolası istiyor; kullanıcı soketi salt okunur |
| 2 | Telefon onay kanalı (ntfy, Telegram) taklit edilebilir | Varsayılan sadece bildirim; onay cihaz anahtarıyla imzalı challenge-response (§17.1) |
| 3 | Tarayıcı kasıtlı yavaşlatılıp "zaman aşımında izin ver" istismar edilir | Zaman aşımıyla başlayan süreç `unverified`: karar gelene kadar ağ ve yeni exec yasak; tarama sınırları; zaman aşımı patlaması alarmı (§7.3) |
| 4 | `SIGSTOP` aynı kullanıcının `SIGCONT`'u ile kaldırılabilir, alt süreçler çalışmaya devam eder | Karantina cgroup'u + `cgroup.freeze`; öldürme `cgroup.kill` (§12.1) |
| 5 | PID yeniden kullanımı ve konteyner PID'leri yüzünden yanlış süreç vurulabilir | `pidfd_open` + `pidfd_send_signal`; host namespace'inde (PID, başlangıç zamanı) kimliği (§5.5) |
| 6 | Sistem çağrısı argümanlarında TOCTOU ("Phantom attack", DEF CON 29) | Kararlar LSM hook'larındaki kernel kopyası veriyle (§7.1) |
| 7 | `comm` / `argv[0]` taklidi | Kimlik çalıştırılabilir dosyadan (inode/hash, paket), isimden değil (§7.1, §10.1) |
| 8 | Korunan varlığa enjekte olan saldırgan dokunulmazlık kazanır | Koruma bütünlüğe bağlı: bütünlük bozulursa "onay gerekli"ye düşer; yönetici IP'leri sadece ağ engelinden muaf (§12.4) |
| 9 | Log enjeksiyonu ile yöneticinin IP'si engellettirilir | Engel için IP soketten alınır, logdan değil; journald yapılandırılmış alanları (§7.4) |
| 10 | Sahte girdiyle (`uinput`) profil gevşek tutulur | Otomatik geçiş sadece daha sıkıya; gevşetme kimlik doğrulama ister (§12.5) |

### 9.2 Yüksek önemli bulgular

| # | Açık | Düzeltme |
|---|---|---|
| 11 | Disk doldurularak otomatik müdahale kapatılır | Önceden ayrılmış alan; dondurma/engelleme undo gerektirmez, otomatik kalır (§6.4, §12.2) |
| 12 | Olay seliyle kritik olay kaybettirilir | Ayrı kritik ring buffer, çekirdekte hız sınırı, gecikme alarmı; yük atma alarmı (§6.2, §7.1) |
| 13 | Güncelleme anahtarı çalınırsa tüm kullanıcılar etkilenir | TUF modeli: çevrimdışı kök, eşik imza, rollback/freeze koruması (§15.3) |
| 14 | Zehirli istihbarat beslemesi toplu engelleme yaptırır | Besleme güven puanı, sadece `contain` + TTL, korunan/CDN aralıkları engellenmez (§15.3) |
| 15 | P2P güvenilir grupta tek makine hepsini zehirler | Korunan varlık hedeflenemez; ağ engellerinde k-of-n çoğunluk (§16) |
| 16 | Dosya adındaki ANSI kaçış dizileri TUI'yi sahteler; LLM paketi yanıltıcı tavsiye taşıyabilir | Çıktı temizleme; LLM paketinde uyarı başlığı (§18, §11.3) |
| 17 | Yavaş kayma ile temel çizgi zehirlenir | Isınma sonu dondurulmuş referansla karşılaştırma; hassas özellikler otomatik öğrenilmez (§15.2) |
| 18 | Geri yükleme zararlıyı geri getirir; undo deposunda hassas veri | Kimlik doğrulamalı ve yeniden taranan geri yükleme; şifreli depo (§12.2) |
| 19 | Kendini iyileştirme zehirli paket kurar | Paket yöneticisinin imza doğrulaması şart (§13) |
| 20 | Rootkit'in eBPF programları Vigil'in gördüğünü sahteler | eBPF yükleme izlenir; sıkı profilde izin listesi dışı yükleme yasak (§18) |
| 21 | Açılışta Vigil'den önce çalışan kalıcılık; IPv6 adres değiştirme | Erken başlatma; IPv6 engelleri `/64` önek seviyesinde (§18, §12.1) |

### 9.3 Sonraki inceleme önerisi

Faz 1A sonunda (ilk otomatik müdahale sürümü; 2026-12-07 yol haritası değişikliğiyle Faz 2'den öne alındı) aynı inceleme bu kez çalışan kod üzerinde tekrarlanmalı. Mümkünse dışarıdan biri tarafından da yapılmalı.

---

### 9.4 Faz 2 ilerlemesi (2026-12-10)

Tasarım incelemesindeki bazı açıklar kodda kapandı:

- **Kendini koruma:** BPF LSM `task_kill` ve `ptrace_access_check` kancaları, Vigil servislerine systemd (PID 1) dışından gelen sinyalleri ve ptrace bağlanmalarını reddediyor. `kill -9 vigil-sensor` artık işe yaramıyor; `systemctl stop` ve `vigil.disable=1` çalışmaya devam ediyor. `bpf` sistem çağrısı koruması sonradan eklendi (aşağıda "BPF nesnelerini koruma").
- **Kurulumda sızma değerlendirmesi:** `vigil assess`, kurulumdan önce kalmış izleri (ld.so.preload, fazladan UID 0, geçici dizinden çalışan süreçler, kod indiren cron/systemd/kabuk dosyaları, /tmp'deki setuid dosyalar) yalnızca raporluyor.
- **Adres engelleri:** `block_remote` artık süreli (varsayılan 60 dakika, aynı açılışta `CLOCK_BOOTTIME`) ve DNS sunucularını, ağ geçitlerini, SSH yönetim oturumunu, makinenin kendi adreslerini ve sahibin listesini asla engellemiyor. Bu yüzden sunucu profilinde iki hazır kuralda açıldı.
- **Açılış zinciri bütünlüğü:** sensör çekirdek, initramfs, önyükleyici ayarları, çekirdek komut satırı ve açılış servislerinin özetini çıkarıyor; onaylanan temelden her yeni fark bir kez alarm üretiyor (`vigil boot`, `sudo vigil boot accept`). Vigil'in hiç çalışmadığı bir açılışı yakalamak için hâlâ makine dışı nabız gerekiyor.
- **BPF nesnelerini koruma:** root bile Vigil'in haritalarını yazma izniyle ya da bağlantılarını açamıyor (`bpftool map delete` ile engel silinemiyor).
- **Giriş koruması (faz 3H):** `vigil-logins.service` sshd, sudo ve su günlük satırlarını izliyor. 10 dakikada 10 (ya da günde 40) yanlış parola deneyen adres 1, sonra 6, sonra 24 saat dışarıda tutuluyor. Yerel ağ, oturumu açık kullanıcıların adresi ve son 30 günde giriş yapılmış adresler yalnızca uyarı üretiyor. Çok sayıda yanlış paroladan sonraki giriş ve yeni ağdan giriş alarm veriyor.
- **YARA (faz 3G):** YARA-X statik derlemeye girmediği için kural dili `crates/vigil-yara` içinde Rust ile yazıldı; `pe` modülü gerektiren kurallar atlanıyor.
- **Gelen dosyalar (faz 3I):** İndirilenler, geçici dizinler ve web kökleri inotify ile izleniyor; yazılan program, betik ve arşivler yarım saniye sonra taranıyor. SHA-256 değeri listede olan dosya hiç çalıştırılamadan engelleniyor, diğer eşleşmeler yalnızca alarm veriyor.
- **Geri alma (faz 3J):** başlangıç ve giriş dosyalarının eski sürümleri saklanıyor. `vigil changes` değişiklikleri gösteriyor, `sudo vigil restore N` geri alıyor. Vigil kendiliğinden hiçbir şeyi geri almıyor.
- **Web shell tespiti (faz 3K):** web köklerine gelen PHP ve JSP sayfalarında istekten gelen verinin kod ya da komut çalıştıran işleve gidip gitmediği izleniyor; paketlenmiş kod açılıyor. Yalnızca bildiriyor. Ölçüm: 22 projenin 64.600 temiz dosyasında 4 eşleşme, herkese açık örneklerin %68'i (PHP) ve %87'si (JSP) bulunuyor.
- **Makine dışına uyarı (faz 3L):** `/etc/vigil/alerts.toml` içine yazılan yerlere (ntfy, Slack, Discord, Telegram, webhook, e-posta) karar ve alarm gönderiliyor. Hedef yazılmadıkça hiçbir şey gönderilmiyor. Ağ kesilirse uyarılar bekliyor; Vigil susarsa bu da bildiriliyor. Tek yönlü: yanıtla onay verilemiyor.
- **DNS tüneli (faz 3M):** alan adı başına bir saatte sorgu adlarında taşınan veri sayılıyor; 1000 karakteri geçince bildiriliyor. `io_uring` ile yapılan dosya açma, bağlantı ve DNS sorgularının görüldüğü VM'de sınandı.
- **Yeni klavyeler (faz 3N):** klavye gibi davranan USB aygıtlarına (BadUSB) karşı, daha önce görülmeyen klavye bildiriliyor; istenirse (`new_keyboard = "hold"`) sahibi izin verene kadar kapatılıyor. Yazılanlar okunmuyor.
- **Gizlenenler ve değiştirilmiş programlar (faz 3O):** listede görünmeyen süreç ve çekirdek modülü, `/proc/<pid>` üstüne bağlama ve listeleme işlevlerine takılan kancalar aranıyor. Sistem programları paket yöneticisinin kayıtlarıyla (pacman, dpkg, rpm) karşılaştırılıyor. Gerçek bir rootkit ile denenmedi.
- **Servislerin olağan davranışı (faz 3P):** her sistem servisinin çalıştırdığı programlar ve bağlandığı yer türleri (internet/yerel ağ, protokol, port) öğreniliyor. Yedi gün yeni bir şey yapmayan servisin ilk yeniliği bir kez bildiriliyor (`vigil habits`). Sürekli değişen servisler hiç bildirilmiyor. Gerçek kullanımda ne sıklıkla konuşacağı henüz ölçülmedi.
- **Ağ listesi ve program bazında ağ kesme (faz 3Q):** `vigil net` ve masaüstü uygulamasının Ağ sayfası hangi programın nereye bağlandığını gösteriyor (yalnızca bellekte). Sahibi bir programın ağını kesebiliyor; engel çekirdekte (`socket_connect`, `socket_sendmsg`) ve programın başlattığı her şeyi kapsıyor. Kural bunu hiçbir zaman kendiliğinden yapmıyor.
- **Paketle gelen betikler (faz 3R):** npm, pip, cargo, AUR gibi kurulumlar sırasında paketin betiği anahtar, jeton veya parola okursa ya da oturum açma iznini değiştirirse bütün kurulum donduruluyor. Ayrıca sırrı `cat` gibi hemen biten bir program okuduğunda onu başlatan betik de donduruluyor; betikten daha önce başlamış programlara dokunulmuyor.
- **Dinleyen ve izleyen programlar (faz 3S):** Klavyeyi okuyan (tuş kaydedici) veya kamerayı açan bilinmeyen programlar bildiriliyor, hiçbir zaman dondurulmuyor: tanınmayan bir tuş değiştirici dondurulursa klavye de gider. `vigil audit` artık `input` grubundaki kullanıcıları gösteriyor.
- **Ağdan gelip hemen çalışan betikler (faz 3T):** `curl … | bash`, `bash -c "$(curl …)"`, `… | base64 -d | sh` gibi, sayfaların terminale yapıştırttığı satırlar (ClickFix) işaretleniyor. Çalışmaları serbest; anahtar veya parola okurlarsa betiğin tamamı donduruluyor.
- **`connect()` olmadan bağlanmak (faz 3U):** `MSG_FASTOPEN` ile gönderilen ilk veri ve SMC soketleri (çekirdek bunları kendi içinde TCP'ye çevirir) bağlantı olaylarının ve port engelinin dışında kalıyordu; artık TCP gibi görülüyor ve engellenebiliyor.
- **Vigil'i cgroup üzerinden dondurmak (faz 3V):** `vigil.slice` altındaki denetim dosyalarına yalnızca systemd ve Vigil yazabiliyor; `prlimit`, `chrt`, `renice`, `ionice` reddediliyor. Başka cgroup'a taşıyıp dondurmak engellenemiyor ama bildiriliyor ve systemd'nin watchdog'u servisi yeniden başlatıyor.
- **Bilinen teknikleri deneyerek bulunan açıklar (faz 3W):** `tests/vm/redteam.sh` yaklaşık 115 ATT&CK tekniğinin zararsız biçimini tek kullanımlık VM'de çalıştırıp hangi kuralın konuştuğunu yazıyor. Kapatılanlar: komutlarını ağ bağlantısından alan kabuk (nasıl kurulduğuna bakılmadan), 1 ms'de biten servisler, parola özetlerini okuma, hesap listesine elle yazma, sistem programlarını değiştirme, sahte `sudo`, sertifika ve `/etc/hosts` değişikliği, setuid veya capability kazanan dosyalar, yerel ağı tarama, servisin zamanlanmış görev kurması, bulut anahtarı istemesi.
- **Takılan bellekler (faz 3AA):** USB bellek, hafıza kartı ve açılan disk görüntüleri (`.iso`) bağlandığı anda taranıyor (`/proc/self/mountinfo` izlenerek). En çok bir dakika sürüyor: dosya okunurken bellek çıkarılamaz. Yalnızca bildiriliyor.
- **İlk çalışmadan önce (faz 3AB):** listedeki (SHA-256) bir program bir kez bile başlamıyor: `vigil-execgate` her başlatmayı fanotify ile bekletip dosyayı listeyle karşılaştırıyor. En çok 0,2 saniye bekletir, temiz dosyayı çekirdek hatırlar. İsteğe bağlı (`install.sh --scan-before-start`). Kapı donarsa systemd de donar; bu yüzden kendi bekçi süreci var ve 4 saniyede kapıyı kapatır. Desen ve YARA kuralları burada kullanılmıyor.
- **Geçici dizinden kütüphane (faz 3Z):** PHP'de `disable_functions` açıkken bile `LD_PRELOAD=/tmp/x.so` ile `mail()` çağırmak saldırgana komut çalıştırtır; hiçbir exec kuralı bunu görmez. `lsm/mmap_file` artık herkesin yazabildiği bir dizinin altından kod olarak eşlenen dosyayı bildiriyor: sunucu altındaki sistem programı donduruluyor, diğer servislerde bildirim veriliyor. Java, Python, Node gibi kendi kütüphanesini oraya açan çalışma ortamları hariç.
- **TCP üzerinden DNS:** 53 numaralı porta TCP ile giden sorguların adları da okunuyor; DoH ve DoT hâlâ görünmüyor.
- **Diske dosya sistemini atlayarak yazmak (faz 3Y):** kullanımdaki bir diski (bölümleri, LVM ve LUKS dahil) yazmak için açan ve disk aracı olmayan program donduruluyor. Dondurma açılıştan milisaniyeler sonra geldiği için ilk birkaç blok yazılabilir.
- **Sırların baştan reddedilmesi (faz 3AC):** dondurma `open()` çağrısından yaklaşık 10 ms sonra geliyordu; bu arada dosyayı açan alt süreç onu ortak tanıtıcı tablosu, soket ya da pipe ile ebeveynine verebiliyordu (dışarıdan bir inceleyenin sorusu). Uygulama modunda çekirdek artık tarayıcı sırlarını, anahtarlıkları ve cüzdanları kuralın listesinde olmayan programa hiç açmıyor. Program, exec anında kaydedilen dosyasıyla tanınıyor; `/proc/<pid>/exe` her kullanıcı tarafından değiştirilebiliyor (`PR_SET_MM_MAP`).
- **Karar günlüğü özeti:** Dışarı giden uyarılar bir kaydın numarasını ve özetini taşıyor; `vigil decisions verify N:ÖZET` günlüğün baştan yazıldığını gösteriyor.
- **Sertlik denetimi:** `vigil audit` zayıf ayarları, nedenini ve düzeltme komutunu yazıyor; hiçbir şeyi değiştirmiyor.
- **İstisnalar:** bir kural tek bir program için susturulabiliyor. Ev dizinindeki programlar dosya kimliğine sabitleniyor; kabuk ve yorumlayıcılar için istisna reddediliyor. Tasarım incelemesindeki 1. bulgu (kullanıcının istisna eklemesi) açısından: istisnalar yalnızca root'un kullanabildiği yönetici soketinden ekleniyor.

### 9.5 Faz 3 başlangıcı (2026-12-22)

- **Kalıcılık:** başlangıç dosyaları, systemd birimleri, cron, `authorized_keys`, `sudoers` ve `ld.so.preload` değişiklikleri çekirdekte izleniyor; olağan dışı programlar bildiriliyor ya da donduruluyor. Otomatik onarım henüz yok.
- **Fidye yazılımı:** ölçüt entropi değil: bir sürecin okuyup ardından yok ettiği eski dosyalar sayılıyor. 30 saniyede 20 dosya ve en az üç belge türünde süreç donduruluyor. Ondan önce giden dosyalar için btrfs'te isteğe bağlı saatlik anlık görüntü ve üzerine yazmayan geri yükleme var; ext4'te hâlâ yalnızca dondurma.
- **Yetki yükseltme:** her iş parçacığının olması gereken kullanıcı tutuluyor. Root veren bir sistem çağrısı olmadan root olan süreç çekirdek açığı sayılıyor.
- **Rootkit ve bellek:** modül ve BPF yüklemeleri, başka programların belleğine erişim izleniyor.
- **Konteynerden kaçış:** çekirdeğin root olarak başlatacağı programı belirleyen dosyalara (`core_pattern`, `modprobe`, `release_agent`, `uevent_helper`) yazma izleniyor; konteynerden yazan süreç donduruluyor.
- **Vigil kapalıyken:** başlangıç ve oturum açma dosyalarının son hâli saklanıyor; Vigil kapalıyken değişenler açılışta bildiriliyor. Vigil'in kendi ayar ve programları da izleniyor.
- **Onay akışı:** hız sınırına takılan eylemler artık `vigil approve` ile uygulanabiliyor. Tasarım incelemesindeki 8. bulgu da kodda kapandı: yolu nedeniyle korunan bir program saldırgan gibi davranırsa dokunulmaz değil, sahibin onayına düşüyor.

### 9.6 Çekirdek davranışları ve benzer araçlar (2026-12-24)

İngilizce ayrıntılar: [docs/KERNEL_NOTES.md](docs/KERNEL_NOTES.md), [docs/COMPARISON.md](docs/COMPARISON.md).

- **Kayıp fork'ların nedeni:** Linux 7.0'dan beri tracepoint programları yarıda kesilebiliyor. Çekirdeğin "kendi kendini çağırma" sayacı ise CPU başına. Bir süreç program içindeyken CPU'yu kaybederse, o CPU'daki diğer bütün süreçler için program atlanıyor ve hiçbir kayıp sayacı artmıyor. Ölçüm (tek CPU, 1350 kısa program, `preempt=full`): çıkış programı 933-1082 kez atlandı.
- **Çözüm:** LSM programlarında bu sayaç yok. Atlanan fork'u, çocuk sürecin karşılaştığı ilk LSM programı bildiriyor. Bu olmadan 1350'de 9 ve 31 fork kayboluyordu, bununla hiç.
- **Bu bizim bulduğumuz bir hata değil:** Elastic `quark` aynı sorunu yaşayıp kprobe'a geçti; süreç başına sayan çekirdek yaması 2026-12-24'te birleştirilmemişti.
- **Benzer araçlar:** önceden engelleyenler var (Tetragon `Override`, KubeArmor, fapolicyd, SeaBee). Ne çalışabileceği baştan belliyse izin listesi davranış kuralından güçlüdür. Okuduğum resmî sayfaların hiçbirinde müdahaleyi geri alma anlatılmıyor; Vigil'in ayrıldığı yer bu. Araçlar yan yana denenmedi.
- **Ayrıştırıcılar:** düşman elinden çıkan veriyi okuyan altı parça için fuzz hedefleri `fuzz/` altında.

## 10. Kaynaklar

Çekirdek ve benzer araçlar (2026-12-24'te okundu):
- [Linux 7.0 tracing değişiklikleri](https://lkml.iu.edu/2602.1/07313.html) ve [zamanlayıcı değişiklikleri](https://lkml.iu.edu/2602.1/00765.html)
- [bpf: Check recursion per task for preemptible programs](https://github.com/kernel-patches/bpf/pull/15105)
- [elastic/quark #557](https://github.com/elastic/quark/pull/557)
- [Tetragon: Enforcement](https://tetragon.io/docs/concepts/enforcement/), [Falco SSS](https://falco.org/about/faq/), [KubeArmor](https://docs.kubearmor.io/kubearmor), [Tracee güvenlik modeli](https://aquasecurity.github.io/tracee/dev/docs/security-model), [fapolicyd](https://github.com/linux-application-whitelisting/fapolicyd), [SeaBee](https://code.nsa.gov/seabee/capabilities)
- [BPFence (arXiv 2609.13930)](https://arxiv.org/abs/2609.13930)

eBPF çalışma zamanı güvenliği:
- [Tetragon vs Falco runtime security 2026 (Safeguard)](https://safeguard.sh/resources/blog/tetragon-vs-falco-runtime-security-2026)
- [Falco vs Tetragon: Detection vs Enforcement (DEV)](https://dev.to/yash_pritwani_07a77613fd6/falco-vs-tetragon-detection-vs-enforcement-for-container-runtime-security-10kl)
- [Falco vs Tetragon: Runtime Security on Kubernetes in 2026 (PDP Spectra)](https://pdpspectra.com/blog/falco-vs-tetragon-runtime-security)
- [Best eBPF security solutions (ARMO)](https://www.armosec.io/blog/best-ebpf-security-solutions-runtime-protection/)
- [Tracee alternatives 2026 (Better Stack)](https://betterstack.com/community/comparisons/tracee-alternatives/)

Veri setleri:
- [BETH Dataset: Real Cybersecurity Data for Anomaly Detection Research](https://www.bohrium.com/paper-details/beth-dataset-real-cybersecurity-data-for-anomaly-detection-research/1132581620922974209-2000000)
- [BETH (Imperial College Spiral)](https://spiral.imperial.ac.uk/handle/10044/1/90568)
- [BETH (Kaggle yansısı)](https://baselight.app/u/kaggle/dataset/katehighnam_beth_dataset)
- [Unsupervised anomaly detection on cybersecurity data streams: BETH (arXiv 2503.04178)](https://arxiv.org/abs/2503.04178v1)
- [DARPA TC E3 (COMIDDS)](https://fkie-cad.github.io/COMIDDS/content/datasets/darpa_tc3)
- [DARPA TC E5 (COMIDDS)](https://fkie-cad.github.io/COMIDDS/content/datasets/darpa_tc5)
- [PIDSMaker veri seti belgeleri](https://ubc-provenance.github.io/PIDSMaker/datasets/)
- [UNICORN: Runtime Provenance-Based Detector for APTs (arXiv 2001.01525)](https://arxiv.org/pdf/2001.01525)

AI ajan güvenliği:
- [CSA research note: agentic incident response practices (2026-10)](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/10/CSA_research_note_agentic_incident_response_practices_20261027-csa-styled.pdf)
- [AI risk and resilience 2026 (Google Cloud)](https://cloud.google.com/security/resources/ai-risk-and-resilience-2026)
- [What is Agentic AI Security? (Check Point)](https://www.checkpoint.com/cyber-hub/cyber-security/what-is-ai-security/what-is-agentic-ai-security/)

Referanslar:
- Aya (Rust eBPF yükleyicisi; çekirdek programları C + CO-RE, bkz. docs/decisions/0001-ebpf-language.md): https://aya-rs.dev
- Aya FOSDEM 2026 sunumu (Rust henüz BTF relocation üretemiyor): https://fosdem.org/2026/events/attachments/T7LDUJ-aya/slides/267117/aya-2026_dixkcsr.pdf
- Landlock: https://docs.kernel.org/userspace-api/landlock.html
- YARA-X: https://github.com/VirusTotal/yara-x
- Sigma: https://github.com/SigmaHQ/sigma
- MITRE ATT&CK (Linux): https://attack.mitre.org/matrices/enterprise/linux/
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- MITRE Caldera: https://caldera.mitre.org
- Rex Guo, Junyuan Zeng, "Phantom Attack: Evading System Call Monitoring", DEF CON 29 (2021)
- The Update Framework (TUF): https://theupdateframework.io
- Hoffmann vd., 2022, "Training Compute-Optimal Large Language Models" (6·N·D hesap tahmini)

**Not:** Kaynakların bir kısmı blog ve üretici yazısıdır. Bellek ve hesap rakamları tahmindir. Faz 0'da bir masaüstünde ölçülen: sensör (izleme modu) ~4,8 MB RSS. Faz 1A (VM): üç servis toplam ~17 MB RSS; web sunucusundan açılan reverse shell exec'ten 24–33 ms sonra donduruldu ve sonlandırıldı. Faz 1B (VM): gereksiz/tehlikeli açık portlar (ör. ağa açık veritabanı portu) Vigil'in kendi nftables tablosuyla kapatılıyor; yalnızca yeni bağlantılar düşürülüyor, açık bağlantılar kesilmiyor. Faz 1C: kurallar Rust kodundan küçük, yükleme anında denetlenen bir kural diline taşındı; 33 temel kural (boru/FIFO/awk ile reverse shell, çekirdek iş parçacığı kılığı, webshell davranışları, ld.so.preload, geçici dizinde setuid, madenci, konteyner kaçışı vb.). Sıradan exec başına kural maliyeti ~10 µs (release, host). Faz 1F: masaüstündeki asıl tehdit olan kimlik bilgisi hırsızlığına (infostealer) karşı tarayıcı çerezleri/şifreleri, SSH anahtarları, anahtarlıklar, cüzdanlar ve bulut kimlik bilgileri çekirdekte izleniyor; sahibi olmayan program okursa donduruluyor. Masaüstü bildirimi (`vigil notify`) ve sudo gerektirmeyen salt okunur görünüm soketi eklendi. Flatpak/Snap tarayıcı profilleri izlenmiyor (sahte yol riski). Faz 1D: güvenlik olayları (exec, port, ham soket, dosya erişimi) ayrı bir çekirdek halka tamponunda; gürültülü süreçler çekirdekte hız sınırına takılıyor (VM'de 50 000 bağlantı + setsockopt seli altında hiç güvenlik olayı kaybolmadı, reverse shell yine durduruldu, üç servis toplam ~28 MB RSS). Olay kaybı, gecikme ve dolu disk karar günlüğüne alarm olarak yazılıyor; karar günlüğü sıkıştırılıyor ve 500 MB bütçesi var. Faz 1E: her sürecin DNS sorguları ve TLS sunucu adları (SNI) ile JA4 parmak izi görülüyor; tünel servisleri (ngrok, Cloudflare tünelleri), dosya bırakma/Telegram botu gibi veri sızdırma adresleri ve madencilik havuzları için kurallar var. systemd-resolved'ın varlink API'siyle ad çözen programların DNS sorgusu kendilerine değil resolved'a yazılıyor (SNI yine görünüyor). Faz 1G: Vigil başladığında zaten çalışan süreçler de exec kurallarıyla bir kez değerlendiriliyor (yalnızca bildirim). Faz 1H: engellenmiş bir dosya `ld.so /yol` ile ya da kütüphane olarak (`LD_PRELOAD`) da çalıştırılamıyor. Faz 2A (isteğe bağlı): kapsama alınan bir bağlantının uzak adresi Vigil'in nftables tablosunda iki yönde engellenebiliyor (`block_remote`); saldırgan kendi bağlantı hedefini seçebildiği için korunan adres listesi gelene kadar hiçbir hazır kural bunu kullanmıyor. Masaüstü bildirimleri artık aynı kuraldan gelen tekrarları bir dakika içinde tek özet bildirime topluyor. `vigil case <id> --export llm` bir vakayı kullanıcı adı, ev dizini, makine adı, iç IP ve gizli bilgiler maskelenmiş olarak dış bir LLM'e yapıştırılabilir hale getiriyor.
