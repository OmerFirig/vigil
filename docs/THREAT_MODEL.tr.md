# Vigil: mimari ve tehdit modeli

[English](THREAT_MODEL.md) · [README](../README.md) · Durum: 23.12.2026

Tasarımı on dakikada değerlendirmek isteyenler için özet. Vigil deneyseldir:
bağımsız bir uzman denetlemedi, kodun büyük bölümü yapay zekâ kodlama
araçlarıyla yazıldı ve uygulama (enforce) modu yalnızca test VM'lerinde çalıştı.
Yardıma ihtiyaç duyduğum noktalar sondaki sorulardır.

## Amaç

Tek bir Linux makinesinde (masaüstü ya da küçük sunucu) sızmayı fark etmek,
kısa sürede durdurmak, açıklamak ve öldürme dışındaki her müdahaleyi geri
alınabilir tutmak. Vigil ek bir katmandır; güncellemelerin, güvenlik duvarının,
SELinux/AppArmor'un ya da yedeklerin yerini tutmaz.

## Mimari

| Parça | Nasıl çalışır | Görevi |
|---|---|---|
| eBPF programları | çekirdekte | BPF LSM kancaları ve tracepoint'ler. Olay bildirir; engel listesindeki exec, çalıştırılabilir eşleme ve bind'ı reddeder; Vigil'e müdahaleyi reddeder |
| `vigil-sensor` | `vigil` kullanıcısı; `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` | programları yükler, iki halka tamponu (kritik, toplu) okur, izlenen dosya listesini tutar |
| `vigil-core` | `vigil` kullanıcısı; capability yok, ağ yok, seccomp | süreç ağacı, port tablosu, 98 kural, hakem, karar günlüğü |
| `vigil-responder` | root | dondurma ve öldürme (cgroup v2), nftables, dosya karantinası, geri alma kayıtları. Tanımlı eylemleri kabul eder; komut ya da betik kabul etmez |
| `vigil-scan` | 3 capability'li root, ağ yok | hash listeleri, bayt desenleri, YARA alt kümesi; program başladıktan sonra |
| `vigil-execgate` (isteğe bağlı) | 3 capability'li root, ağ yok | fanotify: dosya çalışmadan önce denetlenir; 200 ms içinde cevap yoksa izin verir |

Bir kararın yolu: çekirdek olayı, sensör, core. Kural bulgu üretir, bulgular
vakayı oluşturur, hakem önerilen eylemi denetler (korunan varlıklar, profil
tavanı, hız sınırları, gölge mod), günlük kaydı yazılır, responder uygular.

Parçalar Unix soketleriyle konuşur ve karşı tarafın uid'sini `SO_PEERCRED` ile
denetler. Durum değiştirmek root ister. `vigil-view` grubu yalnızca okur; komut
satırlarındaki gizli bilgiler maskelenir. Hiçbir parça ağdan dinlemez.

## Neye güveniliyor

- çekirdek, BPF doğrulayıcısı, LSM altyapısı ve açılış zinciri
- PID 1 (systemd); Vigil'i her zaman durdurabilir
- Vigil'i kuran, ayarlayan ve durduran root
- çekirdeğin verdiği dosya kimliği: aygıt, inode, generation, btrfs alt birimi

Güven**ilmeyen**: süreç adları, `argv`, özel mount alanında görülen yollar,
kullanıcının açtığı cgroup adları, dosya içerikleri, ağdaki adlar.

## Saldırganlar

| Saldırgan | Vigil bugün ne yapar | Ne kalır |
|---|---|---|
| **Uzaktan, bir servis üzerinden** (web shell, reverse shell, indir-çalıştır) | soy ve davranış kuralları; dondurma, öldürme, dosyayı engelleme, portu ya da uzak adresi kapatma | ilk komut çalışır; sunucu sürecinin içinde kalan ve izlenen hiçbir şeye dokunmayan yük görülmez |
| **Kullanıcı yetkisiyle çalışan zararlı** (infostealer, kötü paket, fidye yazılımı) | tarayıcı, anahtar ve cüzdan dosyalarına ilk erişim, kalıcılık yerleri, belgelerin toplu değiştirilmesi izlenir | tetikleyen okuma çoktan başarılıdır, yalnızca sonrası durdurulur; fidye yazılımı donmadan yaklaşık 20 dosya kaybolur; X11 tuş kaydı görülmez |
| **Root olmak isteyen yerel kullanıcı** | root veren bir sistem çağrısı olmadan root olan süreç dondurulur | sonrasında hiç program başlatmayan açık görülmez |
| **Vigil'e saldıran yerel kullanıcı** | süreç ve kullanıcı başına olay bütçesi, ayrılmış halka tampon, sınırlı kuyruklar, sokette kullanıcı başına sınır | kalabalık CPU'da Linux 7 bazı fork olaylarını atlar (ölçülen en çok yaklaşık %1); başkasına karşı yanlış müdahale tetikletmek hakemle sınırlıdır, imkânsız değildir |
| **Root, çekirdek kodu olmadan** | sinyaller, ptrace, Vigil'in BPF nesnelerine erişim ve cgroup'larına yazma reddedilir | `systemctl stop` bilerek çalışır; Vigil'in dosyalarındaki değişiklik bildirilir, **engellenmez**; `vigil.disable=1` ile yeniden başlatma işe yarar ve ancak Vigil yeniden çalışırsa sonradan bildirilir |
| **Çekirdek denetimi** | olağan dışı yerden modül ve BPF yüklemeleri bildirilir | Vigil yenilir. Kapsam dışı |

## Vigil'in bir parçası ele geçirilirse

- **Core** en düşmanca veriyi işler. Capability'si yoktur ama responder'a emir
  verir. Responder bazı şeyleri kendisi yeniden denetler (karantinaya alınan
  dosyanın yeri, DNS sunucusu ve ağ geçidinin engellenmemesi). Dondurma ve
  öldürmede korunan süreçleri yeniden **denetlemez**; bu denetim yalnızca
  core'daki hakemdedir. Ele geçirilmiş core herhangi bir süreci dondurabilir ya
  da öldürebilir: hizmet engelleme. Oradan root olarak kod çalıştırmaya giden
  bir yol bilmiyorum.
- **Sensör** BPF programı yükleyebilir ve her dosyayı okuyabilir. Root'a eşit
  sayın. Ayrıca `vigil` uid'sini core ile paylaşır; yalnızca uid'ye bakan
  responder onun emirlerini de kabul eder.
- **Responder, tarayıcı ve exec kapısı** root'tur. Tarayıcı ve kapı düşmanca
  dosyaları okur; ayrıştırıcılar boyut ve iş sınırı olan güvenli Rust'tır ama
  fuzzing yapılmadı.

## Hata anında davranış

Vigil hata anında geçişe izin verir (fail-open). Hiçbir BPF nesnesi
sabitlenmez; engeller sensörle birlikte kalkar. Kayıp olay, gecikme ve dolu disk
alarm üretir. Exec kapısının ayrı bir bekçi süreci vardır. Eylem, kaydı diske
yazılana kadar bekler; elektrik kesintisinde diğer kayıtların son saniyesi
kaybolabilir. Hash zinciri, günlüğün içindeki değişikliği gösterir; ama bir hash
dışarı gönderilmediyse root bütün zinciri yeniden yazabilir (`vigil alerts`
mesajlarına bir hash ekler).

## Eldeki kanıt

Debian 12/13, Ubuntu 24.04, Fedora 45 ve Arch'ta, 6.1'den 7.x'e çekirdeklerde
836 host testi ve 86 VM betiği. VM'de program başlatma yaklaşık 30-45 µs uzar;
boştaki servisler toplam bir CPU'nun yaklaşık %1'ini ve 140-160 MiB bellek
kullanır (son düzeltmelerden kısa süre önce ölçüldü). Ölçülmüş yanlış alarm
oranı, gerçek zararlı aileleriyle test ve başka araçlarla karşılaştırma yok.

## İnceleyenlere sorular

1. **Kancalar.** Exec `bprm_committed_creds`'ten bildirilir; engeller
   `bprm_check_security`, `mmap_file` ve `file_mprotect`'te, bağlantılar
   `socket_connect` ve `socket_sendmsg`'dedir. `io_uring` aynı
   kancalardan geçer ve VM testi vardır. Başka hangi kod çalıştırma ya da
   bağlanma yolları bu kümeden kaçar?
2. **Vigil'e karşı root.** Sinyal, ptrace, `bpf()` ve cgroup yazmaları
   reddedilirken root'un sensörü systemd ve çekirdek modülü olmadan susturmasının
   en kolay yolu nedir?
3. **Core/responder sınırı.** Koruma denetimini responder'da tekrarlamaya ve
   sensöre ayrı uid vermeye değer mi, yoksa core ele geçirildiyse zaten her şey
   bitmiş midir?
4. **Müdahalenin silah olması.** Vigil'e, kurbanın ihtiyaç duyduğu bir şeyi
   nasıl dondurtur ya da engelletirdiniz?
5. **Kurallar.** [`rules.toml`](../packaging/etc/rules.toml) içindeki dondurma
   kurallarından hangisini bir sunucuda asla açmazdınız?

Hâlâ açık olan bilinen bulgular [`docs/decisions/`](decisions/) altındaki
dosyalarda ("Deferred minors").
