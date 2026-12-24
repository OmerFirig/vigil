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
| eBPF programları | çekirdekte | BPF LSM kancaları ve tracepoint'ler. Olay bildirir; engel listesindeki exec, çalıştırılabilir eşleme ve bind'ı reddeder; kayıtlı gizli dosyaları sahibi olmayan programlara açtırmaz; Vigil'e müdahaleyi reddeder |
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
| **Kullanıcı yetkisiyle çalışan zararlı** (infostealer, kötü paket, fidye yazılımı) | tarayıcı sırları, anahtarlıklar ve cüzdanlar sahibi olmayan her programa kapalıdır; kalıcılık yerleri ve belgelerin toplu değiştirilmesi izlenir | okuma izni olan bir program kötüye kullanılabilir (aşağıya bakın); masaüstünde SSH anahtarları ve bulut jetonları yalnızca bildirilir; fidye yazılımı donmadan yaklaşık 20 dosya kaybolur; X11 tuş kaydı görülmez |
| **Root olmak isteyen yerel kullanıcı** | root veren bir sistem çağrısı olmadan root olan süreç dondurulur | sonrasında hiç program başlatmayan açık görülmez |
| **Vigil'e saldıran yerel kullanıcı** | süreç ve kullanıcı başına olay bütçesi, ayrılmış halka tampon, sınırlı kuyruklar, sokette kullanıcı başına sınır | kalabalık CPU'da Linux 7 izleme programlarını atlar ([nedeni](KERNEL_NOTES.md#1-a-preempted-tracing-program-hides-events-of-other-tasks)); atlanan fork, çocuk süreç ilk kez dosya açtığında, soket kullandığında ya da program çalıştırdığında bildirilir. Bunların hiçbirini yapmayan çocuğu kurallar bilmez (dondurma onu `/proc` içinde bulur); başkasına karşı yanlış müdahale tetikletmek hakemle sınırlıdır, imkânsız değildir |
| **Root, çekirdek kodu olmadan** | sinyaller, ptrace, Vigil'in BPF nesnelerine erişim ve cgroup'larına yazma reddedilir | `systemctl stop` bilerek çalışır; Vigil'in dosyalarındaki değişiklik bildirilir, **engellenmez**; `vigil.disable=1` ile yeniden başlatma işe yarar ve ancak Vigil yeniden çalışırsa sonradan bildirilir |
| **Çekirdek denetimi** | olağan dışı yerden modül ve BPF yüklemeleri bildirilir | Vigil yenilir. Kapsam dışı |

## Her müdahale neyi garanti eder

Yalnızca uygulama modunda. "Önce": çekirdek cevabı sistem çağrısının içinde
verir. "Sonra": müdahaleyi tetikleyen çağrı başarılı olmuştur.

| Müdahale | Ne zaman | Neyi garanti eder | Neyi etmez |
|---|---|---|---|
| **Kayıtlı sırrı açtırmama** (tarayıcı sırları, anahtarlıklar, cüzdanlar; sunucuda SSH anahtarları) | önce, `file_open` | kuralın listesinde olmayan program dosya tanıtıcısı alamaz; ortak tanıtıcı tablosu, soket ya da pipe ile aktaracak bir şeyi olmaz. Her denemede, sabit bağlarda, taşınan ve yenisiyle değiştirilen dosyalarda geçerlidir | listedeki programın kötüye kullanılması (eklentileri, `LD_PRELOAD`, uzaktan hata ayıklama, kopyalayıcı olarak `rsync`; ayrıca başkalarını `PATH` ile bulan programlar: `pass` kuruluysa, başlattığı programlar parola deposunu açabilir); sensörden eski süreçler; Vigil'in henüz bilmediği dosyalar (yeni profil: en çok 60 sn; Vigil başlamadan taşınanlar); alt birimin sahibinin aldığı btrfs anlık görüntüsü; listedeki bir programın başka yere yaptığı kopya |
| **Exec, çalıştırılabilir eşleme, bind reddi** | önce, ama yalnızca listede olan için | aynı dosya (inode) bir daha çalışmaz, aynı port bir daha açılmaz | ilk çalışma. Değiştirilmiş kopya başka dosyadır |
| **Exec kapısı** (isteğe bağlı) | önce, en çok 200 ms | hash listesindeki dosya başlamaz | süresinde cevap yoksa izin verir; yorumlayıcıya verilen betikler |
| **Müdahaleyi reddetme** | önce | Vigil'e karşı sinyal, ptrace, `bpf()` ve cgroup yazmaları başarısız olur | systemd, disk ya da yeniden başlatma üzerinden root |
| **Dondurma** | sonra; tek CPU'da yaklaşık 10 ms | aşağıdaki birim durur ve çözülebilir | önceden yaptığı, gönderdiği ya da aktardığı şeyler |
| **Öldürme** | dondurmadan sonra | aynı birim yok olur. Geri alınamaz | aynısı |
| **Port ya da adres kapatma** | sonra | porta yeni TCP bağlantısı, adresle trafik olmaz | önce gönderilenler; adres engeli 60 dakika sonra biter |
| **Dosya karantinası** | sonra | dosya yerinden alınır, geri koymak için kayıt tutulur | kopyalar |

**Kapsama birimi** (dondurma, öldürme): süreç, bütün alt süreçleri, belleğini ya
da dosya tanıtıcı tablosunu paylaşan süreçler (`CLONE_VM`, `CLONE_FILES`) ve
onların alt süreçleri; sırlarda ayrıca üstündeki kabuk betikleri. Hiçbir şey
paylaşmayan ebeveyn ve tanıtıcı ya da veri almış başka bir süreç dahil
**değildir**: oturumun kendisi ya da bir sunucu olabilir. Sırların yalnızca
dondurmayla karşılanmayıp baştan reddedilmesinin nedeni budur.

**TOCTOU.** Kararlar çekirdeğin çözdüğü değerlerle verilir (inode, dizin girdisi,
soket adresi), kullanıcı belleğinden okunan sistem çağrısı argümanlarıyla değil.
Süreç, çalıştırdığı dosyayla değerlendirilir ve bu exec anında kaydedilir;
kullanıcının değiştirebildiği `/proc/<pid>/exe` kullanılmaz. Kalan boşluk, olay
ile "sonra" gelen müdahale arasında ve kullanıcı alanının dakikada bir yenilediği
listelerdedir.

Core istemeyi bırakırsa sırların reddi üç dakika sonra kendiliğinden biter.
`vigil mode shadow` ya da `vigil panic-off` hemen kaldırır.

## Vigil'in bir parçası ele geçirilirse

- **Core** en düşmanca veriyi işler. Capability'si yoktur ama responder'a emir
  verir. Responder bazı şeyleri kendisi yeniden denetler (karantinaya alınan
  dosyanın yeri, DNS sunucusu ve ağ geçidinin engellenmemesi; PID 1'in,
  Vigil servislerinin ve oturumun ilk sürecinin dondurulmaması ve
  öldürülmemesi). Görüntü sunucuları ve `protected.toml` yolları gibi daha geniş
  koruma yalnızca core'daki hakemdedir. Ele geçirilmiş core çoğu süreci hâlâ
  dondurabilir ya da öldürebilir, ev dizinlerindeki dosyaları da sensöre
  reddettirebilir: hizmet engelleme. Oradan root olarak kod çalıştırmaya giden
  bir yol bilmiyorum.
- **Sensör** BPF programı yükleyebilir ve her dosyayı okuyabilir. Root'a eşit
  sayın. Ayrıca `vigil` uid'sini core ile paylaşır; yalnızca uid'ye bakan
  responder onun emirlerini de kabul eder.
- **Responder, tarayıcı ve exec kapısı** root'tur. Tarayıcı ve kapı düşmanca
  dosyaları okur. Ayrıştırıcıların boyut ve iş sınırı vardır. Bir gece, tek
  CPU'nun bir kısmıyla fuzzing yapıldı: hedef başına 1,2 milyon (YARA) ile 19
  milyon (ağdaki adlar) arası girdi, bulgu yok ([nasıl](../fuzz/README.md)).
  Bu bir başlangıçtır, kanıt değil.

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
859 host testi ve 87 VM betiği. Maliyet: [ölçüldü](OVERHEAD.md) (İngilizce). Ölçülmüş yanlış alarm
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
3. **Core/responder sınırı.** Responder koruma denetiminin yalnızca küçük bir
   bölümünü tekrarlar. Tamamını tekrarlamaya ve sensöre ayrı uid vermeye değer mi, yoksa core ele geçirildiyse zaten her şey
   bitmiş midir?
4. **Müdahalenin silah olması.** Vigil'e, kurbanın ihtiyaç duyduğu bir şeyi
   nasıl dondurtur ya da engelletirdiniz?
5. **Kurallar.** [`rules.toml`](../packaging/etc/rules.toml) içindeki dondurma
   kurallarından hangisini bir sunucuda asla açmazdınız?

Hâlâ açık olan bilinen bulgular [`docs/decisions/`](decisions/) altındaki
dosyalarda ("Deferred minors").
