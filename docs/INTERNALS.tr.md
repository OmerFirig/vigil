# Vigil'in içi

[English](INTERNALS.md) · [PDF](INTERNALS.tr.pdf) · [README](../README.md#türkçe) · Hiç bilmeyenler için: [Vigil nasıl çalışır?](HOW_IT_WORKS.tr.md)

Bir `execve()` çağrısından dondurulmuş bir cgroup'a kadar Vigil'in bütün yolu: hangi kancalar, hangi haritalar, hangi güven varsayımları ve her kararın gerekçesi. Linux'u ve eBPF'i tanıyanlar için yazıldı. Anlatılan kod: `cd00a43`, 25 Aralık 2026.

## 1. Durum ve kapsam

Vigil, tek bir Linux makinesi için kural tabanlı bir uç savunmasıdır: masaüstü ya da küçük sunucu, x86_64, Linux 6.1 ve üstü, systemd, cgroup v2, BTF ve etkin BPF LSM. Birim testleriyle birlikte yaklaşık 55.000 satırdır; çekirdek tarafı 3.230 satır C'dir.

Okumaya başlamadan bilinmesi gerekenler:

- Bağımsız denetim yok. Kodun çoğu yapay zekâ kodlama araçlarıyla, tek kişinin yönetiminde yazıldı.
- Uygulama modu yalnız sanal makinelerde çalıştı. Gerçek kullanım, gölge modda tek bir masaüstüdür.
- Ölçülmüş bir yanlış alarm oranı, gerçek zararlı yazılım ailesiyle yapılmış bir deneme ya da başka araçlarla yan yana karşılaştırma yok.
- Çekirdeği ele geçiren saldırgan kapsam dışıdır.

Kısa sürüm için [tehdit modeline](THREAT_MODEL.tr.md), tasarım belgesi için [DESIGN.md](../DESIGN.md) dosyasına bak.

## 2. Tasarımı belirleyen dört karar

1. **Çekirdeğin çözdüğüne bak, kullanıcının söylediğine değil.** Sistem çağrısı argümanı kullanıcı belleğinden okunduktan sonra başka bir iş parçacığınca değiştirilebilir. Vigil LSM kancalarındaki `linux_binprm`, `file` ve `sock` yapılarını okur.
2. **Akıl yürütenin yetkisi olmasın.** Düşmanca veriyi işleyen parça yeteneksizdir, root olan parça ise veri yorumlamaz.
3. **Hata, açık kalmaya doğru olsun.** Hiçbir BPF nesnesi `bpffs`'e tutturulmaz. Sensör ölürse bütün redler kalkar.
4. **Geri alınamayan şey istisna olsun.** Varsayılan yanıt dondurmadır; öldürme daha yüksek bir yetki düzeyi ister.

> **Neden tek süreç değil?** Bu bölmenin bedeli IPC gecikmesi ve üç birim yönetmektir. Karşılığında çekirdekteki kanca sayısı, kural sayısı ve ayrıştırıcı sayısı büyürken root olarak çalışan kodun saldırı yüzeyi büyümez.

## 3. Mimari

![Parçalar, yetkileri ve aralarındaki soketler](img/x-arch.tr.svg)

| Parça | Kimlik | Kısıtlar |
|---|---|---|
| `vigil-sensor` | `vigil`; `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` | `ProtectSystem=strict`, `NoNewPrivileges`, 65.536 dosya sınırı |
| `vigil-core` | `vigil`; `CapabilityBoundingSet=` boş | `PrivateNetwork`, yalnız `AF_UNIX`, seccomp `@system-service`, `MemoryDenyWriteExecute` |
| `vigil-responder` | root, `Delegate=yes` | Türü belli eylemler; komut ya da betik yok |
| `vigil-scan`, `vigil-execgate` | root, üç yetenek, ağ yok | Boyut ve iş sınırları |

Bütün soketler Unix soketidir, karşı tarafın uid'si `SO_PEERCRED` ile okunur, her satır bir JSON nesnesidir ve en çok 1 MiB olabilir. `core.sock` değişiklik için root ister. `view.sock`, `vigil-view` grubuna salt okunur ve sırları maskelenmiş bir görünüm verir.

> **Neden `CAP_MAC_ADMIN` yok?** Ölçüldü: BPF LSM programı yüklemek için `CAP_BPF` ve `CAP_PERFMON` yetiyor ([ADR 0002](decisions/0002-capabilities.md)). `CAP_DAC_READ_SEARCH`, başka kullanıcıların ev dizinlerindeki sır dosyalarının çekirdek anahtarını öğrenmek için var.

eBPF tarafı CO-RE'li C'dir, Rust tarafında Aya ile yüklenir. Rust henüz BTF yer değiştirme kaydı üretemediği için böyle seçildi ([ADR 0001](decisions/0001-ebpf-language.md)). Tek ikili 6.1'den 7.3'e kadar çalışır.

## 4. Bir exec'in yolculuğu

![execve çağrısından dondurmaya olay sırası](img/x-event-path.tr.svg)

1. `lsm/bprm_check_security`: `DENY_EXEC` haritasında bu inode varsa `-EACCES`. Karar, halka tamponda yer ayırmadan önce verilir.
2. `lsm/bprm_committed_creds`: exec artık geri dönülmezdir. İmaj, yorumlayıcı, `argv` (çekirdeğin `bprm->p` kopyasından, en çok 1 KiB), kimlik bilgileri ve ad alanı bayrakları tek kayıtta toplanır.
3. Sensör iki tamponu boşaltır, kayıtları zamana göre sıralar ve core'a yollar.
4. Core, modülleri süreç ağacının **olaydan önceki** hâliyle çalıştırır, sonra olayı ağaca işler. Böylece bir kural `prior.` ile sürecin bir önceki imajını görebilir.
5. Bulgu vakaya, vaka hakeme gider. Karar deftere yazılır, diske iner, ardından responder'a gönderilir.
6. Responder süreci dondurur.

İkinci adım ile altıncı adım arasındaki süre tek CPU'lu Debian 13 sanal makinesinde yaklaşık 10 ms ölçüldü. Bu sürede yapılan yapılmıştır. "Sonra" gelen her yanıtın sınırı budur.

> **Neden `sched_process_exec` değil?** Önceden oradaydı. Linux 7'de yük altında 1350 exec'in 37'si iz bırakmadan kayboldu (bölüm 7). LSM programlarında bu kayıp yok.

## 5. Kancalar

![Bütün kancalar, işlerine göre](img/x-hooks.tr.svg)

Seçimlerin bazılarının gerekçesi:

- **`mmap_file` ve `file_mprotect`:** yasaklı bir dosya `ld.so /tmp/x`, `LD_PRELOAD` ya da `dlopen` ile de çalıştırılabilir. Hepsi `PROT_EXEC` eşlemesinden geçer.
- **`socket_sendmsg`:** bağlantısız UDP ve `MSG_FASTOPEN` için; DNS sorgusu ve TLS ClientHello da burada okunur. Ayrıştırma kullanıcı alanında yapılır.
- **`task_fix_setuid` ile `bprm_creds_for_exec`:** her iş parçacığının *olması gereken* etkin uid'si tutulur. Root veren bir sistem çağrısı olmadan root olan süreç, çekirdek açığı belirtisidir.
- **`bpf` ve `bpf_map`:** root'un Vigil'in haritalarına kimlik numarasıyla ulaşıp `DENY_*` kayıtlarını silmesini engeller.
- **`socket_create`:** `AF_PACKET`, `SOCK_RAW` ve SMC. SMC soketi, karşı taraf SMC bilmiyorsa düz TCP konuşur ve bunu çekirdeğin kendi iç soketiyle yapar.

`io_uring` aynı LSM kancalarından geçer; bunun bir sanal makine testi var.

## 6. Olayları çekirdekten çıkarmak

![İki halka tampon, kullanıcı bütçesi ve süreç sınırları](img/x-rings.tr.svg)

Savunma aracına karşı en ucuz saldırı, onu olayla boğmaktır. Üç katman var:

- **Süreç başına belirteç kovası.** Sınırı aşan olay bildirilmez, sayılır; sayı aynı sürecin bir sonraki olayına eklenir. Taşkının ilk olayı ayrıca işaretlenip kritik tampona konur.
- **Kullanıcı başına bütçe.** Kritik tamponda birden 2 MiB, saniyede 2 MiB. Kullanıcı ad alanında ad alanının sahibi öder.
- **Doluluk sınırı.** Tamponda 3 MiB'dan çok veri bekliyorsa yalnız root'un kayıtları alınır.

> **Üçüncüsü neden gerekti?** Belirteç kovası, birinin tamponu okuduğunu varsayar. Yavaş bir makinede okuyucu durduğunda kullanıcının dolumu tek başına tamponu doldurdu ve root'un açtığı bir port kayboldu. Bunu yalnız makine yavaş olduğu için bir test gösterdi (`18-user-flood.sh`).

İki tamponun ortak bir sırası yoktur. Bu yüzden okunan yığın, yargılanmadan önce zamana göre dizilir. Aksi hâlde bir dosya yazma olayı, onu yapan sürecin fork'undan önce yargılanabiliyordu.

## 7. Çekirdeğin atladığı olaylar

![İzleme programı atlanınca olan ve çocuğun kendini bildirmesi](img/x-skipped.tr.svg)

İzleme programlarının (`tp_btf`, `fentry`…) CPU başına bir özyineleme sayacı vardır. Linux 7.0'dan beri izleme noktası işleyicileri kesilebilir. Kesilen program bitene dek aynı CPU'da **başka bir görev** için de çalışmaz. Tampon dolu değildir, aracın düşme sayacı sıfırdır, `recursion_misses` ise artar.

Vigil'in yanıtı:

- Kaçırılmaması gereken her şey LSM kancasındadır; `bpf_prog_check_recur()` LSM için çalışmaz.
- Çıkışlara `lsm/task_free` ikinci kez bakar. Yalnız `exit_state` taşıyan görevler sayılır, çünkü başarısız bir fork da bu kancadan geçer ve o an yaşayan ebeveynin kopyasıdır.
- Fork için pid'i bilen bir LSM kancası yoktur. `lsm/task_alloc` ebeveyni çocuğun deposuna yazar, çocuk ilk LSM işinde kendini bildirir.

Ölçüm: `preempt=full` altında iki kopyalı programla 9 ve 31 fork kayboldu, `fork_late()` ile iki koşuda da sıfır. Kalan boşluk: hiçbir dosya açmayan, soket kullanmayan ve exec yapmayan bir çocuk kurallara görünmez; dondurma onu `/proc`'ta bulur. Ayrıntılar ve kaynaklar [çekirdek notlarında](KERNEL_NOTES.md).

## 8. Bir dosya nasıl tanınır?

![Dosya anahtarı ve neden zaman damgası içermediği](img/x-fileid.tr.svg)

Red haritalarının anahtarı `(dev, ino, generation, subvol)` dörtlüsüdür. `ctime` dışarıda bırakıldı: `ln`, `mv` ve `chmod` onu değiştirir, yani anahtarda olsaydı red bir `mv` ile atlatılırdı. İçerik değişikliği yasaklı bir inode'u masum yapmaz.

`subvol`, btrfs içindir. Altbirimler `s_dev` paylaşır, anlık görüntüler de inode ve generation numaralarını kopyalar; dördüncü parça olmadan bir red, bütün anlık görüntülerdeki kopyaya da işlerdi. btrfs çoğunlukla modül olduğundan ve Aya modül BTF'ine yer değiştirme yapmadığından, sensör alan uzaklıklarını `/sys/kernel/btf/btrfs` içinden okuyup bir haritayla programa verir.

Kullanıcı alanı bu anahtarı `stat` ile **hesaplamaz**. Dosyayı açar ve `file_open` programı anahtarı kendisi söyler.

## 9. Bir program nasıl tanınır?

![Değiştirilebilen adlar ve exec anında not edilen kimlik](img/x-identity.tr.svg)

`/proc/<pid>/exe` kanıt değildir. `prctl(PR_SET_MM, PR_SET_MM_MAP, …)` bunu değiştirir ve gereken yetenek `unshare -r` ile herkese açıktır. Aynı hile `mm->exe_file` okuyan her BPF programını da kandırır.

Vigil kimliği exec sırasında görev deposuna yazar ve `task_alloc` içinde çocuklara, üç kuşak ata ile birlikte aktarır. Üç ayrıntı:

- Betiklerde ilk dosya sayılır, yorumlayıcı değil. Yoksa izinli her betik "bash" olurdu.
- `#!/usr/bin/env` iki exec yapar. İkincisi, yalnız `env` ile aynı dizinden geliyorsa betiğin kimliğini korur, çünkü `PATH` kullanıcınındır.
- Yollar, PID 1'in bağlama alanı dışında güvenilmezdir. Tek istisna, `/system.slice/*.service` cgroup'undaki systemd kum havuzudur.

## 10. Bir sırrı reddetmek

![file_open içindeki karar sırası](img/x-refuse.tr.svg)

İlk tasarım sırları yalnız dondurmayla koruyordu. Dışarıdan bir inceleyici şunu sordu: bir çocuk dosyayı açar ve donarsa, tanımlayıcı tablosunu paylaşan ebeveyni ne olur? Test yazıldı ve açık doğrulandı; paylaşılan tabloyla, soketle ve düz boruyla da sır kaçıyordu. Dondurma okumadan sonra geldiği için hangi genişlikte olursa olsun bunu kapatamazdı.

Şimdi bir kural `refuse` diyebilir:

```toml
on = "file_access"
when = 'file.class == "browser_secrets" and not trusted_exe ~ @browsers and not trusted_exe ~ @backup_tools …'
respond = ["refuse", "freeze"]
```

Derleyici izin listesini **koşulun kendisinden** çıkarır ve bu biçime uymayan her koşulu reddeder. Böylece çekirdeğin reddettiği ile kuralın bildirdiği aynı kaynaktan gelir.

Hiç reddedilmeyenler: PID 1, çekirdek iş parçacıkları, Vigil'in servisleri ve sensörden eski süreçler. Sonuncular hakkında kimse neyi çalıştırdıklarını görmedi.

Bilinen boşluklar: izinli programın kötüye kullanılması (eklenti, `LD_PRELOAD`, uzaktan hata ayıklama), `PATH` üzerinden başka programları bulan betikler, yeni bir profilin ilk 60 saniyesi ve altbirim sahibinin aldığı btrfs anlık görüntüsü.

## 11. Core'un belleği

Core durumunu üç yapıda tutar:

- **Süreç ağacı.** Anahtar `(pid, başlangıç zamanı)` ikilisidir; pid yeniden kullanımı böyle ayrılır. Çıkmış süreçler, ata sorguları sürebilsin diye bir süre daha durur.
- **Port tablosu.** Kim hangi adreste dinliyor, kurulumdaki temel durumda var mıydı?
- **cgroup adları.** `cgroup_mkdir` olayından öğrenilir, çünkü kısa ömürlü bir servisin cgroup'u kullanıcı alanı bakana dek silinmiş olur.

Core'un ana döngüsünde iki yasak vardır: diski beklemek ve defterle birlikte büyüyen iş yapmak. İkisi de uzun yük testinde ortaya çıktı. Diskin yavaşlığı olay gecikmesine, o da kaçırılan yanıta dönüşüyordu.

Vigil başladığında zaten çalışan süreçler de bir kez yargılanır, ama sonuç yalnız bildirimdir.

## 12. Kural dili

![Kurallardan bulguya giden yol ve güven yönü](img/x-pipeline.tr.svg)

```toml
[[rule]]
id = "server_spawns_shell"
on = "exec"
severity = "critical"
when = 'shell and ancestors(3).exe ~ @tier1_servers'
respond = ["freeze", "kill"]
```

Dil bilerek küçüktür: türü belli alanlar, listeler, makrolar, doğrusal zamanlı düzenli ifadeler. Döngü, değişken ve durum yoktur. Zamana yayılan desenler (dosya yıkımı, port taraması, alışkanlıklar) çekirdekte ya da ayrı modüllerde sayılır.

En önemli denetim güven yönüdür. Derleyici, `not exe ~ …` ya da `not cmdline contains …` gibi bir muafiyeti reddeder: `exe` özel bağlama alanında sahte olabilir, `cmdline` ise saldırganın yazdığı metindir. Muafiyet `trusted_exe` ister.

![Kuralların olaylara ve yanıtlara dağılımı](img/x-rules.tr.svg)

Grafik sunucu profilinin yanıtlarını sayar. Birçok kural `respond_desktop` ile masaüstünde yalnız bildirir.

> **Neden Sigma ya da Rego değil?** Sigma'da ata zinciri boyunca arama, güven türü ve yanıt yoktur. Genel bir politika dili de "bu muafiyet sahte olabilen bir ada dayanıyor" denetimini kendiliğinden yapmaz. Bedeli açıktır: var olan kural arşivlerinden doğrudan yararlanılamaz. Sigma'dan içe aktarma planda var, kodda yok.

## 13. Vakalar

Bir bulgu, öznesi açık bir vakanın süreçleriyle ata ya da torun ilişkisindeyse o vakaya eklenir. Vaka son bulgudan 60 saniye sonra kapanır.

`second_signal` işaretli zayıf kurallar, yalnız **başka bir kuralın** bulgusuyla birlikte vakayı kritiğe çıkarır. Aynı kuralın tekrarı yetmez. Vaka başına 256 bulgu tutulur, fazlası sayılır; vakada yeni olan bir kuralın bulgusu ise her zaman tutulur, yoksa bir kuralın taşkını ikinci sinyali gizlerdi.

## 14. Hakem

![Yetki düzeyleri, beş denetim ve üç sonuç](img/x-arbiter.tr.svg)

Hakem belirlenimcidir: saat okumaz, dosya açmaz, rastgelelik kullanmaz. Zaman ona parametre olarak verilir; tek belleği, sınırlar için saydığı yakın geçmişteki onaylardır. Aynı girdi ve aynı geçmiş aynı kararı verir, bu yüzden özellik testleriyle sınanabilir.

**Koşullu koruma:** kullanıcının koruma listesindeki bir süreç, kendisi hakkında kritik bir bulgu olduğunda korumasını kaybeder, ama kendiliğinden müdahale edilmez. Öneri `approval_required` olur ve `vigil approve` bekler.

> **Kaynak sınırı neden var?** "Kural X çalışırsa süreç donar" cümlesi, X'i başkasının sürecinde tetikleyebilen saldırgana bir silah verir. Sınırlar bunu kapatmaz, küçültür. Bu, inceleme istediğim başlıklardan biridir.

## 15. Yanıtlar

### Dondurma

![Dondurma adımları ve SIGSTOP ile farkı](img/x-freeze.tr.svg)

pid yeniden kullanımına karşı sıra önemlidir: önce `pidfd_open`, sonra başlangıç zamanı, sonra taşıma, sonra pidfd hâlâ yaşıyor mu? Arada ölen sürecin numarası başkasına geçtiyse o süreç geri taşınır.

Donmalar core'un ve responder'ın yeniden başlamasından sağ çıkar. Yalnız kayıtsız kalmış karantina cgroup'ları kendiliğinden çözülür.

### Birlikte tutulanlar

![Çevreleme birimi: neler donar, neler dışarıda kalır](img/x-unit.tr.svg)

### Ötekiler

| Yanıt | Araç | Ne zaman | Ömrü |
|---|---|---|---|
| Çalıştırmayı reddet | `DENY_EXEC`, inode | önce, ama ikinci çalıştırmadan itibaren | geri alınana dek |
| Portu reddet | `DENY_BIND`, protokol ve port | önce, bir sonraki `bind()` | geri alınana dek |
| Portu kapat | nftables, `prerouting` −150 | sonra, yalnız yeni bağlantılar | geri alınana dek |
| Adresi kapat | nftables, `output` | sonra, açık bağlantıları da keser | 60 dakika |
| Dosyayı karantinaya al | root'a ait depo, kayıtla | sonra | geri alınana dek |
| Öldür | `cgroup.kill` | dondurduktan sonra | geri alınamaz |

nftables kuralları kitaplıksız, doğrudan `NETLINK_NETFILTER` ile yazılır. Öncelik −150'dir, çünkü Docker'ın yayımladığı portlar DNAT ile (−100) yön değiştirir ve `input` kancasına hiç uğramaz. TCP, durum yerine bayrakla eşleşir (SYN var, ACK yok): conntrack ilk kuraldan eski bağlantıları "yeni" sayar ve açık oturumlar kesilirdi.

## 16. Fidye yazılımını saymak

Şifreleyicilerin ortak yanı, bir dosyayı okuyup sonra özgününü yok etmeleridir: üzerine yazarak, silerek ya da yeniden adlandırarak. Tek başına silmek (`rm -rf`) ve tek başına okumak (yedekleme) sıradandır. Çekirdek ikisinin birleşimini sayar.

- Boş olmayan, root'a ait olmayan, programdan en az iki dakika önce var olan düzenli dosyalar sayılır.
- 30 saniyede 20 dosyada, sonra her ikiye katlanışta bir `file_churn` olayı çıkar. Olay son 16 dosya adının sonlarını taşır.
- Her sürecin ilk iki dosyası ebeveynine de yazılır. Böylece dosya başına bir süreç başlatan araçlar da toplanır.
- `ransomware_pattern` en az üç belge türü ister ve bunlardan biri kişisel olmalıdır (`docx`, `pdf`, `kdbx`…).

Eşiğin altında kalan (yavaş çalışan, 30 saniyede 20 dosyaya varmayan) bir şifreleyici görülmez. Yaklaşık 20 dosya her durumda gider. btrfs'te isteğe bağlı saatlik anlık görüntü bunun içindir.

## 17. Dosya tarama ve isteğe bağlı çalıştırma kapısı

`vigil-scan`, sistem dizinleri dışından başlayan programları, yorumlayıcıya verilen betikleri ve yüklenen kitaplıkları başladıktan **sonra** tarar: SHA-256 listeleri, bayt desenleri ve YARA'nın bir alt kümesi (`vigil-yara`, kendi ayrıştırıcısı). Yalnız tam özet eşleşmesi çevrelemeye yol açabilir, desenler hep bildirir.

Listedeki dosyanın bir kez bile çalışmamasını isteyenler için `vigil-execgate` var:

![Çalıştırma kapısının zaman çizgisi ve dört güvencesi](img/x-gate.tr.svg)

fanotify izin olaylarının zaman aşımı yoktur: cevap gelmezse program sonsuza dek bekler. Bütün makine tek bir sürece bağlandığı için dört güvence var. Bekçi ayrı süreçtir, systemd olamaz; çünkü systemd bir servisi başlatırken kendisi de kapının cevabını bekler.

## 18. Karar defteri

![Yazma sırası ve bir kaydın alanları](img/x-logbook.tr.svg)

Eylem içeren kayıt diske inmeden eylem yola çıkmaz. Eylemsiz kayıtlar bir iş parçacığında saniyede bir toplu eşitlenir; elektrik kesintisi en çok son anın eylemsiz kayıtlarını götürür. Komut satırları, içlerindeki sırlar çıkarılarak yazılır.

`vigil decisions verify` zinciri denetler. `vigil decisions verify <sıra:özet>` ise dışarıya gönderilmiş bir uyarıdaki kaydın hâlâ aynı olup olmadığını söyler.

## 19. Kendini koruma ve sınırlar

Sinyaller, `ptrace`, Vigil'in BPF nesnelerine erişim, öncelik ve kaynak sınırı değişiklikleri ve Vigil'in cgroup'larına yazma çekirdekte reddedilir. İstisna PID 1'dir: `systemctl stop vigil-*` bilerek çalışır.

![Ele geçirilen her parçanın yapabilecekleri](img/x-blast.tr.svg)

En zayıf nokta bugün `vigil-sensor` ile `vigil-core`un aynı uid'yi paylaşmasıdır. İkisini ayırmak ve responder'ın bütün koruma denetimini yinelemesi açık tasarım sorularıdır.

## 20. Bozulma davranışı

![Her parça bozulduğunda ne olur](img/x-failing.tr.svg)

> **Kapalı kalarak bozulmak daha güvenli olmaz mıydı?** Bir güvenlik duvarı için belki. Burada kilitlenen şey, kullanıcının kendi oturumu ya da çalışan bir sunucudur. Denenmemiş bir savunma aracının en olası arızası kendi hatasıdır ve o hata makineyi kilitlememelidir.

## 21. Maliyet

![Sistem çağrılarının Vigil ile ve Vigil'siz süresi](img/x-cost.tr.svg)

Okuma ve `stat` üzerinde kanca yoktur. Dosya açmak 0,3–0,4 µs uzar. Son iki satır en kötü durumdur: tek CPU'yu ölçülen programla servisler paylaşır, turlar arasında fark büyüktür. Başlatılan her program için servislerde toplam yaklaşık 0,2 ms işlemci zamanı harcanır. Boşta bir CPU'nun yaklaşık yüzde 0,05'i, bellekte 34–36 MiB.

Ölçülmeyenler: uygulama modu, masaüstü profili, gerçek sunucu yükü, sanallaştırma olmadan donanım. Yöntem [OVERHEAD.md](OVERHEAD.md) dosyasında.

## 22. Kanıtlar

| Ne | Ne kadar | Neyi göstermez |
|---|---|---|
| Birim ve özellik testleri | 859 | gerçek çekirdek davranışını |
| Sanal makine betikleri | 87; Debian 12 ve 13, Ubuntu 24.04, Fedora 45, Arch | niyetin doğru olduğunu; testleri de kodu da aynı el yazdı |
| Fuzz | 6 hedef, 37,5 milyon girdi, bulgu yok | aylarca süren bir çalışmanın yerini tutmaz |
| Uzun kullanım betikleri | masaüstü ve sunucu iş yükü | gerçek kullanıcıların çeşitliliğini |

Testler, uygulama modunda taklit saldırılar çalıştırır ve her birinin çevrelendiğini, açıklandığını ve geri alındığını denetler. Kaçırılan yanlışların çoğunu yeşil testler değil, sıradan işleri taklit eden uzun kullanım betikleri buldu: `depmod`, `apk add` ve `pass` bir zamanlar donduruluyordu.

## 23. Açık sorular

1. Bu kanca kümesini atlatan başka bir kod çalıştırma ya da bağlanma yolu var mı?
2. Root, systemd'yi ve çekirdek modülünü kullanmadan sensörü en kolay nasıl susturur?
3. Core ile responder arasındaki sınır daha kalın mı olmalı, yoksa ele geçirilmiş bir core zaten kayıp mı?
4. Vigil'e, kurbanının ihtiyaç duyduğu bir şeyi nasıl dondurtursun?
5. Dondurma yapan kurallardan hangisini bir sunucuda asla açmazdın?

Cevabın varsa bir konu (issue) aç. Güvenlik açığı bulduysan [SECURITY.md](../SECURITY.md) yolunu izle.

## 24. Kodu okuma sırası

| Sıra | Dosya | Neden |
|---|---|---|
| 1 | `crates/vigil-ebpf/vigil.h` | Kayıtlar ve harita anahtarları |
| 2 | `crates/vigil-ebpf/vigil.bpf.c` | `exec_check`, `guard_refuses`, `fork_late`, `handle_net` |
| 3 | `crates/vigil-sensor/src/loader.rs`, `watch.rs` | Yükleme, sıralama, izleme listesi |
| 4 | `crates/vigil-core/src/engine.rs` | `on_event`, `process_findings`, `decide` |
| 5 | `crates/vigil-core/src/rules/dsl/check.rs` | Kural denetimi ve güven yönü |
| 6 | `crates/vigil-arbiter/src/lib.rs` | Hakemin tamamı, 700 satırdan az |
| 7 | `crates/vigil-responder/src/cgroup.rs`, `undo.rs`, `vital.rs` | Dondurma, geri alma, dokunulmazlar |
| 8 | `packaging/etc/rules.toml` | Kurallar ve gerekçeleri |
| 9 | `tests/vm/72b-shared-fds.sh`, `98-exec-complete.sh` | En öğretici iki test |
