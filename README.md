# Vigil

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![eBPF: GPL-2.0-or-later](https://img.shields.io/badge/eBPF-GPL--2.0--or--later-blue.svg)](LICENSES/GPL-2.0-or-later.txt)
![Linux 6.1 or newer](https://img.shields.io/badge/Linux-%E2%89%A5%206.1-lightgrey)
![Status: experimental](https://img.shields.io/badge/status-experimental-orange)

**English** · [Türkçe](#türkçe)

Vigil is a rule-based host defender for Linux, built on eBPF and BPF LSM. It
watches program starts, network connections, listening ports and access to
sensitive files in the kernel, groups what belongs together into a case, and
can respond: freeze or kill a process tree, refuse to run a file, close a
port. Every decision is written to a hash-chained log with the reason in plain
English and Turkish, and every action except a kill can be undone.

> [!WARNING]
> **Experimental. Do not rely on it to protect a real system.**
> - No independent expert has audited it. The reviews so far were done with AI tools.
> - Most of the code was written with AI coding tools, directed and tested by one person.
> - Real-world use so far is one desktop, in shadow mode. Enforce mode has only run in test VMs.
>
> It installs in **shadow mode**: it watches, decides and logs, but does not act on findings.

## Looking for review

I am looking for people who know Linux security, eBPF or BPF LSM and are
willing to tell me what is wrong with this. The two-page
**[architecture and threat model](docs/THREAT_MODEL.md)** is the place to
start: it says what Vigil trusts, which gaps I know, and which questions I
cannot answer alone. Open an issue for design criticism, and see
[SECURITY.md](SECURITY.md) for vulnerabilities.

## How it works

Two illustrated handbooks tell the whole story, also in Turkish:

- **[How does Vigil work?](docs/HOW_IT_WORKS.md)** ([PDF](docs/HOW_IT_WORKS.pdf))
  for people who know nothing about security or Linux.
- **[Inside Vigil](docs/INTERNALS.md)** ([PDF](docs/INTERNALS.pdf)) for people who
  know Linux and eBPF: hooks, maps, trust, failure and the reasons.

In short:

```text
 kernel ─────────────────────────────────────────────────────────────────
   BPF LSM + tracepoints: exec, fork, exit, connect, bind, listen,
   file_open (watched secrets), unlink/rename, setuid, ptrace,
   module and BPF loads, socket_sendmsg (DNS, TLS ClientHello),
   mmap_file (exec denies), raw sockets, packet filters
        │ two ring buffers: critical (exec, ports, files) / bulk
        ▼
 vigil-sensor ── CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH
        │  events (JSON lines over a Unix socket)
        ▼
 vigil-core ──── unprivileged user `vigil`, heavily sandboxed
   process tree · port table · rule engine (98 rules) · arbiter
   (protected assets, ceilings, rate limits, shadow mode) · decision log
        │  approved actions
        ▼
 vigil-responder ── root, does only what core asks and keeps undo records
   freeze/kill (cgroup v2) · deny exec/bind (BPF maps) · nftables blocks
```

- **Decisions use what the kernel resolved** (file identity, path, socket
  address). A process name or `argv[0]` never makes a program trusted. Command
  lines are used to detect, not to exempt.
- **The logic has no privileges.** `vigil-core` runs without capabilities and
  without network. Only `vigil-responder` is root, and it accepts a fixed set
  of typed actions.
- **An arbiter stands between a finding and an action**: protected processes,
  a ceiling per profile (desktop or server), rate limits, shadow mode.
- **Nothing is pinned in the kernel.** If the sensor stops, its denies are gone.
- **No language model decides anything.** There are 98 rules in a small,
  checked language, and you can read, change or switch off each of them.

What it reacts to, all commands and all settings: [user guide](docs/GUIDE.md).
Long-term design, including parts that do not exist yet: [DESIGN.md](DESIGN.md).

## Try it

Use a virtual machine first. You need:

- Linux 6.1 or newer with BPF LSM (`bpf` in `/sys/kernel/security/lsm`; if it
  is missing, add it to `lsm=` on the kernel command line), BTF, cgroup v2 and
  systemd, on x86_64
- to build: stable Rust, clang 18 or newer, libbpf headers, bpftool

```bash
git clone https://github.com/OmerFirig/vigil.git && cd vigil
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
target/x86_64-unknown-linux-musl/release/vigil doctor   # every line should say ok
sudo packaging/install.sh --profile desktop             # or --profile server
```

Log out and in again (the installer adds you to the group `vigil-view`), then:

```bash
vigil status          # mode: shadow
vigil tui             # live view
vigil report          # what it would have done, and likely false alarms
```

`sudo vigil panic-off` undoes every action and returns to shadow mode.
`vigil.disable=1` on the kernel command line keeps Vigil off at boot.
`sudo packaging/uninstall.sh --purge` removes it.

## Known limits

- An attacker who controls the kernel, or can load a kernel module, defeats Vigil.
- Root can stop it with `systemctl stop`; that is reported, not prevented.
- Most responses come after the first step of an attack: a program has started,
  or about 20 files are already encrypted, before it is frozen.
- Code that loads itself into anonymous memory is met by freezing, not by a deny.
- DNS over HTTPS or TLS, QUIC, DNS answers and TLS through a proxy are not seen by name.
- Browser profiles inside Flatpak and Snap are not watched.
- There are no signed releases and no packages yet. The parsers have been fuzzed
  for one night, not for months ([how](fuzz/README.md)).

More, with the reasons: [threat model](docs/THREAT_MODEL.md). How it differs from
Tetragon, Falco, KubeArmor and others, and when to use those instead:
[comparison](docs/COMPARISON.md). What eBPF did not do as expected:
[kernel notes](docs/KERNEL_NOTES.md). What it costs:
[overhead](docs/OVERHEAD.md).

## Tests

```bash
cargo test --workspace         # 859 tests, no root needed
vm/provision.sh debian13       # once: prepares a VM image
vm/run-tests.sh debian13       # 87 scripts in a throw-away QEMU VM
```

The VM scripts run imitated attacks in enforce mode and check that each one is
contained, explained and undone. They are run on Debian 12 and 13, Ubuntu
24.04, Fedora 45 and Arch (kernels 6.1 to 7.x). They were written together with
the code they test, so they show that it does what was intended, not that the
intention is right.

## Repository

| Path | Content |
|---|---|
| `crates/vigil-ebpf` | eBPF programs (C, CO-RE) |
| `crates/vigil-sensor` | loads them, reads events, keeps the watch list |
| `crates/vigil-core`, `vigil-arbiter`, `vigil-store` | process tree, rules, policy, decision log |
| `crates/vigil-responder` | carries out and undoes actions |
| `crates/vigil-execgate` | optional scan before a program starts |
| `crates/vigil-cli`, `vigil-gui` | command line, terminal and desktop interface |
| `packaging/`, `vm/`, `tests/vm/` | installer, units and rules; VM tests |
| `docs/` | guide, threat model, one design note per part, decisions and open findings |

Contributions are welcome. Please start with a failing test, never let a rule
trust something a user can fake, and keep messages in English and Turkish.

## Licence

[Apache-2.0](LICENSE), except the eBPF programs in `crates/vigil-ebpf/`, which
are [GPL-2.0-or-later](LICENSES/GPL-2.0-or-later.txt) because the kernel
requires a GPL-compatible licence for them. See [NOTICE](NOTICE).

---

## Türkçe

Vigil, eBPF ve BPF LSM üzerine kurulu, kural tabanlı bir Linux savunma
yazılımıdır. Program başlatmalarını, ağ bağlantılarını, dinlenen portları ve
hassas dosyalara erişimi çekirdekte izler, birbirine ait olanları tek vakada
toplar ve müdahale edebilir: süreç ağacını dondurur ya da öldürür, bir dosyanın
çalışmasını reddeder, port kapatır. Her karar, nedeni sade İngilizce ve Türkçe
yazılarak hash zincirli bir günlüğe geçer. Öldürme dışındaki her eylem geri
alınabilir.

> [!WARNING]
> **Deneysel. Gerçek bir sistemi korumak için güvenmeyin.**
> - Bağımsız bir uzman denetlemedi. Şimdiye kadarki incelemeler yapay zekâ araçlarıyla yapıldı.
> - Kodun büyük bölümü yapay zekâ kodlama araçlarıyla yazıldı; tek kişi yönlendirdi ve test etti.
> - Gerçek kullanımı şimdilik gölge modda tek bir masaüstü. Uygulama (enforce) modu yalnızca test VM'lerinde çalıştı.
>
> **Gölge modda** kurulur: izler, karar verir, kaydeder ama bulgulara müdahale etmez.

### İnceleyecek kişiler arıyorum

Linux güvenliği, eBPF ya da BPF LSM bilen ve bana neyin yanlış olduğunu
söyleyecek kişiler arıyorum. Başlangıç noktası iki sayfalık
**[mimari ve tehdit modeli](docs/THREAT_MODEL.tr.md)**: Vigil'in neye güvendiği,
bildiğim açıklar ve tek başıma cevaplayamadığım sorular orada. Tasarım
eleştirileri için issue açın; güvenlik açıkları için [SECURITY.md](SECURITY.md).

### Nasıl çalışır

Bütün hikâyeyi iki resimli belge anlatır:

- **[Vigil nasıl çalışır?](docs/HOW_IT_WORKS.tr.md)** ([PDF](docs/HOW_IT_WORKS.tr.pdf)):
  güvenlik ya da Linux hakkında hiçbir şey bilmeyenler için.
- **[Vigil'in içi](docs/INTERNALS.tr.md)** ([PDF](docs/INTERNALS.tr.pdf)): Linux ve
  eBPF bilenler için; kancalar, haritalar, güven, bozulma ve gerekçeler.

Kısaca:

```text
 çekirdek ───────────────────────────────────────────────────────────────
   BPF LSM + tracepoint'ler: exec, fork, exit, connect, bind, listen,
   file_open (izlenen gizli dosyalar), socket_sendmsg (DNS, TLS ClientHello),
   mmap_file (exec engelleri), ham soketler, paket filtreleri
        │ iki halka tampon: kritik (exec, port, dosya) / toplu
        ▼
 vigil-sensor ── CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH
        │  olaylar (Unix soketi üzerinden JSON satırları)
        ▼
 vigil-core ──── yetkisiz `vigil` kullanıcısı, sıkı sandbox
   süreç ağacı · port tablosu · kural motoru (98 kural) · hakem
   (korunan varlıklar, tavanlar, hız sınırları, gölge mod) · karar günlüğü
        │  onaylanan eylemler
        ▼
 vigil-responder ── root; yalnızca core'un istediğini yapar, geri alma kaydı tutar
   dondur/öldür (cgroup v2) · exec/bind engeli (BPF map) · nftables engelleri
```

- **Kararlar çekirdeğin çözdüğü bilgiye dayanır** (dosya kimliği, yol, soket
  adresi). Süreç adı ya da `argv[0]` hiçbir programı güvenilir yapmaz. Komut
  satırı tespit için kullanılır, muafiyet için kullanılmaz.
- **Karar veren kısmın yetkisi yoktur.** `vigil-core` capability'siz ve ağsız
  çalışır. Yalnızca `vigil-responder` root'tur ve sabit bir eylem listesini kabul eder.
- **Bulgu ile eylem arasında hakem vardır**: korunan süreçler, profil tavanı
  (masaüstü ya da sunucu), hız sınırları, gölge mod.
- **Çekirdekte hiçbir şey sabitlenmez.** Sensör durursa engelleri de kalkar.
- **Hiçbir kararı dil modeli vermez.** Denetlenen küçük bir dilde yazılmış 98
  kural vardır; her birini okuyabilir, değiştirebilir, kapatabilirsiniz.

Nelere tepki verdiği, bütün komutlar ve ayarlar: [kullanım kılavuzu](docs/GUIDE.tr.md).
Henüz var olmayan kısımları da içeren uzun vadeli tasarım: [DESIGN.md](DESIGN.md)
(İngilizce). Araştırma notları: [ARASTIRMA.md](ARASTIRMA.md).

### Deneyin

Önce sanal makinede deneyin. Gerekenler: x86_64 üzerinde BPF LSM'i açık Linux
6.1 ya da yenisi (`/sys/kernel/security/lsm` içinde `bpf`; yoksa çekirdek
satırındaki `lsm=` listesine ekleyin), BTF, cgroup v2, systemd. Derlemek için
kararlı Rust, clang 18 ya da yenisi, libbpf başlık dosyaları ve bpftool.

```bash
git clone https://github.com/OmerFirig/vigil.git && cd vigil
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
target/x86_64-unknown-linux-musl/release/vigil doctor   # her satır ok demeli
sudo packaging/install.sh --profile desktop             # ya da --profile server
```

Oturumu kapatıp açın (kurulum sizi `vigil-view` grubuna ekler), sonra:

```bash
vigil status          # mode: shadow
vigil tui --tr        # canlı görünüm
vigil report          # ne yapardı, olası yanlış alarmlar
```

`sudo vigil panic-off` her eylemi geri alır ve gölge moda döner. Çekirdek
satırındaki `vigil.disable=1` Vigil'i açılışta kapalı tutar.
`sudo packaging/uninstall.sh --purge` kaldırır.

### Bilinen sınırlar

- Çekirdeği ele geçiren ya da çekirdek modülü yükleyebilen saldırgan Vigil'i yener.
- Root, `systemctl stop` ile durdurabilir; bu engellenmez, bildirilir.
- Yanıtların çoğu saldırının ilk adımından sonra gelir: dondurulmadan önce
  program başlamış ya da yaklaşık 20 dosya şifrelenmiş olur.
- Kendini anonim belleğe yükleyen kod engellenmez, dondurulur.
- DNS over HTTPS/TLS, QUIC, DNS cevapları ve proxy üzerinden TLS'in adı görülmez.
- Flatpak ve Snap içindeki tarayıcı profilleri izlenmez.
- İmzalı sürüm ve paket henüz yok. Ayrıştırıcılar aylarca değil, bir gece
  fuzzing gördü ([nasıl](fuzz/README.md), İngilizce).

Nedenleriyle birlikte: [tehdit modeli](docs/THREAT_MODEL.tr.md). Tetragon, Falco,
KubeArmor ve diğerlerinden farkı ve ne zaman onları seçmeniz gerektiği:
[karşılaştırma](docs/COMPARISON.md) (İngilizce). eBPF'in beklendiği gibi
davranmadığı yerler: [çekirdek notları](docs/KERNEL_NOTES.md) (İngilizce).
Maliyeti: [ölçümler](docs/OVERHEAD.md) (İngilizce).

### Testler

```bash
cargo test --workspace         # 859 test, root gerekmez
vm/provision.sh debian13       # bir kez: VM imajını hazırlar
vm/run-tests.sh debian13       # tek kullanımlık QEMU VM'de 87 betik
```

VM betikleri taklit saldırıları uygulama modunda çalıştırır; her birinin
durdurulduğunu, açıklandığını ve geri alındığını denetler. Debian 12 ve 13,
Ubuntu 24.04, Fedora 45 ve Arch'ta çalıştırılır. Testler, sınadıkları kodla
birlikte yazıldı: kodun amaçlananı yaptığını gösterirler, amacın doğru olduğunu değil.

### Lisans

[Apache-2.0](LICENSE). `crates/vigil-ebpf/` içindeki eBPF programları, çekirdek
GPL uyumlu lisans istediği için [GPL-2.0-or-later](LICENSES/GPL-2.0-or-later.txt).
Ayrıntı: [NOTICE](NOTICE).
