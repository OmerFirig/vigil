// SPDX-License-Identifier: Apache-2.0
//! `vigil audit`: weak settings of this machine, each with a way to fix it
//! (DESIGN §8.6). Reads only; changes nothing and runs nothing but
//! `sshd -T`, which prints sshd's settings.

use crate::render::escape_untrusted;
use serde::Serialize;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Weight {
    Low = 1,
    Medium = 3,
    High = 6,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Good,
    Weak,
    /// Could not be looked at (mostly: needs root). Never counted as good.
    Unknown,
}

/// (English, Turkish)
type Text = (&'static str, &'static str);

#[derive(Serialize, Clone, Debug)]
pub struct Check {
    pub id: &'static str,
    pub state: State,
    pub weight: Weight,
    /// What is weak, or would be.
    pub title: Text,
    pub why: Text,
    /// What was found: names from the machine, escape before printing.
    pub found: String,
    /// Commands to fix it, or advice when no command does.
    pub fix: Text,
}

fn check(id: &'static str, weight: Weight, weak: Option<bool>, found: impl Into<String>, title: Text, why: Text, fix: Text) -> Check {
    let state = match weak {
        Some(true) => State::Weak,
        Some(false) => State::Good,
        None => State::Unknown,
    };
    Check { id, state, weight, title, why, found: found.into(), fix }
}

fn at(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

fn text(root: &Path, rel: &str) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(at(root, rel)).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut s = Vec::new();
    f.take(1 << 20).read_to_end(&mut s).ok()?;
    Some(String::from_utf8_lossy(&s).into_owned())
}

fn enabled(root: &Path, units: &[&str]) -> bool {
    ["multi-user.target.wants", "sockets.target.wants", "sysinit.target.wants", "basic.target.wants", "network-pre.target.wants"]
        .iter()
        .any(|d| units.iter().any(|u| std::fs::symlink_metadata(at(root, &format!("/etc/systemd/system/{d}/{u}"))).is_ok()))
}

/// The last word on `key` in the output of `sshd -T`.
fn ssh_value<'a>(t: &'a str, key: &str) -> Option<&'a str> {
    t.lines().find_map(|l| l.split_once(' ').filter(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.trim()))
}

fn ssh(root: &Path, effective: Option<&str>, out: &mut Vec<Check>) {
    if !enabled(root, &["sshd.service", "ssh.service", "sshd.socket", "ssh.socket"]) {
        return;
    }
    let is = |key: &str, bad: &str| effective.and_then(|t| ssh_value(t, key)).map(|v| (v == bad, format!("{key} {v}")));
    let mut add = |id, weight, key, bad, title, why, fix| {
        let v = is(key, bad);
        out.push(check(id, weight, v.as_ref().map(|v| v.0), v.map(|v| v.1).unwrap_or_default(), title, why, fix));
    };
    add(
        "ssh_password",
        Weight::High,
        "passwordauthentication",
        "yes",
        ("SSH accepts passwords", "SSH parola ile girişi kabul ediyor"),
        ("Bots guess passwords all day. A key cannot be guessed.", "Botlar gün boyu parola dener. Anahtar tahmin edilemez."),
        (
            "First from your other computer: ssh-copy-id USER@THIS-MACHINE, and log in with the key once. Then:\necho 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/10-hardening.conf && sudo sshd -t && { sudo systemctl reload sshd || sudo systemctl reload ssh; }",
            "Önce diğer bilgisayarınızdan: ssh-copy-id KULLANICI@BU-MAKİNE, sonra anahtarla bir kez giriş yapın. Ardından:\necho 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/10-hardening.conf && sudo sshd -t && { sudo systemctl reload sshd || sudo systemctl reload ssh; }",
        ),
    );
    const ROOT: Text = ("root may log in over SSH with a password", "root SSH ile parola kullanarak girebiliyor");
    add(
        "ssh_root",
        Weight::High,
        "permitrootlogin",
        "yes",
        ROOT,
        ("Every attacker knows the name of this account.", "Her saldırgan bu hesabın adını bilir."),
        (
            "echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/11-hardening.conf && sudo sshd -t && { sudo systemctl reload sshd || sudo systemctl reload ssh; }",
            "echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/11-hardening.conf && sudo sshd -t && { sudo systemctl reload sshd || sudo systemctl reload ssh; }",
        ),
    );
    add(
        "ssh_empty_password",
        Weight::High,
        "permitemptypasswords",
        "yes",
        ("SSH accepts accounts without a password", "SSH parolasız hesapları kabul ediyor"),
        ("Anybody can log in.", "Herkes giriş yapabilir."),
        ("Remove PermitEmptyPasswords from /etc/ssh/sshd_config", "/etc/ssh/sshd_config içinden PermitEmptyPasswords satırını silin"),
    );
}

fn accounts(root: &Path, out: &mut Vec<Check>) {
    let shadow = text(root, "/etc/shadow");
    let empty = shadow.as_deref().map(|t| t.lines().filter_map(|l| l.split_once(':')).filter(|(_, r)| r.starts_with(':')).map(|(u, _)| u.to_string()).collect::<Vec<_>>());
    out.push(check(
        "empty_password",
        Weight::High,
        empty.as_ref().map(|e| !e.is_empty()),
        empty.unwrap_or_default().join(", "),
        ("Accounts without a password", "Parolasız hesaplar"),
        ("Anybody at the keyboard, and any program, can become this user.", "Klavye başındaki herkes ve her program bu kullanıcı olabilir."),
        ("sudo passwd USER", "sudo passwd KULLANICI"),
    ));
    let mut files = vec![at(root, "/etc/sudoers")];
    let dir = std::fs::read_dir(at(root, "/etc/sudoers.d"));
    // sudo itself skips names with a dot or a tilde at the end.
    let readable = dir.is_ok() && std::fs::File::open(&files[0]).is_ok();
    files.extend(dir.into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| !n.contains('.') && !n.ends_with('~'))));
    let mut free = Vec::new();
    for f in &files {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            let last = l.rsplit(':').next().unwrap_or("").trim();
            if l.contains("NOPASSWD:") && last.split(',').any(|c| c.trim() == "ALL") {
                free.push(l.split_whitespace().next().unwrap_or("").to_string());
            }
        }
    }
    out.push(check(
        "sudo_nopasswd",
        Weight::Medium,
        readable.then_some(!free.is_empty()),
        free.join(", "),
        ("sudo asks for no password", "sudo parola sormuyor"),
        ("A program that runs as this user is root at once.", "Bu kullanıcıyla çalışan her program anında root olur."),
        ("sudo visudo (and the files in /etc/sudoers.d): remove NOPASSWD", "sudo visudo (ve /etc/sudoers.d içindeki dosyalar): NOPASSWD ifadesini silin"),
    ));
    let docker = text(root, "/etc/group").and_then(|t| t.lines().find_map(|l| l.strip_prefix("docker:").map(|r| r.rsplit(':').next().unwrap_or("").to_string())));
    if let Some(m) = docker {
        out.push(check(
            "docker_group",
            Weight::Medium,
            Some(!m.trim().is_empty()),
            m,
            ("Users in the docker group", "docker grubundaki kullanıcılar"),
            ("The group is root without a password: a container can mount the whole disk.", "Bu grup parolasız root demektir: bir konteyner tüm diski bağlayabilir."),
            ("sudo gpasswd -d USER docker (then use sudo docker, rootless docker or podman)", "sudo gpasswd -d KULLANICI docker (sonra sudo docker, rootless docker ya da podman kullanın)"),
        ));
    }
    let input = text(root, "/etc/group").and_then(|t| t.lines().find_map(|l| l.strip_prefix("input:").map(|r| r.rsplit(':').next().unwrap_or("").to_string())));
    if let Some(m) = input {
        out.push(check(
            "input_group",
            Weight::Medium,
            Some(!m.trim().is_empty()),
            m,
            ("Users in the input group", "input grubundaki kullanıcılar"),
            ("Every program they start can read all that is typed, passwords too.", "Başlattıkları her program yazılan her şeyi, parolaları da, okuyabilir."),
            ("sudo gpasswd -d USER input (Wayland and X do not need it; key remappers and some overlays do)", "sudo gpasswd -d KULLANICI input (Wayland ve X için gerekmez; tuş değiştiriciler ve bazı ekran göstergeleri ister)"),
        ));
    }
    let open = text(root, "/etc/docker/daemon.json").is_some_and(|t| t.contains("tcp://") && !t.contains("tlsverify\": true") && !t.contains("tcp://127.0.0.1"));
    if open {
        out.push(check(
            "docker_tcp",
            Weight::High,
            Some(true),
            "/etc/docker/daemon.json",
            ("Docker listens on the network without TLS", "Docker ağdan TLS olmadan dinliyor"),
            ("Anybody who reaches the port is root on this machine.", "Bu porta ulaşan herkes makinede root olur."),
            ("Remove the tcp:// entry from \"hosts\" in /etc/docker/daemon.json and restart docker", "/etc/docker/daemon.json içindeki \"hosts\" listesinden tcp:// girdisini silip docker'ı yeniden başlatın"),
        ));
    }
}

struct Sysctl {
    id: &'static str,
    key: &'static str,
    weight: Weight,
    good: fn(i64) -> bool,
    title: Text,
    why: Text,
    fix: Text,
}

macro_rules! sysctl {
    ($id:literal, $key:literal, $w:ident, $good:expr, $set:literal, $title:expr, $why:expr) => {
        Sysctl {
            id: $id,
            key: $key,
            weight: Weight::$w,
            good: $good,
            title: $title,
            why: $why,
            fix: (
                concat!("echo '", $key, " = ", $set, "' | sudo tee -a /etc/sysctl.d/60-hardening.conf && sudo sysctl --system"),
                concat!("echo '", $key, " = ", $set, "' | sudo tee -a /etc/sysctl.d/60-hardening.conf && sudo sysctl --system"),
            ),
        }
    };
}

const SYSCTLS: &[Sysctl] = &[
    sysctl!("symlinks", "fs.protected_symlinks", High, |v| v == 1, "1", ("Links in /tmp can mislead programs", "/tmp içindeki bağlantılar programları yanıltabilir"), ("An old way to become root.", "Root olmanın eski bir yolu.")),
    sysctl!("hardlinks", "fs.protected_hardlinks", High, |v| v == 1, "1", ("Hard links to files of others", "Başkalarının dosyalarına sabit bağlantı kurulabiliyor"), ("An old way to become root.", "Root olmanın eski bir yolu.")),
    sysctl!("ptrace", "kernel.yama.ptrace_scope", Medium, |v| v >= 1, "1", ("Programs may read each other's memory", "Programlar birbirinin belleğini okuyabiliyor"), ("One bad program takes the passwords out of the browser.", "Tek bir kötü program, tarayıcıdaki parolaları alabilir.")),
    sysctl!("bpf", "kernel.unprivileged_bpf_disabled", Medium, |v| v >= 1, "2", ("Every user may load BPF programs", "Her kullanıcı BPF programı yükleyebiliyor"), ("Many kernel holes of the last years began there.", "Son yıllardaki birçok çekirdek açığı buradan başladı.")),
    sysctl!("coredump", "fs.suid_dumpable", Medium, |v| v != 1, "0", ("Crashes of privileged programs are written to disk", "Yetkili programların çökme dökümü diske yazılıyor"), ("The dump may hold secrets.", "Dökümde gizli veriler olabilir.")),
    sysctl!("kptr", "kernel.kptr_restrict", Low, |v| v >= 1, "1", ("Kernel addresses are shown", "Çekirdek adresleri gösteriliyor"), ("They make kernel exploits easier.", "Çekirdek açıklarının kullanılmasını kolaylaştırır.")),
    sysctl!("dmesg", "kernel.dmesg_restrict", Low, |v| v == 1, "1", ("Every user may read the kernel log", "Çekirdek günlüğünü her kullanıcı okuyabiliyor"), ("It makes kernel exploits easier.", "Çekirdek açıklarının kullanılmasını kolaylaştırır.")),
    sysctl!("perf", "kernel.perf_event_paranoid", Low, |v| v >= 2, "2", ("Every user may measure the kernel", "Her kullanıcı çekirdeği ölçebiliyor"), ("It makes kernel exploits easier.", "Çekirdek açıklarının kullanılmasını kolaylaştırır.")),
    sysctl!("userfaultfd", "vm.unprivileged_userfaultfd", Low, |v| v == 0, "0", ("Every user may stop the kernel at a page fault", "Her kullanıcı çekirdeği sayfa hatasında durdurabiliyor"), ("It makes kernel exploits easier.", "Çekirdek açıklarının kullanılmasını kolaylaştırır.")),
    sysctl!("ldisc", "dev.tty.ldisc_autoload", Low, |v| v == 0, "0", ("Every user may load old terminal drivers", "Her kullanıcı eski uçbirim sürücülerini yükletebiliyor"), ("Several kernel holes were in them.", "Birçok çekirdek açığı bu sürücülerdeydi.")),
];

fn kernel(root: &Path, release: &str, out: &mut Vec<Check>) {
    for s in SYSCTLS {
        // A setting this kernel does not have is no weakness.
        let p = at(root, &format!("/proc/sys/{}", s.key.replace('.', "/")));
        match std::fs::read_to_string(&p) {
            Ok(t) => {
                let v = t.trim().parse::<i64>().ok();
                out.push(check(s.id, s.weight, v.map(|v| !(s.good)(v)), format!("{} = {}", s.key, t.trim()), s.title, s.why, s.fix));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => out.push(check(s.id, s.weight, None, s.key, s.title, s.why, s.fix)),
            Err(_) => {}
        }
    }
    let gone = !release.is_empty() && !["/lib/modules", "/usr/lib/modules"].iter().any(|d| at(root, &format!("{d}/{release}")).exists());
    out.push(check(
        "reboot",
        Weight::Medium,
        Some(gone || at(root, "/run/reboot-required").exists()),
        release,
        ("A newer kernel or library waits for a restart", "Yeni çekirdek ya da kitaplık yeniden başlatmayı bekliyor"),
        ("Fixed holes stay open until then.", "Kapatılmış açıklar o zamana kadar açık kalır."),
        ("Restart the computer", "Bilgisayarı yeniden başlatın"),
    ));
}

fn updates(root: &Path, now: SystemTime, out: &mut Vec<Check>) {
    const UPDATE: Text = ("No software was updated for a month", "Bir aydır hiçbir yazılım güncellenmedi");
    const WHY: Text = ("Most attacks use holes that are already fixed.", "Saldırıların çoğu, düzeltmesi yayımlanmış açıkları kullanır.");
    let kinds: [(&str, Text); 3] = [
        ("/var/lib/pacman/local", ("sudo pacman -Syu", "sudo pacman -Syu")),
        ("/var/lib/dpkg/status", ("sudo apt update && sudo apt upgrade", "sudo apt update && sudo apt upgrade")),
        ("/usr/lib/sysimage/rpm/rpmdb.sqlite", ("sudo dnf upgrade", "sudo dnf upgrade")),
    ];
    for (p, fix) in kinds {
        let Ok(t) = std::fs::metadata(at(root, p)).and_then(|m| m.modified()) else { continue };
        let days = now.duration_since(t).unwrap_or(Duration::ZERO).as_secs() / 86_400;
        out.push(check("updates", Weight::High, Some(days >= 30), format!("{days} d"), UPDATE, WHY, fix));
        return;
    }
}

fn boot_and_disk(root: &Path, out: &mut Vec<Check>) {
    let vars = std::fs::read_dir(at(root, "/sys/firmware/efi/efivars")).into_iter().flatten().flatten();
    if let Some(v) = vars.map(|e| e.path()).find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("SecureBoot-"))) {
        // Four bytes of attributes, then the value.
        let on = std::fs::read(v).ok().and_then(|b| b.get(4).map(|b| *b == 1));
        out.push(check(
            "secure_boot",
            Weight::Low,
            on.map(|o| !o),
            "",
            ("Secure Boot is off", "Secure Boot kapalı"),
            ("Changed boot files start unnoticed. Vigil reports changes to them, but only after the start.", "Değiştirilmiş açılış dosyaları fark edilmeden çalışır. Vigil bunları bildirir, ama açılıştan sonra."),
            ("Turn it on in the firmware settings; your own keys: sbctl", "Donanım yazılımı ayarlarından açın; kendi anahtarlarınız için: sbctl"),
        ));
    }
    let Some(mounts) = text(root, "/proc/mounts") else { return };
    let Some(dev) = mounts.lines().rev().find_map(|l| {
        let mut f = l.split(' ');
        let d = f.next()?;
        (f.next()? == "/").then(|| d.to_string())
    }) else {
        return;
    };
    if !dev.starts_with("/dev/") {
        return;
    }
    let name = std::fs::canonicalize(at(root, &dev)).ok().and_then(|p| Some(p.file_name()?.to_str()?.to_string())).unwrap_or_else(|| dev.trim_start_matches("/dev/").to_string());
    let laptop = std::fs::read_dir(at(root, "/sys/class/power_supply")).into_iter().flatten().flatten().any(|e| e.file_name().to_string_lossy().starts_with("BAT"));
    out.push(check(
        "disk_encryption",
        if laptop { Weight::Medium } else { Weight::Low },
        Some(!encrypted(root, &name, 0)),
        dev,
        ("The disk is not encrypted", "Disk şifreli değil"),
        ("Who has the disk has every file, whatever the password.", "Diski eline geçiren, parola ne olursa olsun her dosyayı okur."),
        ("Only with a new installation, or cryptsetup reencrypt after a full backup", "Yalnızca yeni kurulumla ya da tam yedekten sonra cryptsetup reencrypt ile"),
    ));
}

/// Is there a dm-crypt device below this one (LVM on LUKS and the like)?
fn encrypted(root: &Path, dev: &str, depth: usize) -> bool {
    let d = at(root, &format!("/sys/class/block/{dev}"));
    std::fs::read_to_string(d.join("dm/uuid")).is_ok_and(|u| u.starts_with("CRYPT-"))
        || depth < 6 && std::fs::read_dir(d.join("slaves")).into_iter().flatten().flatten().any(|e| encrypted(root, &e.file_name().to_string_lossy(), depth + 1))
}

fn network(root: &Path, out: &mut Vec<Check>) {
    let on = enabled(root, &["ufw.service", "firewalld.service", "nftables.service", "iptables.service"]);
    out.push(check(
        "firewall",
        Weight::Medium,
        Some(!on),
        "",
        ("No firewall is switched on", "Hiçbir güvenlik duvarı açık değil"),
        ("A service that opens a port is open to the network. (Vigil closes risky ports, but only what it knows.)", "Port açan her servis ağa açık olur. (Vigil riskli portları kapatır, ama yalnızca bildiklerini.)"),
        ("Install ufw. With SSH in use first: sudo ufw allow ssh. Then: sudo ufw enable && sudo systemctl enable ufw", "ufw kurun. SSH kullanıyorsanız önce: sudo ufw allow ssh. Sonra: sudo ufw enable && sudo systemctl enable ufw"),
    ));
}

fn files(root: &Path, out: &mut Vec<Check>) {
    let mode = |p: &str| std::fs::metadata(at(root, p)).ok().map(|m| m.permissions().mode());
    let open: Vec<&str> = ["/etc/shadow", "/etc/gshadow"].into_iter().filter(|p| mode(p).is_some_and(|m| m & 0o007 != 0)).collect();
    out.push(check(
        "shadow_mode",
        Weight::High,
        Some(!open.is_empty()),
        open.join(", "),
        ("Password hashes are readable by everybody", "Parola özetlerini herkes okuyabiliyor"),
        ("They can be guessed at leisure.", "Rahatça kırılmaya çalışılabilir."),
        ("sudo chmod o-rwx /etc/shadow /etc/gshadow", "sudo chmod o-rwx /etc/shadow /etc/gshadow"),
    ));
    // A program placed there runs as whoever types its name, root too.
    let dirs = ["/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/etc/systemd/system", "/etc/cron.d", "/etc/profile.d"];
    let bad: Vec<&str> = dirs.into_iter().filter(|p| std::fs::metadata(at(root, p)).is_ok_and(|m| m.mode() & 0o002 != 0 || (root == Path::new("/") && m.uid() != 0))).collect();
    out.push(check(
        "path_writable",
        Weight::High,
        Some(!bad.is_empty()),
        bad.join(", "),
        ("System directories that users may write to", "Kullanıcıların yazabildiği sistem dizinleri"),
        ("Any program can plant a command that root runs later.", "Her program, sonradan root'un çalıştıracağı bir komut yerleştirebilir."),
        ("sudo chown root:root DIRECTORY && sudo chmod 755 DIRECTORY", "sudo chown root:root DİZİN && sudo chmod 755 DİZİN"),
    ));
    let homes: Vec<String> = text(root, "/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let h = f.get(5)?;
            ((1000..60000).contains(&uid) && mode(h)? & 0o005 != 0).then(|| h.to_string())
        })
        .collect();
    out.push(check(
        "home_mode",
        Weight::Low,
        Some(!homes.is_empty()),
        homes.join(", "),
        ("Home directories open to other users", "Ev dizinleri diğer kullanıcılara açık"),
        ("Services and other accounts can list and read files there.", "Servisler ve diğer hesaplar buradaki dosyaları görebilir."),
        ("chmod 750 ~", "chmod 750 ~"),
    ));
}

/// A private key that opens without a passphrase.
fn open_key(t: &str) -> bool {
    let Some((_, rest)) = t.split_once("-----BEGIN ") else { return false };
    match rest.split_once(" KEY-----") {
        // "openssh-key-v1", then the cipher: "none".
        Some(("OPENSSH PRIVATE", body)) => body.trim_start().starts_with("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"),
        Some((kind, body)) => kind.ends_with("PRIVATE") && !kind.starts_with("ENCRYPTED") && !body.contains("ENCRYPTED"),
        None => false,
    }
}

/// Files that hold a password or token as plain text, and what shows it.
const TOKENS: &[(&str, &str)] = &[
    (".git-credentials", "://"),
    (".netrc", "password"),
    (".npmrc", "_authToken="),
    (".npmrc", "_password="),
    (".pypirc", "password"),
    (".aws/credentials", "aws_secret_access_key"),
    (".docker/config.json", "\"auth\":"),
];

fn secrets(root: &Path, out: &mut Vec<Check>) {
    // Only root sees every home; vigil's own rules know this program.
    let looked = text(root, "/etc/shadow").is_some();
    let (mut keys, mut tokens) = (Vec::new(), Vec::new());
    let homes = text(root, "/etc/passwd").unwrap_or_default();
    for h in homes.lines().filter(|_| looked).filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let uid: u32 = f.get(2)?.parse().ok()?;
        (uid == 0 || (1000..60000).contains(&uid)).then(|| f.get(5).copied()).flatten()
    }) {
        let read = |rel: &str| crate::scan::read_small(&at(root, &format!("{h}/{rel}"))).unwrap_or_default();
        let mut names: Vec<String> = std::fs::read_dir(at(root, &format!("{h}/.ssh"))).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
        names.sort();
        // The secret of an `_sk` key is in the stick, not in the file.
        for n in names.iter().filter(|n| !n.ends_with("_sk")) {
            if open_key(&read(&format!(".ssh/{n}"))) {
                keys.push(format!("{h}/.ssh/{n}"));
            }
        }
        for (f, mark) in TOKENS {
            let p = format!("{h}/{f}");
            if !tokens.contains(&p) && read(f).contains(mark) {
                tokens.push(p);
            }
        }
    }
    out.push(check(
        "ssh_key_open",
        Weight::Medium,
        looked.then_some(!keys.is_empty()),
        keys.join(", "),
        ("SSH keys without a passphrase", "Parolasız SSH anahtarları"),
        ("Who copies the file can log in with it.", "Dosyayı kopyalayan herkes onunla giriş yapabilir."),
        ("ssh-keygen -p -f FILE (ssh-agent asks once per session)", "ssh-keygen -p -f DOSYA (ssh-agent oturum başına bir kez sorar)"),
    ));
    out.push(check(
        "tokens_open",
        Weight::Low,
        looked.then_some(!tokens.is_empty()),
        tokens.join(", "),
        ("Passwords and tokens in plain files", "Düz metin dosyalarda parola ve erişim anahtarları"),
        ("Programs that steal look there first.", "Hırsız programlar önce buralara bakar."),
        (
            "Keep them in the keyring (git: credential.helper libsecret; docker: credsStore), use short-lived logins (aws sso login), delete what you no longer need",
            "Anahtarlıkta saklayın (git: credential.helper libsecret; docker: credsStore), kısa ömürlü giriş kullanın (aws sso login), gerekmeyeni silin",
        ),
    ));
}

/// What is known of Vigil itself: mode and downloaded lists.
pub struct Vigil {
    /// None: core does not answer.
    pub mode: Option<String>,
    /// Age of the newest downloaded list.
    pub lists: Option<Duration>,
}

fn vigil(root: &Path, v: &Vigil, out: &mut Vec<Check>) {
    out.push(check(
        "vigil_runs",
        Weight::High,
        Some(v.mode.is_none()),
        "",
        ("Vigil does not run", "Vigil çalışmıyor"),
        ("Nothing is watched.", "Hiçbir şey izlenmiyor."),
        ("sudo systemctl start vigil-core vigil-sensor vigil-responder", "sudo systemctl start vigil-core vigil-sensor vigil-responder"),
    ));
    if let Some(m) = &v.mode {
        out.push(check(
            "vigil_shadow",
            Weight::Medium,
            Some(m == "shadow"),
            m.as_str(),
            ("Vigil only watches (shadow mode)", "Vigil yalnızca izliyor (gölge mod)"),
            ("It writes down what it would stop, but stops nothing.", "Neyi durduracağını yazar, ama hiçbir şeyi durdurmaz."),
            ("After some days without wrong alarms: sudo vigil mode enforce", "Birkaç gün yanlış alarm çıkmazsa: sudo vigil mode enforce"),
        ));
    }
    out.push(check(
        "vigil_lists",
        Weight::Low,
        Some(v.lists.is_none_or(|a| a > Duration::from_secs(14 * 86_400))),
        v.lists.map(|a| format!("{} d", a.as_secs() / 86_400)).unwrap_or_default(),
        ("The lists of known malware are missing or old", "Bilinen zararlı yazılım listeleri yok ya da eski"),
        ("New malware is not on an old list; without one only Vigil's own few signatures are used.", "Eski listede yeni zararlılar bulunmaz; liste yoksa yalnızca Vigil'in kendi birkaç imzası kullanılır."),
        ("sudo vigil signatures update", "sudo vigil signatures update"),
    ));
    if at(root, "/etc/systemd/system/vigil-execgate.service").exists() {
        out.push(check(
            "vigil_gate",
            Weight::Low,
            Some(!enabled(root, &["vigil-execgate.service"])),
            "",
            ("Listed malware may start before Vigil stops it", "Listedeki zararlı, Vigil durdurana kadar başlayabiliyor"),
            ("It runs for some milliseconds. With the gate every start waits for the check: 0.2 s at most, once per file.", "Birkaç milisaniye çalışır. Kapı açıkken her başlangıç denetimi bekler: en çok 0,2 sn, dosya başına bir kez."),
            ("sudo systemctl enable --now vigil-execgate", "sudo systemctl enable --now vigil-execgate"),
        ));
    }
    let btrfs = text(root, "/proc/mounts").is_some_and(|t| t.lines().any(|l| matches!(l.split(' ').collect::<Vec<_>>()[..], [_, "/home", "btrfs", ..])));
    if btrfs && at(root, "/etc/systemd/system/vigil-snapshot.timer").exists() {
        let on = std::fs::symlink_metadata(at(root, "/etc/systemd/system/timers.target.wants/vigil-snapshot.timer")).is_ok();
        out.push(check(
            "vigil_snapshots",
            Weight::Low,
            Some(!on),
            "",
            ("No snapshots of /home", "/home için anlık görüntü alınmıyor"),
            ("After ransomware or a wrong rm, files come back only from a backup.", "Fidye yazılımından ya da yanlış bir rm komutundan sonra dosyalar yalnızca yedekten geri gelir."),
            ("sudo vigil snapshots take && sudo systemctl enable --now vigil-snapshot.timer", "sudo vigil snapshots take && sudo systemctl enable --now vigil-snapshot.timer"),
        ));
    }
}

pub fn sshd_settings() -> Option<String> {
    ["/usr/sbin/sshd", "/usr/bin/sshd"].iter().find(|p| Path::new(p).exists()).and_then(|p| {
        let o = std::process::Command::new(p).arg("-T").stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    })
}

/// This machine, as far as the caller may look.
pub fn here(socket: &Path, root: bool) -> Vec<Check> {
    use vigil_proto::ipc::{read_msg, FromCore, Mode, ToCore};
    let status = crate::client::open_one_shot(socket, &ToCore::Status, Some(Duration::from_secs(5))).and_then(|mut r| Ok(read_msg::<_, FromCore>(&mut r)?));
    let mode = match status {
        Ok(Some(FromCore::Status { status })) => Some(if status.mode == Mode::Shadow { "shadow" } else { "enforce" }.to_string()),
        _ => None,
    };
    let etc = Path::new(crate::scan::ETC);
    let lists = crate::feeds::load(etc).ok().and_then(|f| f.feed.iter().filter_map(|x| Some(crate::feeds::state(Path::new(crate::feeds::DATA), &x.name)?.1)).min());
    let sshd = if root { sshd_settings() } else { None };
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    audit(Path::new("/"), SystemTime::now(), sshd.as_deref(), release.trim(), Some(&Vigil { mode, lists }))
}

pub fn audit(root: &Path, now: SystemTime, sshd: Option<&str>, release: &str, v: Option<&Vigil>) -> Vec<Check> {
    let mut out = Vec::new();
    ssh(root, sshd, &mut out);
    accounts(root, &mut out);
    updates(root, now, &mut out);
    network(root, &mut out);
    files(root, &mut out);
    secrets(root, &mut out);
    kernel(root, release, &mut out);
    boot_and_disk(root, &mut out);
    if let Some(v) = v {
        vigil(root, v, &mut out);
    }
    let rank = |s: State| match s {
        State::Weak => 0,
        State::Unknown => 1,
        State::Good => 2,
    };
    out.sort_by_key(|c| (rank(c.state), std::cmp::Reverse(c.weight)));
    out
}

/// 0 to 100 by weight, over what could be looked at.
pub fn score(c: &[Check]) -> u32 {
    let sum = |s: State| c.iter().filter(|c| c.state == s).map(|c| c.weight as u32).sum::<u32>();
    let (good, weak) = (sum(State::Good), sum(State::Weak));
    (good * 100).checked_div(good + weak).unwrap_or(0)
}

pub fn render(c: &[Check], tr: bool) -> String {
    let t = |x: Text| if tr { x.1 } else { x.0 };
    let count = |s| c.iter().filter(|c| c.state == s).count();
    let mut out = String::new();
    for x in c.iter().filter(|c| c.state == State::Weak) {
        let w = match (x.weight, tr) {
            (Weight::High, false) => "HIGH",
            (Weight::High, true) => "ÖNEMLİ",
            (Weight::Medium, false) => "MEDIUM",
            (Weight::Medium, true) => "ORTA",
            (Weight::Low, false) => "LOW",
            (Weight::Low, true) => "DÜŞÜK",
        };
        out.push_str(&format!("[{w}] {}", t(x.title)));
        if !x.found.is_empty() {
            out.push_str(&format!(" ({})", escape_untrusted(&x.found)));
        }
        out.push_str(&format!("\n    {}\n", t(x.why)));
        for l in t(x.fix).lines() {
            out.push_str(&format!("    > {l}\n"));
        }
    }
    let unknown: Vec<&str> = c.iter().filter(|c| c.state == State::Unknown).map(|c| c.id).collect();
    if !unknown.is_empty() {
        let l = unknown.join(", ");
        out.push_str(&if tr { format!("Bakılamadı (sudo ile deneyin): {l}\n") } else { format!("Not looked at (try with sudo): {l}\n") });
    }
    let (g, w, s) = (count(State::Good), count(State::Weak), score(c));
    out.push_str(&if tr { format!("{g} ayar iyi, {w} ayar zayıf. Puan: {s}/100\n") } else { format!("{g} settings good, {w} weak. Score: {s}/100\n") });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let r = std::env::temp_dir().join(format!("vigil-audit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        for (p, t) in files {
            let p = at(&r, p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        }
        r
    }

    fn weak(c: &[Check]) -> Vec<&str> {
        c.iter().filter(|c| c.state == State::Weak).map(|c| c.id).collect()
    }

    #[test]
    fn a_careless_machine_and_a_careful_one() {
        let bad = machine(
            "bad",
            &[
                ("/etc/systemd/system/multi-user.target.wants/sshd.service", ""),
                ("/etc/shadow", "root:$y$x:1::::::\nbob::1::::::\nbin:!*:1::::::\n"),
                ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n# x ALL=(ALL) NOPASSWD: ALL\nbob ALL=(ALL) NOPASSWD: ALL\nann ALL=(ALL) NOPASSWD: /usr/bin/pacman\n"),
                ("/etc/sudoers.d/README", ""),
                ("/etc/sudoers.d/off.bak", "eve ALL=(ALL) NOPASSWD: ALL\n"),
                ("/etc/group", "docker:x:9:bob\ninput:x:8:bob\n"),
                ("/etc/docker/daemon.json", "{\"hosts\": [\"tcp://0.0.0.0:2375\"]}"),
                ("/proc/sys/kernel/yama/ptrace_scope", "0\n"),
                ("/proc/sys/fs/protected_symlinks", "1\n"),
                ("/proc/mounts", "/dev/sda1 / ext4 rw 0 0\n"),
                ("/usr/lib/modules/6.0/x", ""),
                ("/var/lib/dpkg/status", ""),
            ],
        );
        std::fs::set_permissions(at(&bad, "/etc/shadow"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let later = SystemTime::now() + Duration::from_secs(40 * 86_400);
        let c = audit(&bad, later, Some("port 22\npermitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\n"), "5.9", None);
        let w = weak(&c);
        for id in ["ssh_password", "ssh_root", "empty_password", "sudo_nopasswd", "docker_group", "input_group", "docker_tcp", "ptrace", "updates", "firewall", "shadow_mode", "reboot", "disk_encryption"] {
            assert!(w.contains(&id), "{id}: {w:?}");
        }
        assert!(!w.contains(&"symlinks") && !w.contains(&"ssh_empty_password"));
        assert_eq!(c.iter().find(|c| c.id == "sudo_nopasswd").unwrap().found, "bob");
        assert!(c[0].weight == Weight::High && score(&c) < 40, "{}", score(&c));

        let good = machine(
            "good",
            &[
                ("/etc/systemd/system/multi-user.target.wants/nftables.service", ""),
                ("/etc/shadow", "root:!:1::::::\n"),
                ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n"),
                ("/etc/sudoers.d/README", ""),
                ("/proc/mounts", "/dev/dm-1 / ext4 rw 0 0\n"),
                ("/sys/class/block/dm-1/slaves/dm-0/x", ""),
                ("/sys/class/block/dm-0/dm/uuid", "CRYPT-LUKS2-abc"),
                ("/usr/lib/modules/6.0/x", ""),
                ("/var/lib/pacman/local/x/desc", ""),
            ],
        );
        std::fs::set_permissions(at(&good, "/etc/shadow"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let v = Vigil { mode: Some("enforce".into()), lists: Some(Duration::from_secs(86_400)) };
        let c = audit(&good, SystemTime::now(), None, "6.0", Some(&v));
        assert_eq!((weak(&c), score(&c)), (vec![], 100));
        for r in [bad, good] {
            std::fs::remove_dir_all(r).unwrap();
        }
    }

    #[test]
    fn what_vigil_itself_could_do_better() {
        let unit = "/etc/systemd/system";
        let files = [("vigil-execgate.service", ""), ("vigil-snapshot.timer", "")].map(|(n, t)| (format!("{unit}/{n}"), t));
        let mut files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (p.as_str(), *t)).collect();
        files.push(("/proc/mounts", "/dev/x / btrfs rw 0 0\n/dev/x /home btrfs rw 0 0\n"));
        let r = machine("self", &files);
        let look = |lists: Option<u64>| {
            let mut out = Vec::new();
            vigil(&r, &Vigil { mode: Some("enforce".into()), lists: lists.map(|d| Duration::from_secs(d * 86_400)) }, &mut out);
            weak(&out).into_iter().map(String::from).collect::<Vec<_>>()
        };
        assert_eq!(look(None), ["vigil_lists", "vigil_gate", "vigil_snapshots"]);
        for (d, f) in [("multi-user.target.wants", "vigil-execgate.service"), ("timers.target.wants", "vigil-snapshot.timer")] {
            std::fs::create_dir_all(at(&r, &format!("{unit}/{d}"))).unwrap();
            std::fs::write(at(&r, &format!("{unit}/{d}/{f}")), "").unwrap();
        }
        assert_eq!((look(Some(20)), look(Some(2))), (vec!["vigil_lists".to_string()], vec![]));
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn keys_and_tokens_that_lie_open() {
        let user = |h: &str| format!("{h}:x:1000:1000::/home/{h}:/bin/sh\n");
        let r = machine(
            "keys",
            &[
                ("/etc/shadow", "root:!:1::::::\n"),
                ("/etc/passwd", &(user("ann") + &user("bob"))),
                ("/home/ann/.ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n"),
                ("/home/ann/.ssh/id_ed25519.pub", "ssh-ed25519 AAAA"),
                ("/home/ann/.ssh/id_ed25519_sk", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n"),
                ("/home/ann/.git-credentials", "https://ann:x@example.com\n"),
                ("/home/ann/.npmrc", "//registry.example/:_authToken=x\n"),
                ("/home/bob/.ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI\n"),
                ("/home/bob/.ssh/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"),
                ("/home/bob/.npmrc", "loglevel=warn\n"),
            ],
        );
        let c = audit(&r, SystemTime::now(), None, "", None);
        let found = |id: &str| c.iter().find(|c| c.id == id).map(|c| (c.state, c.found.clone())).unwrap();
        assert_eq!(found("ssh_key_open"), (State::Weak, "/home/ann/.ssh/id_ed25519".into()));
        assert_eq!(found("tokens_open"), (State::Weak, "/home/ann/.git-credentials, /home/ann/.npmrc".into()));
        // A user sees no other user's files: not called good.
        std::fs::remove_file(at(&r, "/etc/shadow")).unwrap();
        let c = audit(&r, SystemTime::now(), None, "", None);
        assert_eq!(c.iter().find(|c| c.id == "ssh_key_open").unwrap().state, State::Unknown);
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn what_cannot_be_read_is_not_called_good() {
        let r = machine("unread", &[("/etc/systemd/system/multi-user.target.wants/ssh.service", "")]);
        let c = audit(&r, SystemTime::now(), None, "", None);
        let state = |id: &str| c.iter().find(|c| c.id == id).unwrap().state;
        assert_eq!([state("ssh_password"), state("empty_password"), state("sudo_nopasswd")], [State::Unknown; 3]);
        let t = render(&c, false);
        assert!(t.contains("Not looked at (try with sudo): ") && t.contains("ssh_password"), "{t}");
        assert!(render(&c, true).contains("Puan"));
        std::fs::remove_dir_all(r).unwrap();
    }
}
