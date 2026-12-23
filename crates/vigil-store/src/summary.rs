// SPDX-License-Identifier: Apache-2.0
//! Template summaries in English and Turkish (DESIGN §11.1). No language
//! model: one phrase per rule id and per action.

use serde::{Deserialize, Serialize};
use vigil_arbiter::ActionKind;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub en: String,
    pub tr: String,
}

/// (English, Turkish) phrase for a built-in rule id; unknown ids get a generic phrase.
pub fn rule_phrase(id: &str) -> (String, String) {
    let (en, tr) = match id {
        "server_spawns_shell" => ("A server process started a shell", "Bir sunucu süreci kabuk başlattı"),
        "app_server_spawns_shell" => ("An application server started a shell", "Bir uygulama sunucusu kabuk başlattı"),
        "reverse_shell_args" => ("A command line looks like a reverse shell", "Bir komut satırı reverse shell'e benziyor"),
        "exec_from_tmp_by_service" => ("A service ran a program from a temporary directory", "Bir servis geçici dizinden program çalıştırdı"),
        "memfd_exec" => ("A program was run from memory (memfd)", "Bellekten (memfd) bir program çalıştırıldı"),
        "download_pipe_shell" => ("A service piped a download into a shell", "Bir servis indirdiği içeriği kabuğa aktardı"),
        "deleted_binary_exec" => ("A deleted program was run", "Silinmiş bir program çalıştırıldı"),
        "shell_connects_out" => ("A shell connected to a public address", "Bir kabuk internetteki bir adrese bağlandı"),
        "listener_from_tmp" => ("A program from a temporary directory opened a port", "Geçici dizindeki bir program port açtı"),
        "unexpected_listener" => ("A new port is open to the network", "Ağa açık yeni bir port var"),
        "public_database_port" => ("A database port is open to the network", "Bir veritabanı portu ağa açık"),
        "known_malware" => ("A program is known malware (its file is on a list)", "Bir program bilinen zararlı yazılım (dosyası listede)"),
        "malware_signature" => ("A program matches a malware signature", "Bir program zararlı yazılım imzasıyla eşleşti"),
        "portless_listener" => ("A program opened a raw or packet socket (possible portless backdoor)", "Bir program ham/paket soketi açtı (portsuz arka kapı olabilir)"),
        other => return (format!("Rule {other} matched"), format!("{other} kuralı eşleşti")),
    };
    (en.into(), tr.into())
}

/// Alarms that come from findings of `vigil assess`.
pub const SIGNS: [&str; 7] = ["hidden_process", "proc_overmount", "hidden_module", "listing_hooked", "system_program_changed", "setuid_added", "setuid_stranger"];

/// Summary of a health alarm; `detail` is a count, a duration or a range.
pub fn alarm_phrase(kind: &str, detail: &str) -> Summary {
    let (en, tr) = match kind {
        "critical_events_lost" => (
            format!("Vigil lost {detail} security events (exec, ports, file access): something may be flooding it"),
            format!("Vigil {detail} güvenlik olayını kaybetti (exec, port, dosya erişimi): bir şey onu olaylara boğuyor olabilir"),
        ),
        "core_was_away" => (
            format!("vigil-core was not running for a while: {detail} security events (program starts, ports, file access) went by unjudged. If nobody restarted it, look at what runs now"),
            format!("vigil-core bir süre çalışmadı: {detail} güvenlik olayı (program başlatma, port, dosya erişimi) değerlendirilmeden geçti. Siz yeniden başlatmadıysanız şu an çalışanlara bakın"),
        ),
        "sensor_silent" => (
            format!("The sensor has said nothing for {detail} s: Vigil sees nothing now. If nobody stopped it, somebody may have frozen it (systemctl status vigil-sensor)"),
            format!("Sensör {detail} saniyedir susuyor: Vigil şu an hiçbir şey görmüyor. Siz durdurmadıysanız biri dondurmuş olabilir (systemctl status vigil-sensor)"),
        ),
        "refused_by_mistake" => (
            format!("The kernel refused a program that the rules allow ({detail}). Its lists are being read again; start the program once more. If this repeats: `sudo vigil mode shadow` lifts every refusal"),
            format!("Çekirdek, kuralların izin verdiği bir programı reddetti ({detail}). Listeler yeniden okunuyor; programı bir kez daha başlatın. Tekrarlarsa: `sudo vigil mode shadow` bütün reddetmeleri kaldırır"),
        ),
        "sensor_lag" => (
            format!("Vigil is falling behind: events arrive {detail} late"),
            format!("Vigil geride kalıyor: olaylar {detail} gecikmeyle geliyor"),
        ),
        "watch_cap" => (
            format!("Too many files match a watched pattern ({detail}): credential files may be hidden among decoys"),
            format!("İzlenen bir kalıba çok fazla dosya uyuyor ({detail}): kimlik bilgisi dosyaları sahte dosyalar arasında gizlenmiş olabilir"),
        ),
        "disk_full" => (
            format!("The disk is full; Vigil used its reserved space to keep logging ({detail})"),
            format!("Disk dolu; Vigil kayda devam etmek için ayrılmış alanı kullandı ({detail})"),
        ),
        "boot_changed" => (
            format!("What the next boot runs changed since it was last accepted: {detail}. After a kernel or bootloader update this is expected: sudo vigil boot accept"),
            format!("Bir sonraki açılışta çalışacak olanlar, son onaydan beri değişti: {detail}. Çekirdek ya da önyükleyici güncellemesinden sonra bu beklenir: sudo vigil boot accept"),
        ),
        "changed_while_off" => (
            format!("While Vigil was not running, files that start programs or decide who may log in changed: {detail}. If that was not you or an update, look at them"),
            format!("Vigil çalışmıyorken program başlatan ya da kimin oturum açabileceğini belirleyen dosyalar değişti: {detail}. Bunu siz ya da bir güncelleme yapmadıysa dosyalara bakın"),
        ),
        "malware_files" => (
            format!("The scheduled scan found files that match malware signatures: {detail}. Vigil changed nothing; look at them before you delete them"),
            format!("Zamanlanmış tarama zararlı yazılım imzalarıyla eşleşen dosyalar buldu: {detail}. Vigil hiçbir şeyi değiştirmedi; silmeden önce dosyalara bakın"),
        ),
        "malware_arrived" => (
            format!("Files that match malware signatures arrived: {detail}. Do not open or run them"),
            format!("Zararlı yazılım imzalarıyla eşleşen dosyalar geldi: {detail}. Bunları açmayın ve çalıştırmayın"),
        ),
        "exceptions_corrupt" => (
            format!("The owner's exception file was unreadable and was set aside ({detail}); Vigil runs without exceptions"),
            format!("Sahibin istisna dosyası okunamadı ve kenara alındı ({detail}); Vigil istisnasız çalışıyor"),
        ),
        "protected_suspect" => (
            format!("A program on your protected list behaves like an attack ({detail}). Vigil left it alone; to act: sudo vigil approve --case <id>"),
            format!("Korunanlar listenizdeki bir program saldırı gibi davranıyor ({detail}). Vigil dokunmadı; müdahale için: sudo vigil approve --case <no>"),
        ),
        "rate_limit" => (
            format!("Vigil reached an action limit and is holding actions for approval ({detail}): many detections in a short time, possibly decoys hiding an attack. See them: vigil actions; carry them out: sudo vigil approve --case <id>"),
            format!("Vigil bir eylem sınırına ulaştı ve eylemleri onaya bekletiyor ({detail}): kısa sürede çok sayıda tespit, belki bir saldırıyı gizleyen tuzaklar. Listesi: vigil actions; uygulamak için: sudo vigil approve --case <no>"),
        ),
        "login_brute_force" => (
            format!("Many wrong passwords for logins to this machine: {detail}"),
            format!("Bu makineye giriş için çok sayıda yanlış parola: {detail}"),
        ),
        "login_after_failures" => (
            format!("Somebody logged in after many wrong passwords: {detail}. If that was not you, the password is known to someone else: change it now"),
            format!("Çok sayıda yanlış paroladan sonra biri giriş yaptı: {detail}. Bu siz değilseniz parolanızı başkası biliyor: hemen değiştirin"),
        ),
        "login_new_source" => (
            format!("A login from a network not seen before: {detail}"),
            format!("Daha önce görülmeyen bir ağdan giriş: {detail}"),
        ),
        "hidden_process" | "proc_overmount" | "hidden_module" | "listing_hooked" => (
            format!("Something hides on this machine, as a rootkit does: {detail} ({kind}). Do not trust what programs show here; look at the disk from another system. Details: sudo vigil assess"),
            format!("Bu makinede bir şey rootkit gibi gizleniyor: {detail} ({kind}). Buradaki programların gösterdiğine güvenmeyin; diske başka bir sistemden bakın. Ayrıntı: sudo vigil assess"),
        ),
        "system_program_changed" | "setuid_added" => (
            format!("A system program is not the one its package brought: {detail}. If you did not change it yourself, reinstall the package and look for how it was changed"),
            format!("Bir sistem programı, paketinin getirdiği program değil: {detail}. Siz değiştirmediyseniz paketi yeniden kurun ve nasıl değiştiğini araştırın"),
        ),
        "setuid_stranger" => (
            format!("A program that runs as root for everybody belongs to no package: {detail}"),
            format!("Herkes için root olarak çalışan bir program hiçbir pakete ait değil: {detail}"),
        ),
        "new_keyboard" => (
            format!("A keyboard that was not here before was connected: {detail}. If you connected nothing that types, unplug it: a USB stick can pretend to be a keyboard"),
            format!("Daha önce burada olmayan bir klavye bağlandı: {detail}. Klavye ya da benzeri bir şey takmadıysanız çıkarın: bir USB bellek klavye gibi davranabilir"),
        ),
        "keyboard_held" => (
            format!("A new keyboard was connected and is switched off: {detail}. If it is yours: sudo vigil keyboards allow <the id in brackets>"),
            format!("Yeni bir klavye bağlandı ve kapatıldı: {detail}. Sizinse: sudo vigil keyboards allow <köşeli parantezdeki kimlik>"),
        ),
        "local_password_guesses" => (
            format!("Many wrong passwords for sudo or su on this machine: {detail}. A program may be guessing the password"),
            format!("Bu makinede sudo ya da su için çok sayıda yanlış parola: {detail}. Bir program parolayı deniyor olabilir"),
        ),
        "log_segments_removed" => (
            format!("The decision log exceeded its budget; old segments {detail} were removed"),
            format!("Karar günlüğü bütçesini aştı; eski bölümler {detail} silindi"),
        ),
        other => (format!("Vigil alarm {other}: {detail}"), format!("Vigil alarmı {other}: {detail}")),
    };
    Summary { en, tr }
}

/// (English, Turkish past, Turkish "would have")
fn action_phrase(a: ActionKind) -> (&'static str, &'static str, &'static str) {
    match a {
        ActionKind::Notify => ("notified", "bildirdi", "bildirirdi"),
        ActionKind::FreezeProcess => ("froze the process tree", "süreç ağacını dondurdu", "süreç ağacını dondururdu"),
        ActionKind::KillProcessTree => ("killed the process tree", "süreç ağacını sonlandırdı", "süreç ağacını sonlandırırdı"),
        ActionKind::DenyExec => ("blocked the file from running", "dosyanın çalışmasını engelledi", "dosyanın çalışmasını engellerdi"),
        ActionKind::DenyBind => ("blocked the port", "portu engelledi", "portu engellerdi"),
        ActionKind::BlockPort => ("closed the port to inbound connections", "portu dışarıdan gelen bağlantılara kapattı", "portu dışarıdan gelen bağlantılara kapatırdı"),
        ActionKind::BlockAddr => ("blocked the remote address", "uzak adresi engelledi", "uzak adresi engellerdi"),
        ActionKind::BlockSource => ("blocked connections from the address", "adresten gelen bağlantıları engelledi", "adresten gelen bağlantıları engellerdi"),
        ActionKind::QuarantineFile => ("put the file into quarantine", "dosyayı karantinaya aldı", "dosyayı karantinaya alırdı"),
    }
}

pub fn summary_for(rule_ids: &[&str], approved: &[ActionKind], shadow: bool) -> Summary {
    let phrases: Vec<(String, String)> = rule_ids.iter().map(|r| rule_phrase(r)).collect();
    summary_with(&phrases, approved, shadow)
}

/// Summary from (English, Turkish) rule phrases, e.g. rule titles from rule files.
pub fn summary_with(phrases: &[(String, String)], approved: &[ActionKind], shadow: bool) -> Summary {
    let (en_rules, tr_rules): (Vec<String>, Vec<String>) = phrases.iter().cloned().unzip();
    let en_rules = en_rules.join("; ");
    let tr_rules = tr_rules.join("; ");
    // "would have" takes the past participle: froze → frozen.
    let en_acts: Vec<&str> = approved.iter().map(|a| action_phrase(*a).0).map(|p| if shadow && p == "froze the process tree" { "frozen the process tree" } else { p }).collect();
    let tr_acts: Vec<&str> = approved.iter().map(|a| if shadow { action_phrase(*a).2 } else { action_phrase(*a).1 }).collect();
    let (en, tr) = match (approved.is_empty(), shadow) {
        (true, false) => (format!("{en_rules}. No action taken."), format!("{tr_rules}. Müdahale edilmedi.")),
        (true, true) => (format!("{en_rules}. No action would be taken (shadow mode)."), format!("{tr_rules}. Müdahale gerekmezdi (gölge mod).")),
        (false, false) => (format!("{en_rules}. Vigil {}.", en_acts.join(", ")), format!("{tr_rules}. Vigil {}.", tr_acts.join(", "))),
        (false, true) => (
            format!("{en_rules}. Vigil would have {} (shadow mode, nothing was done).", en_acts.join(", ")),
            format!("{tr_rules}. Vigil {} (gölge mod, hiçbir şey yapılmadı).", tr_acts.join(", ")),
        ),
    };
    Summary { en, tr }
}

/// Adds that `n` actions of the case wait for the owner.
pub fn with_held(s: Summary, n: usize, case: u64) -> Summary {
    Summary {
        en: format!("{} {n} action(s) wait for your approval: sudo vigil approve --case {case}", s.en),
        tr: format!("{} {n} eylem onayınızı bekliyor: sudo vigil approve --case {case}", s.tr),
    }
}

/// A summary of findings about processes that were already running when
/// Vigil started (spec 1G).
pub fn at_start(s: Summary) -> Summary {
    Summary {
        en: format!("Already running when Vigil started: {}", s.en),
        tr: format!("Vigil başladığında zaten çalışıyordu: {}", s.tr),
    }
}
