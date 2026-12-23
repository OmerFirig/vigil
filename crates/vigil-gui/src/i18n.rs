// SPDX-License-Identifier: Apache-2.0
//! English and Turkish strings. The language comes from the owner's choice
//! (`~/.config/vigil/gui.toml`), else from the locale.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Tr,
}

/// `LC_ALL`, then `LC_MESSAGES`, then `LANG`: the first one set decides.
pub fn lang_from_env(get: impl Fn(&str) -> Option<String>) -> Lang {
    let v = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|k| get(k).filter(|v| !v.is_empty()));
    match v {
        Some(v) if v.starts_with("tr") => Lang::Tr,
        _ => Lang::En,
    }
}

/// The saved choice, if any (`lang = "en"|"tr"`).
pub fn load_lang(dir: &Path) -> Option<Lang> {
    let text = std::fs::read_to_string(dir.join("gui.toml")).ok()?;
    let v: toml::Table = toml::from_str(&text).ok()?;
    match v.get("lang")?.as_str()? {
        "en" => Some(Lang::En),
        "tr" => Some(Lang::Tr),
        _ => None,
    }
}

/// Saves the choice in `dir/gui.toml` (only the owner can read it).
pub fn save_lang(dir: &Path, lang: Lang) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let path = dir.join("gui.toml");
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    writeln!(f, "lang = \"{}\"", if lang == Lang::Tr { "tr" } else { "en" })
}

macro_rules! keys {
    ($($k:ident => $en:expr, $tr:expr;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Key { $($k),* }
        impl Key {
            pub const ALL: &'static [Key] = &[$(Key::$k),*];
        }
        pub fn tr(lang: Lang, key: Key) -> &'static str {
            match (key, lang) {
                $((Key::$k, Lang::En) => $en, (Key::$k, Lang::Tr) => $tr,)*
            }
        }
    };
}

keys! {
    Title => "Vigil", "Vigil";
    Overview => "Overview", "Genel bakış";
    Activity => "Activity", "Etkinlik";
    Settings => "Settings", "Ayarlar";
    StartFiles => "Start files", "Başlangıç dosyaları";
    Changes => "Changes", "Değişiklikler";
    StartFilesMeans => "Changes of the files that start programs or decide who may log in. Updates change them too: take back only what you do not recognise.", "Program başlatan ya da kimin giriş yapabileceğini belirleyen dosyalardaki değişiklikler. Güncellemeler de bunları değiştirir: yalnızca tanımadığınızı geri alın.";
    NoChanges => "No changes since Vigil began to keep versions.", "Vigil sürümleri saklamaya başladığından beri değişiklik yok.";
    NoVersions => "Vigil keeps no versions here yet. Install the current version of Vigil.", "Vigil burada henüz sürüm saklamıyor. Vigil'in güncel sürümünü kurun.";
    WasAdded => "added", "eklendi";
    WasRemoved => "removed", "silindi";
    WasChanged => "changed", "değişti";
    WhatChanged => "What changed", "Ne değişti";
    TakeBack => "Take back", "Geri al";
    NoTextChange => "Only owner, mode or time changed.", "Yalnızca sahip, izin ya da zaman değişti.";
    Checkup => "Check-up", "Denetim";
    CheckupMeans => "Weak settings of this computer. Vigil changes none of them: copy the command and run it yourself.", "Bu bilgisayarın zayıf ayarları. Vigil hiçbirini değiştirmez: komutu kopyalayıp kendiniz çalıştırın.";
    Checking => "Looking at the settings…", "Ayarlara bakılıyor…";
    OutOf => "of 100", "/ 100";
    ToFix => "Worth fixing", "Düzeltmeye değer";
    AllGood => "Nothing weak was found.", "Zayıf bir ayar bulunmadı.";
    NotSeen => "Not looked at", "Bakılamadı";
    LookAtAll => "Look at everything (asks for your password)", "Hepsine bak (parola sorar)";
    InOrder => "In order", "Yerinde";
    Copy => "Copy", "Kopyala";
    NoLongerActive => "What it did is no longer in force.", "Yaptığı artık yürürlükte değil.";
    Profile => "Profile", "Profil";
    Ceiling => "Strongest automatic action", "En güçlü otomatik eylem";
    Watch => "The watch", "Nöbet";
    Last24 => "Last 24 hours", "Son 24 saat";
    LegendNoted => "noted", "not edildi";
    LegendActed => "acted, or would have", "müdahale etti ya da ederdi";
    LegendCritical => "critical", "kritik";
    EventsLost => "Events lost", "Kayıp olay";
    Lag => "Lag", "Gecikme";
    WatchedFiles => "Watched files", "İzlenen dosya";
    EventsPerSec => "Events per second", "Saniyede olay";
    ShadowMeans => "Watches, decides and records. Touches nothing.", "İzler, karar verir ve kaydeder. Hiçbir şeye dokunmaz.";
    EnforceMeans => "Also acts on threats: freezes, kills, denies, closes ports.", "Tehditlere müdahale de eder: dondurur, sonlandırır, engeller, port kapatır.";
    AsksPassword => "Changing this asks for your password.", "Değiştirmek için parolanız sorulur.";
    ReportedOnly => "reported only", "yalnızca bildirdi";
    NoCase => "Entry", "Kayıt";
    WhatVigilDid => "What Vigil did", "Vigil ne yaptı";
    DidNothing => "Nothing: it only recorded this.", "Hiçbir şey: yalnızca kaydetti.";
    Why => "Why", "Neden";
    PickEntry => "Choose an entry to see why Vigil reported it and what it did.", "Vigil'in neden bildirdiğini ve ne yaptığını görmek için bir kayıt seçin.";
    ChangedRules => "Changed here", "Burada değiştirilenler";
    SevCritical => "Critical", "Kritik";
    SevHigh => "High", "Yüksek";
    SevMedium => "Medium", "Orta";
    SevLow => "Low", "Düşük";
    NoRuleFound => "No rule matches the search.", "Aramaya uyan kural yok.";
    Running => "running", "çalışıyor";
    NotRunning => "not running", "çalışmıyor";
    RulesOff => "Rules off: {n}.", "Kapalı kural: {n}.";
    RulesNotify => "Rules that only notify: {n}.", "Yalnızca bildiren kural: {n}.";
    Alarms => "Alarms", "Alarmlar";
    UndoEverything => "Undo everything", "Hepsini geri al";
    ConfirmUndoEverything => "Undo every action and switch to shadow mode?", "Tüm eylemler geri alınsın ve gölge moduna geçilsin mi?";
    Yes => "Yes", "Evet";
    Cancel => "Cancel", "Vazgeç";
    NoActivity => "Nothing yet. What Vigil reports or does appears here.", "Henüz bir şey yok. Vigil'in bildirdiği ve yaptığı şeyler burada görünür.";
    WouldHaveActed => "would have acted", "müdahale ederdi";
    Acted => "acted", "müdahale etti";
    Case => "Case", "Vaka";
    Rules => "Rules", "Kurallar";
    Undo => "Undo", "Geri al";
    Approve => "Carry out", "Uygula";
    ThisIsFine => "This is fine for this program", "Bu program için sorun değil";
    NotifyOnlyFromNow => "Only notify from now on", "Bundan sonra yalnızca bildir";
    Language => "Language", "Dil";
    Mode => "Mode", "Mod";
    Shadow => "Shadow", "Gölge";
    Enforce => "Protect", "Koruma";
    Desktop => "Desktop", "Masaüstü";
    Server => "Server", "Sunucu";
    CeilObserve => "Observe", "İzle";
    CeilNotify => "Notify", "Bildir";
    CeilContain => "Contain", "Sınırla";
    CeilRemediate => "Remediate", "Temizle";
    CeilFull => "Full", "Tam";
    ObserveMeans => "Vigil records and does nothing else.", "Vigil kaydeder, başka bir şey yapmaz.";
    NotifyMeans => "Vigil shows a notification.", "Vigil bildirim gösterir.";
    ContainMeans => "Vigil may freeze programs, deny files and close ports.", "Vigil program dondurabilir, dosya engelleyebilir, port kapatabilir.";
    RemediateMeans => "Vigil may also kill programs and quarantine files.", "Vigil ayrıca program sonlandırabilir, dosyayı karantinaya alabilir.";
    FullMeans => "No limit beyond each rule's own response.", "Her kuralın kendi tepkisi dışında sınır yok.";
    KeepOut => "Password guessing over SSH", "SSH üzerinden parola denemesi";
    KeepOutMeans => "The address is kept out for this long, and longer each time it returns. Never your own network.", "Deneyen adres bu süre dışarıda tutulur; her dönüşünde süre uzar. Kendi ağınız hiçbir zaman engellenmez.";
    KeepOutOff => "Vigil only tells you about it.", "Vigil yalnızca haber verir.";
    OnlyTell => "Only tell", "Yalnızca bildir";
    OneHour => "1 hour", "1 saat";
    OneDay => "1 day", "1 gün";
    ListedFiles => "Files on a malware list", "Zararlı listesindeki dosyalar";
    ListedStop => "Stop them", "Durdur";
    ListedStopMeans => "They cannot be started, and a running one is frozen. Both can be undone.", "Başlatılamazlar; çalışan dondurulur. İkisi de geri alınabilir.";
    Network => "Network", "Ağ";
    NetworkMeans => "Which program talked to where since Vigil started. Kept in memory only.", "Vigil başladığından beri hangi program nereyle konuştu. Yalnızca bellekte tutulur.";
    NoNetwork => "No program has used the network yet.", "Henüz ağ kullanan program yok.";
    CutOff => "Cut off", "Ağını kes";
    LetBack => "Allow again", "Yeniden izin ver";
    IsCutOff => "Off the network, with everything it starts", "Ağı kesik (başlattığı programlarla birlikte)";
    AllPlaces => "All places", "Tüm yerler";
    FewerPlaces => "Fewer", "Daha az";
    RunsAs => "a script, run by", "betik; çalıştıran:";
    SignsNone => "No signs of a break-in were found.", "Sızıldığına dair iz bulunmadı.";
    SignsSome => "Worth a look", "Bakmaya değer";
    NewKeyboards => "New keyboards", "Yeni klavyeler";
    KeyboardHold => "Hold them", "Beklet";
    KeyboardHoldMeans => "A USB keyboard Vigil does not know stays off until you allow it. The only keyboard is never switched off.", "Vigil'in tanımadığı USB klavye, siz izin verene kadar kapalı kalır. Tek klavye hiçbir zaman kapatılmaz.";
    KeyboardTellMeans => "Vigil only tells you that one was connected.", "Vigil yalnızca takıldığını bildirir.";
    Tell => "Tell", "Bildir";
    Habits => "Services doing something new", "Alışılmadık bir şey yapan servisler";
    HabitsMeans => "Vigil learns what each service runs and connects to. After a week without anything new, the first new thing is told.", "Vigil her servisin neyi çalıştırıp nereye bağlandığını öğrenir. Yeni bir şey olmadan geçen bir haftadan sonra ilk yeniliği bildirir.";
    ListedTellMeans => "Vigil only tells you that one is there.", "Vigil yalnızca böyle bir dosya olduğunu bildirir.";
    Search => "Search rules", "Kural ara";
    Shipped => "Default", "Varsayılan";
    NotifyOnly => "Notify only", "Yalnızca bildir";
    Off => "Off", "Kapalı";
    SetBy => "set by", "kaynak:";
    DesktopMeans => "Someone sits at this machine: some rules only notify.", "Bu makinenin başında biri var: bazı kurallar yalnızca bildirir.";
    ServerMeans => "Nobody watches the screen: those rules act too.", "Ekrana bakan yok: o kurallar da müdahale eder.";
    LauncherNote => "This program runs whatever it is given, so it cannot be excepted.", "Bu program kendisine verilen her şeyi çalıştırır; istisna verilemez.";
    StHeld => "waiting for your approval", "onayınızı bekliyor";
    StActive => "in force", "yürürlükte";
    StPending => "on its way", "uygulanıyor";
    StUndone => "undone", "geri alındı";
    StFailed => "failed", "başarısız";
    StIrreversible => "cannot be undone", "geri alınamaz";
    Exceptions => "Exceptions", "İstisnalar";
    NoExceptions => "No exceptions.", "İstisna yok.";
    Hits => "hits", "eşleşme";
    Remove => "Remove", "Kaldır";
    Save => "Save (asks for your password)", "Kaydet (parola sorar)";
    Lists => "Lists of known malware", "Zararlı yazılım listeleri";
    ListsMeans => "Lists and rules from ESET, Florian Roth and Elastic, downloaded from GitHub. Nothing from this computer is sent.", "ESET, Florian Roth ve Elastic listeleri ve kuralları, GitHub'dan indirilir. Bu bilgisayardan hiçbir şey gönderilmez.";
    UpdateLists => "Download now (asks for your password)", "Şimdi indir (parola sorar)";
    NotDownloaded => "not downloaded yet", "henüz indirilmedi";
    HoursOld => "hours old", "saat önce indirildi";
    Hashes => "entries", "kayıt";
    Discard => "Discard changes", "Değişiklikleri at";
    Unsaved => "Unsaved changes", "Kaydedilmemiş değişiklikler";
    Saved => "Done.", "Tamam.";
    Cancelled => "Cancelled: nothing changed.", "Vazgeçildi: hiçbir şey değişmedi.";
    NotAuthorized => "Not authorised: nothing changed.", "Yetki verilmedi: hiçbir şey değişmedi.";
    Failed => "Failed", "Başarısız";
    NoVigil => "The vigil command was not found in a root-owned place; changes are not possible.", "vigil komutu root'a ait bir yerde bulunamadı; değişiklik yapılamaz.";
    NoSocket => "Vigil is not installed or not running.", "Vigil kurulu değil ya da çalışmıyor.";
    NoAccess => "You may not read Vigil's state. Add yourself to the vigil-view group, then log in again:", "Vigil'in durumunu okuma izniniz yok. Kendinizi vigil-view grubuna ekleyin, sonra yeniden oturum açın:";
    CoreDown => "vigil-core is not answering; the last known state is shown.", "vigil-core yanıt vermiyor; bilinen son durum gösteriliyor.";
    Connecting => "Connecting to Vigil…", "Vigil'e bağlanılıyor…";
    Working => "Working…", "Çalışıyor…";
    Unknown => "unknown", "bilinmiyor";
    BootCheck => "Boot chain changed: run sudo vigil boot", "Açılış zinciri değişti: sudo vigil boot";
}
