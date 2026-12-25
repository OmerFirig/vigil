# Vigil nasıl çalışır?

[English](HOW_IT_WORKS.md) · [PDF](HOW_IT_WORKS.tr.pdf) · [README](../README.md#türkçe) · Teknik sürüm: [Vigil'in içi](INTERNALS.tr.md)

Bilgisayarının içinde bir gece bekçisi olsaydı ne yapardı? Bu belge, güvenlik ya da Linux hakkında hiçbir şey bilmediğini varsayar ve Vigil'i baştan sona anlatır: ne yaptığını, nasıl yaptığını ve neden öyle yaptığını.

## 1. Önce dürüst olalım

Vigil, Linux bilgisayarlar için bir savunma programıdır. Programların davranışlarını izler, tehlikeli görüneni durdurur ve ne yaptığını düz cümlelerle yazar.

Ama henüz bir **deneydir**:

- Bağımsız bir uzman onu denetlemedi.
- Kodun çoğunu, bir kişinin yönetiminde, yapay zekâ kodlama araçları yazdı.
- Tehlikeli programları gerçekten durdurduğu mod şimdiye dek yalnız deneme makinelerinde çalıştı.

Bu yüzden önemli bir bilgisayarı yalnız ona emanet etme. Yine de nasıl çalıştığını öğrenmek için iyi bir örnektir, çünkü her kararını açıklar ve kodu herkese açıktır.

> **Çalışırken yapay zekâ mı kullanıyor?** Hayır. Vigil'in içinde tahmin yürüten bir model yok. Kararları, okuyup değiştirebileceğin 98 yazılı kural verir.

## 2. Bilgisayarın içi: bir apartman

Bekçiyi anlamak için önce binayı tanıyalım.

- **Programlar** apartmanda yaşayanlardır. Tarayıcı, müzik çalar, oyun. Arka planda senin görmediğin yüzlercesi daha vardır. Çalışan bir programa *süreç* denir.
- **Dosyalar** dolaplardaki eşyalardır. Fotoğrafların da oradadır, parolaların da.
- **İnternet** sokaktır. Sokağa açılan her kapının bir numarası vardır; bu kapılara *port* denir.
- **Çekirdek** (İngilizcesi *kernel*) binanın kendisidir. İşletim sisteminin en içteki parçasıdır.

![Bilgisayar bir apartman olarak: programlar, dosyalar, çekirdek ve internet](img/building.tr.svg)

En önemli nokta şu: hiçbir program bir dolabı kendisi açamaz. Çekirdeğe "şu dosyayı aç" der, çekirdek açar. İnternete bağlanmak için de, yeni bir program başlatmak için de çekirdekten istemek zorundadır.

> **Neden önemli?** Herkesin geçmek zorunda olduğu tek bir yer varsa bekçi oraya konur. Vigil'in gözleri bu yüzden çekirdektedir.

## 3. Bir saldırı nasıl ilerler?

Filmlerdeki gibi tek bir tuşla olmaz. Saldırılar adım adım ilerler.

![Bir saldırının beş adımı](img/stages.tr.svg)

1. **İçeri girer.** Sahte bir ek, kolay bir parola ya da güncellenmemiş bir program yeter.
2. **Çalışır.** İçeride kendi programını başlatır.
3. **Yerleşir.** Bilgisayar yeniden açılınca tekrar başlamak ister.
4. **Etrafa bakar.** Değerli ne var? Daha çok yetki alınabilir mi?
5. **Alır ya da bozar.** Parolaları gönderir, dosyaları şifreleyip fidye ister, bilgisayarını başkaları için çalıştırır.

Her adım çekirdekten bir şey istemeyi gerektirir. Yani her adım, Vigil'in oturduğu yerden geçer.

## 4. Virüs programından farkı ne?

Klasik bir virüs programının temelinde bir liste vardır: "bu dosyalar kötüdür". İşe yarar, ama liste yalnız daha önce görülmüş olanı tanır. (Yeni ürünler buna davranış izlemeyi de ekler.)

![Listeye bakmak ile davranışa bakmak](img/two-ways.tr.svg)

Vigil ağırlığı davranışa verir. Bir programın adına ya da görünüşüne bakmaz; "bir oyun neden tarayıcının parolalarını okumak istiyor?" diye sorar. Hırsız kılık değiştirebilir, ama hırsızlık yapmak için yine de dolabı açmak zorundadır.

Vigil'in bir listesi de vardır: bilinen kötü dosyaların parmak izleri. Listede olan bir dosya çalışırsa ya da indirme klasörüne düşerse yakalanır. Liste bir ek yardımdır, asıl iş davranıştadır.

> **Peki davranışa bakmanın kötü yanı ne?** Bazen masum bir program da tuhaf davranır. Buna *yanlış alarm* denir. Vigil'in tasarımının yarısı bu soruna cevaptır: ipuçlarını birleştirmek, korunanlara dokunmamak, yaptığını geri alabilmek.

## 5. Üç parça: gözler, kafa, eller

Vigil tek bir büyük program değildir. İşi üç küçük programa böler.

![Gözler görür, kafa karar verir, eller uygular](img/three-parts.tr.svg)

> **Neden tek program değil?** Diyelim ki bir saldırgan Vigil'in kendisini kandırdı. En çok kandırılabilecek parça kafadır, çünkü saldırganın yazdığı her şeyi o okur. Bu yüzden kafanın elinde hiçbir yetki yoktur ve internete çıkamaz. Yetkisi olan eller ise dışarıdan gelen metinleri yorumlamaz; yalnız "dondur", "kapıyı kapat" gibi kısa ve belli emirleri kabul eder. Kafa ele geçirilirse zarar yine olur, ama sınırlı olur.

## 6. Gözler: kapıdaki bekçi

Gözlerin bir kısmı doğrudan çekirdeğin içinde çalışır. Linux'un *eBPF* adlı bir özelliği, çekirdeğe küçük ve denetlenmiş programlar yerleştirmeye izin verir. Çekirdek bu programları kabul etmeden önce inceler: sonsuza dek dönemezler, izin verilmeyen belleğe dokunamazlar.

Bu küçük programlar şunları görür:

- hangi programın kimin tarafından başlatıldığını,
- internete kimin bağlandığını, hangi portun açıldığını,
- parola, çerez, anahtar gibi önemli dosyalara kimin uzandığını,
- dosyaların peş peşe okunup yok edilmesini,
- bir programın birdenbire yönetici yetkisi kazanmasını,
- Vigil'in kendisine dokunmaya çalışanları.

Bazı yerlerde yalnız bakmaz, "olmaz" da der:

![Tarayıcı çerezlerini açabilir, oyun açamaz](img/at-the-door.tr.svg)

> **Neyi görmez?** Yazdığın mesajları, gezdiğin sayfaların içeriğini, fotoğraflarında ne olduğunu. İnternet tarafında yalnız "hangi program nereye bağlanıyor" ve sorulan site adlarını görür, o da her zaman değil. Gördükleri de bilgisayarında kalır: uyarı göndermesini sen istemedikçe dışarı hiçbir şey çıkmaz.

## 7. Kafa: "Annen kim?"

Aynı program bir yerde masum, başka yerde korkutucu olabilir. *Kabuk* buna iyi bir örnektir. Kabuk, komut yazılan siyah penceredeki programdır. Sen açtıysan sıradan bir şeydir. Ama web sayfası göstermekle görevli bir program aniden kabuk açtıysa, onu büyük olasılıkla uzaktan biri yönetiyordur.

![Aynı kabuk, iki farklı aile](img/family.tr.svg)

Linux'ta her programı başka bir program başlatır, yani her programın bir annesi vardır. Vigil bu aile ağacını sürekli aklında tutar. "Bu ne?" sorusundan önce "bunu kim başlattı, onu kim başlattı?" diye sorar.

> **Neden ada bakmıyor?** Çünkü ad bedavadır. Bir hırsız yakasına "Tarayıcı" yazabilir. Vigil bir programı, çekirdeğin gerçekten çalıştırdığı dosyadan tanır. Ad ve komut metni yalnız şüphe doğurabilir, asla güven kazandıramaz.

## 8. Kafa: yazılı kurallar

Neyin tuhaf olduğu 98 kuralda yazılıdır. Bir kural şuna benzer:

![Bir kuralın parçaları ve anlamları](img/rule-anatomy.tr.svg)

Türkçesi: "Bir kabuk başladıysa ve anne, büyükanne ya da büyük büyükannesi bir web sunucusuysa, bu kritiktir. Önce dondur, sonra kapat."

Kuralların 47'si yalnız haber verir. Kalanlar müdahale eder ve birçoğu masaüstü bilgisayarda daha yumuşak davranır, çünkü klavyenin başında tuhaf ama masum işler yapan bir insan vardır.

> **Neden yazılı kural?** Çünkü okunabilir. Bir karar yanlışsa hangi cümlenin yanlış olduğunu bulur, o cümleyi değiştirir ya da kapatırsın. "Bilgisayar öyle uygun gördü" diye bir açıklama yoktur.

## 9. Kafa: ipuçlarını birleştirmek

Kötü niyetli bir ziyaretçi tek tek bakıldığında masum görünen işler yapabilir. Vigil bu yüzden aynı aileden gelen ve birbirine yakın zamanda olan ipuçlarını tek bir dosyada toplar. Bu dosyanın adı *vaka*dır.

![Üç zayıf ipucu bir vakada birleşir](img/case-file.tr.svg)

Aynı ipucunun on kez tekrarlanması vakayı ağırlaştırmaz; yalnız **farklı** bir ipucu ağırlaştırır. Aynı işi tekrar tekrar yapan bir yönetici cezalandırılmasın diye.

## 10. Hakem: elini tutan ses

Kafa "bunu durduralım" dediğinde iş bitmez. Öneri bir hakeme gider. Hakem beş soru sorar ve biri bile takılırsa hiçbir şey yapılmaz.

![Hakemin sırayla sorduğu beş soru](img/five-gates.tr.svg)

> **Neden bu kadar temkinli?** Çünkü yanlışlıkla ekranını donduran bir bekçi, hırsızdan daha büyük dert olabilir. Bir de şu var: kurnaz bir saldırgan Vigil'i silah olarak kullanmayı, ona *senin* programlarını durdurtmayı deneyebilir. Korunanlar listesi ve sıklık sınırı bunu zorlaştırmak içindir.

## 11. Eller: dondurmak, öldürmekten iyidir

Vigil'in en sevdiği hareket dondurmaktır. Donan program yok olmaz. Olduğu anda kalır: ne ilerler, ne kaçar, ne de bir şey gönderir. Onunla birlikte başlattığı bütün programlar da donar.

![Yapılan işlerin geri alınması](img/undoing.tr.svg)

> **Neden hemen öldürmüyor?** Çünkü yanılmış olabilir. Donmuş program çözülür ve kaldığı yerden devam eder; içinde kaydetmediğin bir yazı varsa kaybolmaz. Öldürmek yalnız çok açık durumlar içindir ve onun geri dönüşü yoktur.

Eller başka ne yapabilir? Bir dosyanın yeniden çalışmasını yasaklar, bir portu kapatır, bir adresle konuşmayı keser, bir dosyayı karantinaya alır. Her birinin yanına nasıl geri alınacağını not eder.

## 12. "Önce" ile "sonra" arasındaki fark

Bu bölüm kısa ama önemli, çünkü güvenlik ürünleri bunu pek söylemez.

![Kapıda durdurmak ve iş üstünde yakalamak](img/before-after.tr.svg)

Vigil bazı şeyleri **olmadan önce** engelleyebilir. Hangi dosyaların sır olduğunu ve kimin okuyabileceğini önceden bildiği için oradaki kapıyı baştan kapalı tutar.

Davranışı ise ancak **görünce** tanır. Bir programın dosyalarını yok ettiğini anlamak için birkaç dosyanın yok olduğunu görmesi gerekir. O ana kadar olan olmuştur. Vigil zararı küçültür, sıfırlamaz.

## 13. Birinci hikâye: bedava oyun

Şimdi parçaları bir arada görelim. Vigil koruma modunda çalışıyor.

*Çerez*, bir siteye giriş yaptığını tarayıcıya hatırlatan küçük kayıttır. Onu çalan biri parolanı bilmeden hesabına girebilir. Bu yüzden bu tür hırsızlık çok yaygındır.

![Dört karede bir çerez hırsızlığı girişimi](img/comic.tr.svg)

Hikâyede ne oldu?

1. Oyun, çekirdekten çerez dosyasını açmasını istedi.
2. Vigil'in kapıdaki programı oyunun tarayıcı olmadığını gördü. Dosya hiç açılmadı.
3. Gözler olayı kafaya bildirdi. Kural eşleşti, hakem onayladı, karar deftere yazıldı.
4. Eller oyunu ve başlattığı her şeyi dondurdu.
5. Sana bildirim geldi. Oyun gerçekten masumsa tek komutla geri alırsın ve ona izin verirsin.

> **Kendi bildiğin bir programsa?** Vigil'e "bu program bu dosyayı okuyabilir" dersin. Kural herkes için çalışmayı sürdürür, yalnız o program muaf olur.

## 14. İkinci hikâye: fidye yazılımı

Fidye yazılımı dosyalarını şifreler ve geri vermek için para ister. Çok hızlıdır: okur, bozar, sıradakine geçer.

![İlk yirmi dosya kaybolur, gerisi kurtulur](img/ransom.tr.svg)

Vigil, bir programın kişisel dosyalarını *okuyup sonra yok ettiğini* sayar. Yaklaşık yirmi dosyada desen belli olur ve program donar.

> **Neden ilk dosyada değil?** Çünkü okuduğu bir dosyanın üzerine yazmak sıradan bir iştir; bir yazıyı kaydettiğinde de aynı şey olur. Birinci dosyada durdursaydı her gün yanlış alarm alırdın. Yirmi, yanılma ile kayıp arasında seçilmiş bir dengedir. Kayıplar için yedek şarttır. Vigil, *btrfs* kullanan bilgisayarlarda her saat bir anlık görüntü de alabilir.

## 15. Üçüncü hikâye: internetteki sunucu

Bir şirketin web sitesinde bir delik var. Gece bir saldırgan o delikten bir komut çalıştırmayı başarıyor.

1. Web sunucusu, hayatında ilk kez bir kabuk başlatıyor.
2. Vigil aile ağacına bakıyor: kabuğun annesi web sunucusu. Kural kritik.
3. Kabuk ve çocukları donuyor, sonra kapatılıyor. Sitenin kendisi çalışmayı sürdürüyor.
4. Sahibi sabah defterde ne olduğunu, saatiyle ve gerekçesiyle okuyor.

İlk komut çalışmış oldu. Ama saldırganın yerleşmesi, etrafa bakması ve bir şey alması için gereken *ikinci, üçüncü ve onuncu* komut çalışmadı.

## 16. Defter: her şey yazılır

Vigil her kararı yazar: ne gördü, hangi kural eşleşti, ne yapmak istedi, hakem ne dedi, ne yapıldı. Cümleler hem Türkçe hem İngilizcedir.

Peki biri defteri değiştirirse?

![Her kayıt bir öncekinin parmak izini taşır](img/chain.tr.svg)

Her sayfa, bir önceki sayfanın parmak izini taşır. Ortadaki bir sayfayı değiştiren, zinciri koparır.

> **Bu yeterli mi?** Tam değil. Bilgisayarın yöneticisi olan biri bütün defteri baştan yazabilir. Bu yüzden Vigil istersen telefonuna uyarı gönderir ve içine bir parmak izi koyar. O iz artık bilgisayarın dışındadır, oradan silinemez.

Bir de sıra kuralı vardır: önce yazılır, sonra yapılır. Elektrik kesilse bile yapılmış bir müdahalenin kaydı eksik kalmaz.

## 17. Gölge mod: önce seyret, sonra güven

Vigil kurulduğunda hiçbir şeye dokunmaz. Bu moda *gölge mod* denir.

![Gölge mod ile uygulama modu](img/modes.tr.svg)

> **Neden hemen korumuyor?** Çünkü her bilgisayar farklıdır. Senin kullandığın bir yedekleme programı, Vigil'e hırsız gibi görünebilir. Bunu, programı durdurmadan önce öğrenmek daha iyidir. Bir hafta boyunca "olsaydı bunu yapardım" listesini okur, yanlışları düzeltir, sonra karar verirsin.

## 18. Vigil'i kim korur?

Akıllı bir hırsız önce bekçiyle uğraşır. Bu yüzden:

- Vigil'in programlarını kapatma, içlerine karışma ve yavaşlatma denemelerini çekirdek reddeder.
- Olay yağmuruyla onu boğmaya çalışan bir programın olayları sınırlanır; önemli haberler için ayrı bir yol vardır.
- Biri Vigil'in dosyalarını değiştirirse alarm verir.

Ama iki kapı bilerek açık bırakılmıştır. Bilgisayarın yöneticisi Vigil'i her zaman durdurabilir. Ve Vigil çökerse kapılar kilitli kalmaz, eskisi gibi açılır.

> **Neden kilitli kalmıyor?** Bozulan bir bekçi yüzünden kendi bilgisayarına giremezsen, bu da bir felakettir. Vigil bozulduğunda bilgisayar korumasız ama kullanılabilir kalır. Buna *açık kalarak bozulmak* denir.

## 19. Neleri yapamaz?

![Saldırganın gücüne göre Vigil'in durumu](img/limits.tr.svg)

Açıkça söylemek gerekir:

- Çekirdeği ele geçiren biri Vigil'i de geçer. Bekçi binanın içindedir; binanın sahibi değişirse bekçinin yapacağı bir şey kalmaz.
- İzin verilen bir programın kendisi kandırılırsa, örneğin tarayıcına kötü bir eklenti kurarsan, Vigil onu tarayıcı sanır.
- Daha önce kopyalanmış bir sırrı geri getiremez.
- Hiçbir tuhaflık yapmadan duran kötü bir programı görmeyebilir.

Ne sıklıkla yanıldığı da henüz ölçülmedi.

## 20. Tek başına yetmez

![Birbirini tamamlayan savunma katmanları](img/layers.tr.svg)

Güvenlik üst üste konmuş dilimlere benzer. Her dilimde delikler vardır; delikler aynı hizaya gelmezse geçen olmaz. Vigil, öndeki dilimler delindiğinde devreye girer. Güncellemeleri, güçlü parolaları ve yedeği bırakmak için bir sebep değildir.

## 21. Kendin görmek istersen

Önce bir sanal makinede dene. Kurulum [README'de](../README.md#türkçe) yazıyor. Kurduktan sonra en çok işine yarayacak komutlar:

| Komut | Ne yapar? |
|---|---|
| `vigil status` | Çalışıyor mu, hangi modda? |
| `vigil tui --tr` | Canlı ekran, Türkçe |
| `vigil decisions --tr` | Defteri okur |
| `vigil cases` | Vakaları listeler |
| `vigil report` | Gölge modda ne yapardı, hangileri yanlış alarma benziyor? |
| `sudo vigil undo --case 42` | 42. vakada yapılan her şeyi geri alır |
| `sudo vigil panic-off` | Her şeyi geri alır, gölge moda döner |

Terminal sevmiyorsan `vigil-gui` adlı bir masaüstü uygulaması da var.

## 22. Sık sorulanlar

**Bilgisayarımı yavaşlatır mı?** Dosya okurken fark yoktur. Yeni bir program başlatmak saniyenin birkaç on binde biri kadar uzar. Boştayken işlemcinin yaklaşık iki binde birini kullanır.

**Windows'ta çalışır mı?** Hayır. Linux çekirdeğinin özelliklerine dayanır, en az 6.1 sürümünü ister.

**Dosyalarımı okur mu?** Dosya tarama parçası, çalışan programların ve indirilen dosyaların içine bakıp bilinen kötülerle karşılaştırır. Bunu bilgisayarında yapar, bir yere göndermez.

**İnternete bir şey yollar mı?** Kendiliğinden hayır. Kötü dosya listelerini indirmesini istersen indirir. Uyarıları telefonuna göndermesini istersen gönderir. İkisini de sen açarsın.

**Yanlış bir şeyi dondurursa?** `sudo vigil undo` geri alır. Bilgisayar hiç kullanılamaz durumdaysa açılışta `vigil.disable=1` yazmak Vigil'i tamamen devre dışı bırakır.

**Ticari ürünlerin yerine geçer mi?** Hayır. [Karşılaştırma sayfası](COMPARISON.md) hangi durumda hangi aracın daha iyi olduğunu açıkça yazar.

**Adı ne demek?** *Vigil* Latincede uyanık, nöbetçi demektir. Roma'nın gece bekçilerine *vigiles* denirdi.

## 23. Küçük sözlük

| Sözcük | Anlamı |
|---|---|
| Çekirdek (kernel) | İşletim sisteminin en içteki parçası; bütün istekler ondan geçer |
| Süreç | Çalışan bir program |
| Kabuk | Yazılan komutları çalıştıran program |
| Port | Ağ üzerinden gelenlerin çaldığı numaralı kapı |
| root | Her şeye yetkisi olan yönetici hesabı |
| Çerez | Bir sitenin seni tanımak için tarayıcına bıraktığı kayıt |
| eBPF | Çekirdeğe küçük, denetlenmiş programlar koymanın yolu |
| Vaka | Birbiriyle ilgili ipuçlarının toplandığı dosya |
| Hakem | Önerilen müdahaleyi beş soruyla denetleyen parça |
| Gölge mod | Vigil'in görüp yazdığı ama dokunmadığı mod |
| Uygulama modu | Vigil'in gerçekten müdahale ettiği mod |
| Yanlış alarm | Masum bir şeyin tehlikeli sanılması |
| Karantina | Şüpheli bir dosyanın, geri konabilecek şekilde kaldırıldığı yer |

Merakın arttıysa sıradaki durak: [Vigil'in içi](INTERNALS.tr.md). Orada aynı yolculuk, gerçek adlar ve gerçek sayılarla yapılıyor.
