# Tarama motorunun bağlanması

[English](engine-integration.en.md)

Bu belge, harici bir tarama motorunun Nazar Agent'a nasıl bağlandığını anlatır. İlk motor
ClamAV 1.5.5'tir. Bu iş [yol haritasının](roadmap.tr.md) 2. ve 3. aşamalarına aittir ve sürmektedir:
geliştirmede ve adı belli birkaç kişiye verilen [deneme kurulumunda](#windows-deneme-kurulumu) vardır,
yayımlanmamıştır ve koruma değildir. İleti biçimi
[IPC belgesinde](ipc-protocol.tr.md), tehditler [tehdit modelinde](threat-model.tr.md)
tanımlanır; burada yinelenmezler.

## Amaç ve ilk ilke

Eksik bir tarama hiçbir zaman tamamlanmış gibi gösterilmez. Bu yüzden rapor üç bilgiyi ayrı
tutar ve hiçbiri ötekini gizlemez:

- **Kapsam:** neyin incelenebildiği.
- **Bulgu:** ne gözlemlendiği.
- **Eylem:** ne yapıldığı. Bugün bu her zaman "hiçbir şey"dir: tek politika `report_only`
  değeridir.

Tasarımın arkasında 1. aşama deneyinin en önemli dersi vardır: motorun "OK" demesi, "tamamını
inceledim" demek değildir.

## Ne nerede çalışır

| Parça | Yer | Görev |
|---|---|---|
| Dosya gezgini ve kesin hash motoru | `nazar-core`, Agent'ın içinde | Hangi dosyaların kapsama girdiğine karar verir, sınırları uygular, SHA-256 hesaplar ve imzalı `.etdb` veritabanıyla karşılaştırır |
| Kapsam denetleyicisi | `nazar-coverage`, Agent'ın içinde | Kapsayıcı dosyaları tanır ve ZIP arşivlerinin yapısını denetler |
| Motor sınırı ve ClamAV bağdaştırıcısı | `nazar-engine`, Agent'ın içinde | Motoru denetler, başlatır ve çıktısını okur |
| ClamAV (`clamscan`) | Ayrı ve sınırlandırılmış süreç | Listelenen dosyaların içeriğini inceler |
| Yönetim ve rapor | `nazar-agent` | Bütün gözlemleri birleştirir ve genel kapsamı hesaplar |

Motor açık bir dosya listesi alır; hiçbir zaman klasör almaz. Bağdaştırıcının dışındaki kod
yalnız `ScanEngine` arayüzünü bilir; böylece motor değiştirilebilir.

Tarayıcı süreci işiyle birlikte biter; ondan önceki kısa başlatma yalnız sürümü sorar. Küçük bir
taramaya tek süreç yeter; büyük tarama, her biri için ayrı süreç başlatılan
[parçalar hâlinde](#taramanın-parçaları-ve-sınırları) incelenir. Sürekli çalışan ClamAV hizmeti (daemon) kullanılmaz. Bu hizmet
Windows'ta yalnız kimlik doğrulaması olmayan bir yerel TCP bağlantısı sunar; 1. aşamada başka
bir süreç ona bir dosya taratabildi ve onu kapatabildi. Bunun bedeli, her sürecin imzaları
yeniden yüklemesidir.

Agent bir dosyanın hash'ini alırken boyutunu, içerik değişikliği zamanını, durum değişikliği
zamanını (change time) ve dosya kimliğini kaydeder; motor bitince bunları karşılaştırır. Durum
değişikliği zamanı, boyutu ve içerik değişikliği zamanı geri alınmış dosyayı da gösterir. Farklı
çıkan dosya `changed_during_scan` koduyla `notExamined` olur; o dosyaya ilişkin bulgu korunur.

Windows'ta `a.zip.` gibi bir ada giden sıradan yol, komşusu `a.zip` dosyasına çıkar; çünkü sistem
sondaki nokta ve boşlukları atar, `NUL` gibi bazı adları da aygıta çevirir. Böyle adı olan bir öğe
açılmaz, böyle bir klasöre girilmez; ikisi de `unsupported_path` koduyla listelenir. Taranacak yer
olarak böyle bir yol seçilirse `invalid_path` ile reddedilir.

Listelenemeyen bir alt klasör eksik sayılır (`entry_unavailable`) ve tarama sürer. Yalnız seçilen
klasörün kendisi listelenemezse tarama rapor olmadan biter.

## Yalnız bulutta duran dosyalar

OneDrive gibi eşitlenen bir klasörde, içeriği bilgisayarda olmayan dosyalar da görünür. Böyle bir dosya
açılınca sistem onu indirir. Nazar bunları açmaz. Windows böyle dosyaları klasör listesinde işaretler; Nazar
bu işareti daha hiçbir dosya açılmadan orada okur ve şu anlarda yeniden sorar:

- dosya okunmadan ve yapısı denetlenmeden önce,
- parça motora verilmeden hemen önce,
- motor o parçayı bitirdikten sonra.

Bu dosyalar ayrı sayılır (`cloud_only_files` notu). `filesSeen` içinde yer almaz, dosya sınırını doldurmaz
ve hiçbir zaman tek tek listelenmezler. Böyle işaretli bir klasöre girilmez; o da `cloud_only_folders` içinde
sayılır. İkisinden biri varsa genel düzey en iyi durumda `unverified` olur. Seçilen tek dosya yalnız buluttaysa
o da indirilmez; rapor hiçbir şeyin incelenmediğini söyler.

- **Yine de olabilecek.** Bulut programı, son bakıştan sonra ve motor dosyayı açmadan önce onu bilgisayardan
  kaldırabilir. O zaman sistem o dosyayı indirir. Bu aralık bir parçanın süresi kadar uzun olabilir.
- **İşaret.** İçerik okununca indirme isteyen öznitelik, açılınca isteyen öznitelik veya "çevrimdışı"
  özniteliğidir. Tek bir OneDrive klasörünün dosyalarında görüldü. Başka bulut programları denenmedi.
- **Bulut programının veya ağın sürücüleri.** Oradaki dosyalar bu işareti taşımayabilir. Bir ağ sürücüsü ya da
  arkasında sıradan bir disk olmayan bir sürücü harfi taranmadan önce masaüstü, dosyaların indirilebileceğini
  söyler ve sürdürülüp sürdürülmeyeceğini sorar. Kendini sıradan disk gibi gösteren bir bulut programı tanınmaz;
  şifreli bir kapsayıcı için ise gereksiz yere sorulur. Bu soru yalnız Windows'ta vardır.

## Taramanın parçaları ve sınırları

Motor, işini yaptığını ancak düzgün biterek kanıtlar; durdurulan bir çalışma hiçbir şeyi kanıtlamaz. Bu yüzden
büyük tarama, tahminen 75 saniyelik parçalara bölünür. Tahmini 90 saniyeyi geçmeyen iş tek parçadır, çünkü her
başlatma imzaları yeniden yükler. Tahmin, dosyaların boyutuna ve sayısına bakar; sayıları tek bilgisayardaki tekil
ölçümlerden gelir ve `nazar-agent` içinde bir arada durur (`batches.rs`).

- **Süre sınırı.** Agent işi taramanın sınırından önce (15 dakikalık sınırda 20 saniye önce) durdurur ve raporu
  yazar. Durdurulan parçanın dosyaları ve hiç başlanmayanlar `notExamined` olur; daha önce incelenenler
  incelenmiş kalır. Süresinde bitemeyecek parçaya başlanmaz; yalnız ilk parça her durumda denenir.
- **Dosya listesi.** Sürenin en çok üçte birini alır; en çok 100.000 dosya ve 64 MiB tutar. Daha uzun liste
  kesilir ve listede olanlar incelenir. O zaman rapor toplam dosya sayısını bilmez (`fileListComplete`).
- **Bulgular**, motora veya süreye ne olursa olsun korunur.
- **Arızalar.** Düzgün bitmeyen bir çalışmadan sonra tarama sonraki parçayla sürer. İki böyle çalışmadan sonra
  (motor veya imzaları hiç kullanılamıyorsa hemen) motor bu tarama için bırakılır: kalan dosyaların yalnız
  hash'i karşılaştırılır ve bunlar `notExamined` olur.
- **Tek imza takımı.** Bir taramanın bütün parçaları aynı imzaları kullanır; imza deposu varken tarama onları
  sonuna kadar tutar. Yine de farklı çıkarlarsa (bu yalnız geliştirici klasöründe olabilir) motor bırakılır ve
  rapor bunu söyler (`signatures_changed`).

## Hızlı tarama

Yalnız Windows'ta vardır. Kişi bir yer seçmeden, zararlı programların genellikle geldiği veya başladığı yerlere
bakar; en çok on dakika sürer. Yerleri, bu sırayla (`nazar-agent`, `quick`; sayılar `batches.rs` içindedir):

| Yer | Süre payı | Neler girer |
|---|---|---|
| İndirilenler | %35 | Klasör ve alt klasörleri |
| Başlangıç | %15 | İki başlangıç klasörü ile kullanıcının ve bilgisayarın `Run` ve `RunOnce` anahtarları; 32 bit olanlar dahil |
| Masaüstü | %15 | Klasör ve alt klasörleri |
| Geçici dosyalar | %10 | Kişinin kendi klasörü; Nazar'ın ve motorun tarama sırasında kullandığı klasör dışında |
| Çalışan programlar | %25 | Windows gösterdiği ölçüde programların dosyaları |

- **Süre.** Bir yerin parçaları kendi payına göre planlanır; artırdığı süre sonrakilere geçer. Başlamış bir parça
  paydan sonra da sürebilir: 30 saniye, tahmini daha uzunsa o kadar; ama işin sonunu hiç aşamaz. Çünkü durdurulan bir
  çalışma hiçbir şeyi kanıtlamaz. Sonraki yerler o zaman kalanı paylaşır. İlk parça küçüktür, ilk payın dörtte biri
  kadar; bilgisayarın ne kadar hızlı olduğunu gösterir. Bir yerin bitiremedikleri `notExamined` olur ve orada sıra
  gelmedi diye sayılır. Dosyaların toplanması da aynı paylarla bölünür.
- **Sıra.** Klasörlerde en yeni, öteki iki yerde en küçük dosyalar önce gelir. İki yere giren dosya ilkinde sayılır;
  aynı zamanda başlıyor veya çalışıyorsa türüne ve boyutuna bakılmadan orada ötekilerden önce incelenir.
- **Tür.** Klasörlerde yalnız program taşıyabilen veya başlatabilen dosyalar incelenir: programlar, kurulum dosyaları,
  betikler, kısayollar, arşivler, disk görüntüleri, Office dosyaları, PDF ve web sayfaları. Buna ad karar verir;
  başka bir adın arkasında ilk baytlara bakılır, böylece `foto.jpg` adlı bir program atlanmaz. Kalanlar sayılır
  (`other_kind`).
- **Boyut.** Klasörlerde 100 MB'tan büyük dosya dışarıda bırakılır ve sayılır (`too_large`). O dosya `notExamined` olur.
- **Başlangıç kayıtları.** Komut yalnız okunur; hiç çalıştırılmaz, hiçbir kabuğa verilmez. Değişkenler yerine konur,
  kısayollar okunur; `rundll32`, `regsvr32`, `wscript`, `cscript`, `mshta`, `powershell`, `pwsh` ve `cmd` arkasında
  başlattıkları dosya da aranır. Dosyaya ulaşmayan veya anlaşılamayan kayıt, kaydın adıyla bildirilir.
- **Hiçbir şey başlatmayan kayıtlar.** Boş olan veya programı bu bilgisayardaki bir sürücüde tam yoluyla gösterdiği
  hâlde orada dosyası olmayan bir kayıt defteri kaydı hiçbir şey başlatmaz; yani atlanan bir şey yoktur. Sayılır
  (`withoutEffect`), adı yazılır ve taramayı eksik yapmaz. Her kuşkuda kayıt eksik sayılmayı sürdürür: klasörsüz ad,
  bilinmeyen değişken, yerinde olmayan sürücü, okunamayan klasör, kısayol (Windows dosyasını başka yerde arayabilir) ve
  yalnız bir parametrenin gösterdiği dosya. Komut satırının
  kendisi rapora hiç girmez, çünkü içinde parola bulunabilir.
- **Bulut ve ağ.** Yalnız bulutta duran dosyalara her yerde olduğu gibi dokunulmaz. Ağ veya bulut sürücüsündeki bir yer
  ya da program açılmaz; bildirilir (`network_place`).
- **Sonuç.** En iyi durumda `unverified` olur, hiçbir zaman `no_known_gap` olmaz. Sıra gelmeyen, çok büyük veya
  okunamayan dosyalar ve çözülemeyen başlangıç kayıtları onu `incomplete` yapar. Başka türden dosyalar ve Windows'un
  dosyasını göstermediği programlar yapmaz, ama ikisi de yazılır.

Hizmetlere, zamanlanmış görevlere, belleğe, yüklenmiş kitaplıklara ve tarayıcı eklentilerine bakmaz. Python, Java veya
`msiexec` programının ne başlattığını ve bir toplu iş dosyasının içinde ne yazdığını izlemez; orada programın veya toplu iş dosyasının kendisi incelenir.

USB bellekler ve hafıza kartları: Masaüstü, Windows'un çıkarılabilir saydığı ve içinde okunabilir ortam bulunan
sürücüleri listeler. BitLocker ile kilitli bellek listede yer almaz. Harici diskler Windows için sabit disktir; onlar "Klasör
seç" ile taranır. Tarama sırasında çıkarılan bellek eksik bir rapor verir.
- **İptal**, eskisi gibi taramayı rapor olmadan bitirir.

## Motor çalışması ne zaman tamdır

Bir çalışma ancak şunların hepsi sağlanırsa tam sayılır:

1. Program dosyaları sabitlenmiş listeyle eşleşir ve program sabitlenmiş sürümü bildirir.
2. Süreci Nazar durdurmamıştır; süreç kendiliğinden 0 veya 1 çıkış koduyla bitmiştir.
3. Bitiş özeti vardır ve sabitlenmiş sürümü gösterir.
4. Her çıktı satırı listedeki bir dosyaya ya da özete aittir.
5. Çıkış kodu sonuçlarla uyuşur: yalnız bir şey bildirilmişse 1'dir.
6. Listedeki her dosyanın bir sonucu vardır.
7. Özet, en az bir imzanın yüklendiğini söyler. İmzasız motor her şeye "OK" der.
8. Motor ve imza dizinlerinde çalışmadan önce ve sonra aynı, değişmemiş dosyalar vardır. Yoksa
   hangi imzaların kullanıldığı bilinmez ve rapor hiçbirinin adını vermez.

Tam sayılmayan bir çalışmanın yalnız bulguları korunur: ona verilen her dosya, motor daha önce "OK" demiş
olsa bile, `notExamined` olur.

Çıkış kodu 2'nin bir istisnası vardır. ClamAV bu kodu yalnız tek tek dosyalar işlenemediğinde de
kullanır; örneğin dosya kilitliyse, kaybolmuşsa veya boyut sınırını aşıyorsa. Çalışma düzgün
bitmişse, her dosyanın sonucu varsa ve şikâyet adı belli bir dosyaya bağlanabiliyorsa motorun
durumu `ran` olur; eksik yalnız o dosyalara yazılır: kilitli veya kaybolmuş dosya `notExamined`,
motor sınırını aşan dosya `partiallyExamined` olur.

## Nazar'ın kendi kapsam denetimi

ClamAV, şifreli içerik ve aşılan sınır bildirimleri açık olarak çalıştırılır. Nazar bu
bildirimleri bulgu değil, eksik olarak okur. Ancak bunlar yetmez: ClamAV 1.5.5'in ZIP64
girdilerini, LZMA ile sıkıştırılmış ZIP girdilerini ve yarım kalmış ZIP dosyalarını sessizce
atlayıp "OK" dediği gözlemlendi. Bu yüzden kapsam denetleyicisi her dosyaya kendisi bakar.

**Ne okur.** Dosyanın ilk ve son baytlarını; ZIP ailesinde (zip, docx, xlsx, jar, apk ve
benzerleri) ayrıca bitiş kayıtlarını, merkezi dizini ve her yerel başlığın sabit bölümünü.
Dosya adının bir etkisi yoktur. Hiçbir şeyi açmaz, sabit okuma bütçeleriyle çalışır ve `unsafe`
kod içermez.

**Ne bildirir.**

| Gözlem | Kod | Sınıf |
|---|---|---|
| Şifreli girdiler veya şifreli dizin | `encrypted_content` | `partiallyExamined` |
| ZIP64 girdileri veya ZIP64 bitiş kaydı | `zip64_entry` | `partiallyExamined` |
| Sıkıştırmasız, Deflate, Deflate64 ve bzip2 dışındaki sıkıştırma | `unsupported_compression` | `partiallyExamined` |
| Eksik, yarım veya okunamayan dizin | `damaged_archive` | `partiallyExamined` |
| Birbiriyle çelişen başlık alanları, çakışan girdiler, girdilerin önünde, arasında veya arkasında hiçbirine ait olmayan veri | `inconsistent_archive` | `partiallyExamined` |
| Motor sınırlarını aşan, bildirilmiş boyut veya sayı | `limit_exceeded` | `partiallyExamined` |
| RAR arşivi | `unsupported_container` | `partiallyExamined` |
| Ana akışın yanındaki NTFS veri akışları (`Zone.Identifier` dışında) | `additional_streams` | `partiallyExamined` |
| Başka türden bir dosyanın, örneğin kendi kendini açan bir programın içindeki ZIP, RAR, 7z veya CAB arşivi | `embedded_archive` | `coverageUnverified` |
| Denetimin kendisi tamamlanamadı | `inspection_failed` | `coverageUnverified` |
| Tanınan başka bir kapsayıcı: 7z, gzip, bzip2, xz, zstd, tar, CAB, ISO, OLE2, PDF | sayılır, listelenmez | `coverageUnverified` |

ZIP girdileri arasındaki veri tanımlayıcıları (data descriptor), sıfır baytları ve Android
paketlerinin imza bloğu gizli veri sayılmaz. Başka bir dosyanın içindeki arşiv ilk 100 MiB içinde
aranır; bu aynı zamanda motorun boyut sınırıdır. Arşiv ancak başlık baytlarının ardındaki alanlar
da anlamlıysa sayılır. Dosya ve klasörlerin akışlarını dosya gezgini listeler; bir klasörün
akışları hiçbir dosyanın sınıfını değiştirmeden taramayı `incomplete` yapar.

**Neyi göremez.**

- **Bozuk içerik.** Yapısı düzgün ama sıkıştırılmış verisi bozuk bir ZIP'i ne motor ne de Nazar
  fark eder.
- **İç içe arşivler.** Yalnız en dış düzey denetlenir. ZIP içindeki arşiv motora kalır ve
  içindeki bir eksik fark edilmeyebilir.
- **Bilinmeyen biçimler.** Yukarıdaki tabloda bulunmayan bir kapsayıcı sıradan dosya sayılır ve
  `examined` olarak sayılabilir. Başka bir dosyanın içindeki arşivin başlığı değiştirilmişse veya
  arşiv aranmayan bir türdense aynı şey geçerlidir.
- **Arşivin kendisine ait yerler.** Açıklamalar, ek alanlar, veri tanımlayıcısının yeri ve Android
  paketinin imza bloğu, bildirilmeyen veri taşıyabilir.
- **`Zone.Identifier` akışı.** İçeriği ne incelenir ne de bildirilir.
- **Yanlış bildirimler.** Boyutlar arşivin kendi başlıklarından alınır; bunlar yalan
  söyleyebilir.

## Kapsam sınıfları ve genel düzeyler

Her dosya en iyi sınıfta başlar; her gözlem onu ancak düşürebilir.

| `coverageCounts` alanı | Anlamı |
|---|---|
| `examined` | İçerik motoru dosyayı işledi ve bir eksik fark edilmedi |
| `structureVerified` | ZIP arşivi: yapısı denetlendi ve motordan bir şey gizlemiyor. İçeriği doğrulanmadı |
| `coverageUnverified` | Tamamının incelenip incelenmediği bilinmiyor veya hazır bir içerik motoru yoktu |
| `partiallyExamined` | Bir bölümün dışarıda kaldığı biliniyor |
| `notExamined` | Dosya okunamadı, değişti veya motor sonucu yok |

`overallCoverage` değerini yalnız Agent hesaplar; istemci onu olduğundan iyi gösteremez.

| `overallCoverage` | Anlamı |
|---|---|
| `no_known_gap` | İçerik motoru çalıştı ve hiçbir eksik fark edilmedi. Dosyaların güvenli olduğu anlamına gelmez |
| `unverified` | Bilinen bir eksik yok; ancak en az bir dosya `coverageUnverified`, yalnız bulutta duran dosyalar var veya içerik motoru yapılandırılmamış |
| `incomplete` | En az bir dosya kısmen incelendi ya da incelenmedi, süre veya dosya sınırına ulaşıldı, bir şey atlandı, rapor kısaltıldı ya da yapılandırılmış bir motor işini tamamlamadı |

İçerik motoru yapılandırılmamışsa veya yapılandırılmış motor kullanılamıyorsa yalnız hash'ler
karşılaştırılır. Bu, içeriğin incelenmesi değildir: o zaman hiçbir dosya, yapısı sağlam bir arşiv
bile, `coverageUnverified` düzeyinden iyi olamaz. Genel düzey, motor yapılandırılmamışsa en iyi
durumda `unverified`, yapılandırılmış motor kullanılamıyorsa `incomplete` olur.

## Motor dosyalarına güven

- ClamAV'ın Windows programlarında kod imzası yoktur. Bu yüzden tarayıcının, kitaplıklarının ve
  sertifikasının SHA-256 değerleri `nazar-engine` içinde sabitlenmiştir. Dosyalar Agent başladıktan sonra ve her taramadan
  önce yeniden denetlenir; farklı bir dosya, fazladan bir kitaplık veya fazladan bir sertifika
  motoru kullanılamaz yapar. Windows'ta denetlenen dosyalar ve imza dosyaları, değiştirilemesin
  diye çalışma boyunca açık tutulur. Her platformda iki dizin çalışmadan önce ve sonra
  karşılaştırılır.
- Resmî imza veritabanlarını yüklerken ClamAV'ın kendisi doğrular. Dizindeki başka imza
  dosyalarını kimse doğrulamaz; rapor onları SHA-256 değeriyle bildirir.
- UnRAR kitaplığının lisansı kısıtlıdır ve kullanılmaz. ClamAV, RAR başlık baytları taşıyan
  dosyalara bu kitaplık varken de yokken de "OK" dedi. Yalnız başlık baytları denendi, gerçek bir
  RAR arşivi denenmedi. Nazar RAR'ı kendisi tanır ve içeriğinin incelenemediğini bildirir.
- Depoda ne motor programı ne de ClamAV imza veritabanı bulunur.

## Motor sürecinin sınırlandırılması

| | Windows | Linux ve macOS |
|---|---|---|
| Ortam, çalışma dizini, geçici dizin | Temiz ortam; her çalışmaya özel, sonra (Agent zorla kapatıldıysa bir sonraki başlangıcında) silinen dizin | Aynı |
| Yetki | Düşük bütünlük düzeyi: kullanıcının dosyalarını okuyabilir ama değiştiremez; yazma için yalnız kendi geçici dizini açılır | Agent ile aynı yetki |
| Süreç | Tek sürece izin veren, Agent'la birlikte sonlanan iş nesnesi (job object) | Ayrı süreç grubu; Agent taramayı durdurduğunda veya kendisi biterken sonlandırır. Agent zorla kapatılırsa Linux'ta üst sürecin bitiş sinyaliyle sonlanır, macOS'ta sonlanmaz |
| Bellek | En fazla 3 GiB | Sınır yok |

Adı konmuş sınırlar: motor her platformda kullanıcının kendi hesabıyla çalışır ve işletim
sistemi onun ağ erişimini kesmez. Taramanın bir bağlantı açıp açmadığı ölçülmedi; bu 5. aşamada
planlanmıştır.

Sabitlenmiş dosya listesi yalnız Windows x64 için vardır. Bu yüzden Linux ve macOS'ta
yapılandırılan ClamAV motoru `unavailable` olarak bildirilir; motor bugün yalnız Windows'ta
kullanılabilir.

## İmza güncellemeleri

`nazar-engine`, resmî imzaları getiren ve saklayan bölümü içerir. Onu Agent çalıştırır, ne zaman
çalışacağına masaüstü karar verir ve durumu gösterir.

İlk ilke: bozuk veya yarım inmiş bir güncelleme çalışan kurulumu hiçbir zaman bozmaz; hiçbir şeye
kanıtsız "güncel", "denetlendi" veya "güncellendi" denmez.

**Verinin kaynağı.** İndirmeyi yalnız resmî program `freshclam` 1.5.5 yapar; her güncellemede bir kez,
`database.clamav.net` adresinden. En yeni sürümleri sistemin DNS'ine sorar, HTTPS kullanır; kendi
sürümünü, işletim sistemini, mimariyi, hep aynı kalan rastgele bir kimliği ve eldeki imzaların tarihini
(`If-Modified-Since`) gönderir. Nazar buna bir şey eklemez.

**Depo.** Her imza takımı kendi klasöründe bir *kuşaktır*; yanında adların, boyutların ve SHA-256
değerlerinin kaydı durur. Hangisinin kullanıldığını küçük bir dosya, `active`, söyler. Bir önceki kuşak
saklanır. Tarama, kullandığı kuşağı kilitle tutar; o sırada kuşak ne değişir ne silinir.

**Bir güncellemenin adımları**

1. Deponun kilidi alınır; iki Agent olsa bile tek güncelleme çalışır. Zorla kapatılmış çalışmaların
   artıkları silinir: yalnız Nazar'ın kendi işaretini taşıyan klasörler, bağlantılar izlenmeden.
2. Bekleme süresine uyulur: sunucunun verdiği süre ya da süre verilmeden reddedilince veya yama
   bulunamayınca Nazar'ın kendi 4 saatlik süresi. Bu sürede hiçbir şey başlatılmaz. Yanlış saatin buna
   etkisi aşağıda, "Saat" bölümündedir.
3. Güncelleyicinin sabitlenmiş 15 dosyası ve 1 GiB boş disk alanı denetlenir.
4. Etkin kuşak bir hazırlık klasörüne kopyalanır ve kopyalanırken kaydıyla karşılaştırılır.
5. Güncelleyici bu kopya üzerinde çalışır. Kimliği ve bekleme süresini tutan durum dosyası, başarısız
   olanlar dahil her çalışmadan sonra dışarıda saklanır.
6. Sonuç, dosya başlıklarındaki önceki ve sonraki sürümlerle bilinen çıktı satırlarından belirlenir.
   Tek başına çıkış kodu 0 "bilinmiyor" demektir; çünkü `freshclam` onu eksik yamada, reddedilince
   veya bozuk dosyada da döndürür.
7. Doğrulama: üç veritabanının her birinin tek biçimi, her `.cvd` yanında ayrı imza dosyası, bunların
   dışında hiçbir şey; etkin kuşaktakinden veya bugüne kadar etkin olmuş en yüksekten düşük sürüm yok;
   daha önce reddedilmiş içerik yok. Ardından gerçek tarayıcı takımı yükler ve iki zararsız örneği
   inceler; birini, yalnız bu çalışma için var olan kendi kuralımızla bulmak zorundadır. Tam çalışma
   koşullarının hepsi geçerlidir.
8. Kayıt yazılır, klasör yerine taşınır ve `active` tek adımda değiştirilir.

Süreç hangi noktada biterse bitsin, `active` doğrulanmış bir kuşağı gösterir. `active` yoksa veya
bozuksa ya da gösterdiği kuşak değiştirilmişse, doğrulanan en yeni öteki kuşak kullanılır ve depo bunu
bildirir.

**Sonuçlar.** Güncellendi; zaten güncel; belirli bir zamana kadar bekliyor; ya da bir başarısızlık:
çevrimdışı veya ad çözülemedi, bağlantı kurulamadı, sunucu reddetti, beklenmeyen yanıt, yama yok, bozuk
veya doğrulanamayan veri, daha düşük sürüm, daha önce reddedilmiş içerik, yetersiz disk alanı, iptal
edildi, süre doldu, güncelleyici dosyaları eksik veya değişmiş, tarayıcı doğrulayamadı, başka güncelleme
çalışıyor, depo hatası, bilinmiyor. Hiçbiri kimliği, bir adresi veya bir yolu içermez. "Son denetim"
yalnız sunucunun daha yenisini sunmadığı kanıtlanınca yazılır ve kullanılan imzalara aittir: geri dönüşten
sonra, yeni bir kanıta kadar son denetim yoktur.

**Geri dönüş.** Tarayıcı etkin kuşağı yükleyemezse Agent, depoyu arka planda geri döndürür. Buna yalnız
tarayıcının bir imza dosyasını yükleyemediğini kendisinin söylemesi veya imzaların boş çıkması yol açar;
çökme, zaman aşımı veya bellek yetersizliği ne taramada ne de depo bir kuşağı doğrularken açar. Bu iletiler,
tam satır olarak ve çıkış kodu 2 ile, `Can't verify database integrity`, `Broken or not a CVD file` ve
`Malformed database` satırlarıdır. Depo önceki kuşağı tarayıcıyla doğrular, ona geçer ve
başarısız olanın içeriğini bir daha etkinleştirmez.
Başka çalışan kuşak yoksa başarısız olan bir kez daha denenir; yine başarısız olursa depo boş kalır ve
sonraki güncelleme sıfırdan başlar.

**Tarama ve güncelleme.** Taramalar önce gelir:

- Tarama, kuşağını baştan sona tutar. Güncelleme onu hiç değiştirmez; sonraki tarama, Agent yeniden
  başlatılmadan yenisini kullanır.
- Doğrulama yaklaşık 1 GB bellek ister. Hazır olduğu anda süren taramaları bekler, sonrakileri
  beklemez; yoksa birbirine binen taramalar onu sonsuza kadar erteleyebilirdi.
- Doğrulama sırasında başlayan tarama beklemez. İkisi, iki tarama gibi yan yana çalışır.
- Sağlık, iptal ve tarama istekleri güncellemeyi hiç beklemez. Masaüstü Agent'ı kapatırsa veya Agent zorla
  kapatılırsa güncelleyici de onunla biter (macOS'ta bitmez, aşağıya bakın).
- İstenen kuşak artık yoksa Agent bunu hemen söyler ve motora arka planda bakar. Masaüstü taramayı, bu
  iş bitince bir kez yineler. Bunu en çok 30 saniye, taramanın süre bütçesi içinde bekler; o sırada iptal
  edilebilir.

**Zorla kapatılan masaüstü.** Masaüstü, Agent'ın standart girişinin yazma ucunu elinde tutar ve oraya
hiçbir şey yazmaz. Masaüstü nasıl biterse bitsin, ilk bağlantıdan önce bile, sistem bu ucu kapatır. Agent o
zaman tarayıcısını, güncelleyicisini ve kendisini sonlandırır. Süreç numarası kullanılmaz; bu yüzden yeniden
kullanılan bir numara onu yanıltamaz. Elle başlatılan Agent bunu yalnız `--end-with-input` ile yapar.

**Onay ve zamanlama.** Kararı web sayfası değil, masaüstünün kendi kodu verir. Bugünkü metne verilmiş bir
onay yoksa Agent'tan güncelleme istemez; Agent da kişinin onayladığını söylemeyen bir isteği reddeder. Onay ve
kendiliğinden denetim anahtarı, uygulama veri klasöründeki küçük `settings` dosyasındadır; eksik veya bozuk
dosya onay yok sayılır. Onayın geri alınması süren güncellemeyi iptal eder; bunu doğrulamayan Agent
durdurulur ve masaüstü ancak o gerçekten bitince başarı bildirir. Dosya her karardan önce yeniden okunur;
böylece başka bir pencerede geri alınan onay burada da geçerlidir. Başka bir pencerede o sırada süren
güncelleme, o pencerenin bir sonraki bakışında, en çok bir dakika sonra durdurulur. Dosyaya yazılamayan
bir geri alma, kendi penceresinde yeni bir onaya kadar geçerlidir.

**Ekranlar.** Güncellemelerin tek yeri Güvenlik sayfasının ilk bölmesidir; ana sayfa ve tarama sayfası
imzaların tarihini ve yaşını gösterir ve oraya götürür. Onayı ayrı bir pencere sorar; hiçbir şeyi
değiştirmeyen yanıt önceden seçilidir. Pencere sunucuyu, boyutları ve sunucunun ne öğrendiğini yazar.
Sayfadaki ve programdaki onay metninin sürümü farklıysa onay sorulmaz. Her kodun Türkçe ve İngilizce
karşılığı vardır; kodun kendisi yalnız "Teknik ayrıntılar" altında görünür. Sayfa durumu, bir iş
sürerken 1,5 saniyede bir, onun dışında 30 saniyede bir yeniden sorar; sormak hiçbir denetimi başlatmaz.

| Yaş (en yeni yapım tarihine göre) | Nasıl gösterilir |
|---|---|
| En çok 3 gün | Olağan |
| 3 günden çok, en çok 7 gün | Yazılır, uyarı verilmez |
| 7 günden çok | Ana sayfa uyarır ve ne yapılacağını söyler; son 24 saatteki bir denetim daha yenisinin olmadığını kanıtladıysa güncelleme önerilmez |
| Saat, yapım tarihinden veya kayıtlı bir zamandan geride | Yaş yazılmaz; sorunun saat olduğu söylenir |

Yaş taramayı hiç engellemez, sonucunu da değiştirmez. Ana sayfada bulgu ve eksik kalan son tarama ondan
önce gelir. Tarama sonucu, kullandığı imzaların tarihini gösterir; o sırada yedi günden eskiyseler bunu
da yazar.

| Denetim | Ne zaman |
|---|---|
| Kendiliğinden | Açıksa ve kanıtlanmış son denetim en az 24 saatlikse. Başlangıçtan 10 saniye sonra, ardından program çalıştıkça her dakika bakılır. Son başarısızlığın, son yeni imzaların ve bu pencerenin son denemesinin üzerinden en az 4 saat geçmelidir |
| Kişinin istediği | Kanıtlanmış bir denetimden sonraki bir saat içinde yapılmaz; başarısızlıktan sonra yapılabilir |
| Her ikisi | Deponun bekleme süresi dolmadan hiç yapılmaz |

Saat geri alındığında olduğu gibi gelecekte kalan bir zaman denetimi geciktirmez; bir pencerenin iki
denemesi arasındaki 4 saat ise saate bağlı değildir. İptal edilen güncelleme başarısızlık olarak
kaydedilmez; bu yüzden program yeniden başlatılınca kendiliğinden bir denetim yapılabilir.

**Saat.** Sürümler hiçbir zaman saate göre karşılaştırılmaz; bu yüzden yanlış saat güncellemeyi kendi
başına durdurmaz. Saat, imzaların yapım tarihinden veya kayıtlı bir zamandan gerideyse durum bunu
söyler. Nazar'ın kendi beklemesi şu andan başlayarak 4 saati geçmez. Sunucunun verdiği süre hiç
kısaltılmaz. Saatin, sürenin fark edildiği andan geride olduğu sonradan görülürse ne kadarının geçtiği
bilinemez: süre o zaman yanlış saatin verdiği tarihe kadar değil, o andan başlayarak tam uzunluğu kadar
sürer. Agent böyle bir süreyi kaydetmeden zorla kapatılır ve saat bir sonraki başlangıçtan önce
düzeltilirse yine o tarih geçerli olur.

**Güncelleyici süreci**

| | Windows | Linux | macOS |
|---|---|---|---|
| Yetki | Kullanıcının hesabı, orta bütünlük düzeyi (medium integrity), kaldırılabilen ayrıcalıklar olmadan | Agent ile aynı | Agent ile aynı |
| Agent ile birlikte biter | Evet, tek süreçli iş nesnesi | Evet, üst sürecin bitiş sinyaliyle | Hayır |
| Bellek | En çok 1 GiB | En çok 1 GiB adres alanı | Sınır yok |
| Süre | En çok 15 dakika, iptal edilebilir | Aynı | Aynı |
| Ortam | `SystemRoot` ve `OPENSSL_CONF=NUL` | `OPENSSL_CONF=/dev/null` | Linux ile aynı |

Tarayıcının düşük bütünlük düzeyinde çalışmaz; çünkü Windows o düzeyde kullanıcının sertifika deposunu
açmasına izin vermez ve HTTPS kurulamaz. Bu yüzden sistem, nereye yazdığını sınırlamaz. Tarayıcının
kendi sınırları değişmemiştir. Linux ve macOS'ta yalnız başlatma ve sonlandırma, taklit bir programla
yapılmıştır; bu sistemler için sabitlenmiş dosya listesi olmadığından orada güncelleme çalışamaz.

**Bilinen sınırlar**

- Bir sunucu eski bir sürümü tutarlı biçimde en yeni diye gösterirse "zaten güncel" yanlış olur. Bunu
  yapım tarihi gösterir.
- Depodaki sağlama değerleri bozulmayı gösterir; aynı kullanıcıya ait bir programın bilerek yaptığı
  değişikliği göstermez.
- Boş disk alanı yalnız başlamadan önce denetlenir. Hazırlık klasöründe 1 GiB'tan çok verisi olan
  güncelleyici, sonu gelmeyen bir yanıtta olduğu gibi, durdurulur.
- Güncelleyici, sunucunun başka bir adrese yönlendirmesini izler; o adres de sunucunun öğrendiklerini
  öğrenir. Oradan gelen veri aynı doğrulamadan geçmek zorundadır.
- Geçiş, sürecin her adımda bitmesine dayanır; elektrik kesintisi denenmemiştir.

## Yapılandırma

Agent mutlak dizinleri kendi ortam değişkenlerinden okur:

| Ayar | İçerik |
|---|---|
| `NAZAR_CLAMAV_ENGINE_DIR` | Sabitlenmiş listeyle eşleşen program dosyaları |
| `NAZAR_CLAMAV_DB_DIR` | Geliştiricinin imza dosyaları. Depodan önce gelirler ve o zaman güncelleme kapalıdır |
| `NAZAR_CLAMAV_STORE_DIR` | İmza deposu; gerektiğinde Agent oluşturur. Bu ayarı masaüstü verir |
| `NAZAR_CLAMAV_TEMP_DIR` | Geçici dosyalar için var olan, kullanıcının içinde klasör oluşturabildiği bir dizin. Windows'ta Agent yalnız kendi oluşturduğu yeni klasörü kullanıcıya, yöneticilere ve sisteme ayırır; başka hiçbir yetkiyi değiştirmez |

Motor; program dosyalarını, geçici dizini ve iki imza dizininden birini gerektirir. Hiçbiri yoksa veya
yalnız depo verilmişse `not_configured`, yalnız bir kısmı varsa `unavailable` olur. Güncelleyici dosyaları
bulunmayan bir motor dizini yine tarar; güncelleme o zaman `updater_missing` olur.

Bu ayarlar yalnız geliştirme içindir; deneme derlemesi dördünü de kendisi verir. Agent bunları okurken sürüm kanalını denetlemez. Masaüstü denetler:
geliştirme derlemesi Agent'a yerel uygulama veri klasöründe ona ait bir depo verir
(`signatures/<kanal>/store`; 31 Aralık 2026'ya kadarki Windows derlemeleri bunu gezici bölümde tutuyordu,
orada kalan klasör ne kullanılır ne silinir); öteki derlemeler dört ayarı da boşaltır, klasör oluşturmaz ve her güncelleme
komutuna `not_available` yanıtını verir.

## Windows deneme kurulumu

`npm run desktop:trial`, projeyi tanıyan birkaç kişi için imzasız bir kurulum dosyası yapar. Bu bir sürüm
değildir ve yayımlanmaz. Cargo özelliği `trial`, geliştirme veritabanı kanalını korur; değişen, şeylerin
nereden geldiğidir:

- Masaüstü Agent'a motor klasörü olarak kurulumdaki `clamav` klasörünü, depo ve geçici klasör olarak
  kullanıcının yerel uygulama verilerini verir. `NAZAR_CLAMAV_DB_DIR` boşaltılır, `NAZAR_SMOKE_DATA_ROOT`
  okunmaz; bilgisayardaki hiçbir `NAZAR_*` ayarı geçerli olmaz. Denetim yine sabitlenmiş özetlerdir: eksik
  veya değişmiş bir motor dosyası motoru `unavailable` yapar.
- Derlemenin kendi kimliği (`com.celikbros.nazar.trial`), program adı ve klasörleri vardır. Başka bir Nazar
  derlemesinin verilerine dokunmaz.
- Kurulum dosyasında masaüstü, Agent, resmî ClamAV paketinin sabitlenmiş listelerde adı geçen dosyaları
  (UnRAR ve sürekli çalışan hizmet olmadan) ve lisans metinleri vardır; imza yoktur. Derleme, özetleri
  kopyalamadan önce ve sonra karşılaştırır.
- `THIRD-PARTY-NOTICES.txt` dosyasını derleme, cargo'nun ve paketleyicinin bağlandığını söylediği
  parçalardan yazar. Lisans metni olmayan bir parça, betikte adı yazmıyorsa derlemeyi durdurur.
- Yalnız o kullanıcı için, yönetici yetkisi olmadan kurulur. Dosyalar değiştirilmeden veya silinmeden önce
  açık bir Nazar kendi penceresinden kapatılır. Kaldırma; geçmişi, ayarları ve imzaları, silme kutusu
  işaretlenmedikçe bırakır. Bu verilerin içindeki bir klasör bağlantısı yalnız bağlantı olarak silinir;
  gösterdiği yerdeki dosyalar kalır.

## Bilinen sınırlar ve ertelenen işler

- **Maliyet.** 1. aşamada imzaların yüklenmesi yaklaşık 9–13 saniye, ağır yük altında daha uzun
  sürdü. 31 Aralık 2026'da tek bilgisayarda başlatma 12,6 saniye sürdü; motor saniyede yaklaşık 1 MB, programlarda
  0,8 MB inceledi ve 1,15 GB bellek kullandı. Birkaç parçalı tarama bu yüklemeyi her parça için yeniden öder.
  Bilgisayarda hiç dosyası olmayan bir yer de bir başlatmaya mal olur. Agent aynı anda iki taramaya izin verir; bu, her biri yaklaşık
  1 GB kullanan iki motor süreci demektir.
- **Sınırlar.** Seçilen bir yer için 15 dakikalık sınır değişmemiştir; bu yüzden büyük bir klasörün yalnız bir bölümü
  incelenir. Tarama kaldığı yerden sürdürülemez, baştan başlar. İptal edilen taramanın raporu yoktur.
- **Sağlık yanıtı**, Agent başladıktan sonra yapılan denetimi anlatır: program dosyaları, sürüm
  ve imzaların varlığı. Güncellemeden sonra yinelenir. İmzaları yüklemez. Bozuk bir veritabanını, içinde hiç
  imza olmayan imza
  dosyalarını ya da sonradan bozulan bir motoru taramanın kendisi fark eder; sağlık yanıtı yine
  `ready` der.
- **Durum değişikliği zamanı.** Windows'ta bir program bu zamanı bilerek değiştirebilir; bazı dosya
  sistemleri ise hiç vermez. Yerinde yeniden yazılıp böyle geri alınan bir dosya fark edilmez.
  Tersine, imzalı bir program veya kitaplık ilk kez çalıştırılınca Windows bu zamanı ilerletir; bu
  tarama sırasında olursa dosya değişmiş sayılır.
- **Dosya başına bulgu.** Motorun bir dosya için en fazla 64 bulgusu saklanır. Fazlası
  `reportTruncated` değerini açar ve tarama `incomplete` olur.
- **Artıklar.** Başlangıçta yalnız Agent'ın kendi kilit dosyasını taşıyan ve kilidi boşta olan çalışma
  dizinleri (`nazar-run-…`) ile Agent'ın, oluştururken zorla kapatılınca bıraktığı boş olanlar silinir. Bu kuraldan önceki derlemelerin bıraktığı dizinler kalır.
- **Unix, 6. aşamadan önce yapılacak.** macOS'ta zorla kapatılan Agent'ın motoru çalışmayı sürdürür,
  çünkü orada onu sonlandıracak bir şey yoktur. Unix'te `": "` içeren bir dosya adı sonuç satırını
  belirsiz yapabilir; belirsiz satır tanınmayan satır sayılır ve çalışmayı eksik yapar, ancak böyle
  her adın kapsandığı incelenmedi.
- **Arşiv içindeki adlar** gösterilmez. Motor bunları olduğu gibi yazdığı için kötü niyetli bir
  ad sahte sonuç satırı üretebilir. Bulgu, arşivin bütünü için bildirilir.
- **Yollar** 1.000 bayttan uzunsa, satır sonu içeriyorsa veya (Windows'ta) geçerli Unicode değilse
  motora verilmez; o dosyalar `notExamined` olur.
- **Henüz yapılmayanlar:** aynı akışın Ubuntu'da çalışması (6. aşama) ve imzalı sürüm (5. aşama).

## Testler

- **Sahte motor.** Küçük bir program tarayıcıyı taklit eder: çökme, takılma, çelişen çıkış kodu,
  tanınmayan satırlar, yanlış sürüm, değiştirilmiş program dosyaları. Bu testler ClamAV
  gerektirmez ve sürekli entegrasyon dahil her yerde çalışır.
- **Kapsam denetleyicisi.** Testler arşivleri bellekte üretir; rastgele değiştirilmiş arşivleri de
  dener.
- **Güncellemeler.** İki küçük program güncelleyiciyi ve tarayıcıyı taklit eder. Testler her sonucu,
  araya konmuş bağlantıları, aynı anda açılan iki depoyu, kuşağı tutan taramayı ve güncellemenin her
  adımından sonra biten süreci kapsar. Gerçek programlarla yapılan testler, resmî dosyaları veren
  `127.0.0.1` üzerindeki bir sunucuya sorar; motor dizininde `freshclam` ve kitaplıklarını gerektirir ve
  resmî sunucuya hiç gitmez. Bu başka kaynak yalnız test derlemelerinde vardır (`test-local-source`):
  hata ayıklama denetimleri olmayan bir derleme onunla başarısız olur, yalnız `127.0.0.1` kabul edilir ve
  hiçbir ayar onu seçemez.
- **Agent.** Testler sınıfları, genel düzeyi, rapor sınırlarını, iptali, parçaları, iki sınırı, arızalanan
  motoru, değişen imzaları ve yalnız bulutta duran dosyaları her bakış için kapsar. Dosyanın bulutta olup
  olmadığını testin kendisi söyler. Hızlı tarama, testin uydurduğu bir bilgisayarla denenir; bir test de
  Windows'tan gerçek klasörlerin, kayıtların ve programların adlarını ister ve hiçbirini açmaz.
  Güncellemeler için Agent'ı ayrı bir süreç olarak çalıştırıp IPC üzerinden sorarlar: başlatma, iptal,
  ilerleme, her evrede tarama, kaybolan kuşak, geri dönüş, her evrede zorla kapatılan Agent veya masaüstü,
  elle değiştirilen depo, aynı depoda iki Agent, yanlış saat, art arda yirmi güncelleme ve gerçek
  programlarla arızalı sunucu.
- **Masaüstü.** Testler onay dosyasını, ayarlanabilir bir saatle zamanlamayı, taramanın bir kez
  yinelenmesini ve sürüm kanallarını kapsar.
- **Gerçek motor.** Bu testler kendi zararsız dosyalarımızı ve imzalarımızı kullanır; bazıları
  resmî imzaları da yükler. Yalnız `NAZAR_CLAMAV_ENGINE_DIR` ve `NAZAR_CLAMAV_DB_DIR` verilmişse
  çalışırlar. Verilmemişse her biri çalıştırılmadığını yazar; ancak test aracı onu geçmiş sayar
  ve notu yalnız `cargo test -- --nocapture` ile gösterir. Sürekli entegrasyonda çalışmazlar.

Hiçbir test gerçek zararlı yazılım kullanmaz. Testler eksiklerin ve arızaların bildirildiğini
gösterir; ClamAV'ın ne kadar zararlı yazılım yakaladığı hakkında bir şey söylemez.
