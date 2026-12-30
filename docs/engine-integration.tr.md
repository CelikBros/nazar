# Tarama motorunun bağlanması

[English](engine-integration.en.md)

Bu belge, harici bir tarama motorunun Nazar Agent'a nasıl bağlandığını anlatır. İlk motor
ClamAV 1.5.5'tir. Bu iş [yol haritasının](roadmap.tr.md) 2. aşamasına aittir ve sürmektedir:
yalnız geliştirme içindir, kullanıcılara dağıtılmaz ve koruma değildir. İleti biçimi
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

Her tarama, kendisiyle birlikte biten tek bir tarayıcı süreci başlatır; ondan önceki kısa
başlatma yalnız sürümü sorar. Sürekli çalışan ClamAV hizmeti (daemon) kullanılmaz. Bu hizmet
Windows'ta yalnız kimlik doğrulaması olmayan bir yerel TCP bağlantısı sunar; 1. aşamada başka
bir süreç ona bir dosya taratabildi ve onu kapatabildi. Bunun bedeli, her taramanın imzaları
yeniden yüklemesidir.

Agent bir dosyanın hash'ini alırken boyutunu, değişiklik zamanını ve dosya kimliğini kaydeder;
motor bitince bunları karşılaştırır. Farklı çıkan dosya `changed_during_scan` koduyla
`notExamined` olur; o dosyaya ilişkin bulgu korunur.

## Motor çalışması ne zaman tamdır

Bir çalışma ancak şunların hepsi sağlanırsa tam sayılır:

1. Program dosyaları sabitlenmiş listeyle eşleşir ve program sabitlenmiş sürümü bildirir.
2. Süreci Nazar durdurmamıştır; süreç kendiliğinden 0 veya 1 çıkış koduyla bitmiştir.
3. Bitiş özeti vardır ve sabitlenmiş sürümü gösterir.
4. Her çıktı satırı listedeki bir dosyaya ya da özete aittir.
5. Çıkış kodu sonuçlarla uyuşur: yalnız bir şey bildirilmişse 1'dir.
6. Listedeki her dosyanın bir sonucu vardır.

Arızadan önce gelen sonuçlar korunur; sonucu olmayan her dosya `notExamined` olur.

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
| Birbiriyle çelişen başlık alanları, çakışan girdiler, fazladan veri | `inconsistent_archive` | `partiallyExamined` |
| Motor sınırlarını aşan, bildirilmiş boyut veya sayı | `limit_exceeded` | `partiallyExamined` |
| RAR arşivi | `unsupported_container` | `partiallyExamined` |
| Denetimin kendisi tamamlanamadı | `inspection_failed` | `coverageUnverified` |
| Tanınan başka bir kapsayıcı: 7z, gzip, bzip2, xz, zstd, tar, CAB, ISO, OLE2, PDF | sayılır, listelenmez | `coverageUnverified` |

**Neyi göremez.**

- **Bozuk içerik.** Yapısı düzgün ama sıkıştırılmış verisi bozuk bir ZIP'i ne motor ne de Nazar
  fark eder.
- **İç içe arşivler.** Yalnız en dış düzey denetlenir. ZIP içindeki arşiv motora kalır ve
  içindeki bir eksik fark edilmeyebilir.
- **Bilinmeyen biçimler.** Yukarıdaki tabloda bulunmayan bir kapsayıcı sıradan dosya sayılır ve
  `examined` olarak sayılabilir.
- **Yanlış bildirimler.** Boyutlar arşivin kendi başlıklarından alınır; bunlar yalan
  söyleyebilir.

## Kapsam sınıfları ve genel düzeyler

Her dosya en iyi sınıfta başlar; her gözlem onu ancak düşürebilir.

| `coverageCounts` alanı | Anlamı |
|---|---|
| `examined` | Dosya işlendi ve bir eksik fark edilmedi |
| `structureVerified` | ZIP arşivi: yapısı denetlendi ve motordan bir şey gizlemiyor. İçeriği doğrulanmadı |
| `coverageUnverified` | Tamamının incelenip incelenmediği bilinmiyor |
| `partiallyExamined` | Bir bölümün dışarıda kaldığı biliniyor |
| `notExamined` | Dosya okunamadı, değişti veya motor sonucu yok |

`overallCoverage` değerini yalnız Agent hesaplar; istemci onu olduğundan iyi gösteremez.

| `overallCoverage` | Anlamı |
|---|---|
| `no_known_gap` | İçerik motoru çalıştı ve hiçbir eksik fark edilmedi. Dosyaların güvenli olduğu anlamına gelmez |
| `unverified` | Bilinen bir eksik yok; ancak en az bir dosya `coverageUnverified` veya içerik motoru yapılandırılmamış |
| `incomplete` | En az bir dosya kısmen incelendi ya da incelenmedi, dosya seçimi veya rapor yarıda kesildi ya da yapılandırılmış bir motor işini tamamlamadı |

İçerik motoru yoksa `examined` yalnız kesin hash motorunun dosyayı okuduğu anlamına gelir; genel
düzey o zaman en iyi durumda `unverified` olur.

## Motor dosyalarına güven

- ClamAV'ın Windows programlarında kod imzası yoktur. Bu yüzden tarayıcının, kitaplıklarının ve
  sertifikasının SHA-256 değerleri `nazar-engine` içinde sabitlenmiştir. Dosyalar Agent başladıktan sonra ve her taramadan
  önce yeniden denetlenir; farklı bir dosya, fazladan bir kitaplık veya fazladan bir sertifika
  motoru kullanılamaz yapar. Windows'ta denetlenen dosyalar, değiştirilemesin diye çalışma
  boyunca açık tutulur.
- Resmî imza veritabanlarını yüklerken ClamAV'ın kendisi doğrular. Dizindeki başka imza
  dosyalarını kimse doğrulamaz; rapor onları SHA-256 değeriyle bildirir.
- UnRAR kitaplığının lisansı kısıtlıdır ve kullanılmaz. ClamAV, RAR başlık baytları taşıyan
  dosyalara bu kitaplık varken de yokken de "OK" dedi. Yalnız başlık baytları denendi, gerçek bir
  RAR arşivi denenmedi. Nazar RAR'ı kendisi tanır ve içeriğinin incelenemediğini bildirir.
- Depoda ne motor programı ne de ClamAV imza veritabanı bulunur.

## Motor sürecinin sınırlandırılması

| | Windows | Linux ve macOS |
|---|---|---|
| Ortam, çalışma dizini, geçici dizin | Temiz ortam; her çalışmaya özel, sonra silinen dizin | Aynı |
| Yetki | Düşük bütünlük düzeyi: kullanıcının dosyalarını okuyabilir ama değiştiremez; yazma için yalnız kendi geçici dizini açılır | Agent ile aynı yetki |
| Süreç | Tek sürece izin veren, Agent'la birlikte sonlanan iş nesnesi (job object) | Ayrı süreç grubu; Agent taramayı durdurduğunda sonlandırır |
| Bellek | En fazla 3 GiB | Sınır yok |

Adı konmuş sınırlar: motor her platformda kullanıcının kendi hesabıyla çalışır ve işletim
sistemi onun ağ erişimini kesmez. Taramanın bir bağlantı açıp açmadığı ölçülmedi; bu 6. aşamada
planlanmıştır.

Sabitlenmiş dosya listesi yalnız Windows x64 için vardır. Bu yüzden Linux ve macOS'ta
yapılandırılan ClamAV motoru `unavailable` olarak bildirilir; motor bugün yalnız Windows'ta
kullanılabilir.

## Yapılandırma

Agent üç mutlak dizini kendi ortam değişkenlerinden okur:

| Ayar | İçerik |
|---|---|
| `NAZAR_CLAMAV_ENGINE_DIR` | Sabitlenmiş listeyle eşleşen program dosyaları |
| `NAZAR_CLAMAV_DB_DIR` | İmza dosyaları |
| `NAZAR_CLAMAV_TEMP_DIR` | Geçici dosyalar için var olan bir dizin; Windows'ta kullanıcının tam denetimi gerekir, örneğin kullanıcı profilinin altında |

Hiçbiri yoksa motor `not_configured`, yalnız bir kısmı varsa `unavailable` olur. Bu ayarlar
yalnız geliştirme içindir. Agent bunları okurken sürüm kanalını denetlemez; depodaki hiçbir şey
dağıtılan bir derleme için bu ayarları yapmaz.

## Bilinen sınırlar ve ertelenen işler

- **Maliyet.** 1. aşamada imzaların yüklenmesi yaklaşık 9–13 saniye, ağır yük altında daha uzun
  sürdü; tarama yaklaşık 1 GB bellek kullandı. Tarama hızı yalnız yüklü bir makinede ölçüldü; bu
  yüzden burada bir hız verilmez. Agent aynı anda iki taramaya izin verir; bu, her biri yaklaşık
  1 GB kullanan iki motor süreci demektir.
- **Zaman aşımı ve iptal**, taramanın bütünü için hâlâ kısmi rapor olmadan hata döndürür ve 15
  dakikalık sınır değişmemiştir. İkisi de bilerek ertelendi.
- **Sağlık yanıtı**, Agent başladıktan sonra yapılan denetimi anlatır: program dosyaları, sürüm
  ve imzaların varlığı. İmzaları yüklemez. Bozuk bir veritabanını ya da sonradan bozulan bir
  motoru taramanın kendisi fark eder.
- **Arşiv içindeki adlar** gösterilmez. Motor bunları olduğu gibi yazdığı için kötü niyetli bir
  ad sahte sonuç satırı üretebilir. Bulgu, arşivin bütünü için bildirilir.
- **Yollar** 1.000 bayttan uzunsa, satır sonu içeriyorsa veya (Windows'ta) geçerli Unicode değilse
  motora verilmez; o dosyalar `notExamined` olur.
- **Henüz yapılmayanlar:** imza güncellemeleri (3. aşama), sonuç ekranı ve geçmiş (4. aşama), aynı
  akışın Ubuntu'da çalışması (5. aşama), paketleme ve lisans bildirimleri (6. aşama).

## Testler

- **Sahte motor.** Küçük bir program tarayıcıyı taklit eder: çökme, takılma, çelişen çıkış kodu,
  tanınmayan satırlar, yanlış sürüm, değiştirilmiş program dosyaları. Bu testler ClamAV
  gerektirmez ve sürekli entegrasyon dahil her yerde çalışır.
- **Kapsam denetleyicisi.** Testler arşivleri bellekte üretir; rastgele değiştirilmiş arşivleri de
  dener.
- **Agent.** Testler sınıfları, genel düzeyi, rapor sınırlarını, zaman aşımını ve iptali kapsar.
- **Gerçek motor.** Bu testler kendi zararsız dosyalarımızı ve imzalarımızı kullanır; bazıları
  resmî imzaları da yükler. Yalnız `NAZAR_CLAMAV_ENGINE_DIR` ve `NAZAR_CLAMAV_DB_DIR` verilmişse
  çalışırlar. Verilmemişse her biri çalıştırılmadığını yazar; ancak test aracı onu geçmiş sayar
  ve notu yalnız `cargo test -- --nocapture` ile gösterir. Sürekli entegrasyonda çalışmazlar.

Hiçbir test gerçek zararlı yazılım kullanmaz. Testler eksiklerin ve arızaların bildirildiğini
gösterir; ClamAV'ın ne kadar zararlı yazılım yakaladığı hakkında bir şey söylemez.
