# Nazar yerel IPC protokolü

[English](ipc-protocol.en.md)

Bu belge masaüstü uygulaması ile ayrı Nazar Agent süreci arasındaki yerel
iletişim sözleşmesini tanımlar.

## Mevcut taşıma katmanı

Agent, platformlar arası yerel soket soyutlaması kullanır. Windows'ta bu katman yerel
named pipe üzerinde çalışır. Uç nokta adları `nazar-` öneki, küçük ASCII
harfleri, rakamlar ve tire ile sınırlıdır.

## Mesaj çerçevesi

- Her mesaj tek satırlık UTF-8 JSON'dur ve satır sonuyla biter.
- En büyük çerçeve 64 KiB'dir; daha büyük mesaj belleğe tamamen alınmadan reddedilir.
- Her istek protokol sürümü, sınırlı bir istek kimliği ve oturum anahtarı taşır.
- Bilinmeyen, bozuk veya desteklenmeyen mesajlar kapalı hata kodlarıyla reddedilir.
- Hata yanıtları dosya içeriği, anahtar veya hassas sistem ayrıntısı döndürmez.

## Oturum doğrulama

Oturum anahtarı 32 rastgele baytın 64 karakterlik küçük harfli hexadecimal
gösterimidir. Masaüstü başlatıcısı her Agent oturumunda yeni anahtar üretir.
Tauri tarafındaki istemci, sidecar için beklenen süreç kimliğini de doğrular. Bu denetim
macOS'ta çalışamaz; orada yerel soket istemcisi karşı sürecin kimliğini öğrenemez.
Agent anahtarı sabit süreli karşılaştırmaya uygun bir kontrolle doğrular.

Windows named pipe korumalı DACL ile oluşturulur; SYSTEM, yöneticiler ve nesnenin
sahibi dışında genel erişim verilmez. Bağlantıdan alınan eş süreç kimliği açılır
ve kullanıcı SID'i Agent kullanıcısıyla karşılaştırılır. Unix platformlarında
etkin kullanıcı kimliği karşılaştırılır.

Bu model kullanıcı yetkili Agent içindir. Gelecekteki ayrıcalıklı sistem servisi,
kurulum sırasında izin verilen kullanıcı SID'lerini ayrı bir servis politikasıyla
tanımlamadan bu kanalı yeniden kullanmaz.

## Protokol sürümü 8

- `health`: Agent, protokol, platform ve etkin veritabanı durumunu verir. Doğrulanmış
  etkin paket; sürüm, imza sayısı, `releaseSequence` ve kesin `.etdb` baytlarının
  SHA-256 digest'iyle tanımlanır. Boş geliştirme veritabanı yayın sırası veya paket
  digest'i bildirmez. `contentEngine`, dosya içeriğini inceleyen motoru bildirir: `state`
  değeri `not_configured`, `checking`, `ready`, `no_signatures` (motor yerinde, ancak henüz imza
  yok) veya `unavailable` olur; `identity` (motor kimliği, program sürümü, imza kaynakları,
  `signatureGeneration`, `signaturesBuiltAt`) yalnız `ready` durumunda bulunur. `signatures`,
  [imza güncellemeleri](#imza-güncellemeleri) başlığında anlatılır.
- `scan_path`: Sınırlı dosya veya dizin taraması başlatır, aynı doğrulanmış bağlantıda
  sıfır veya daha fazla `scan_progress` yanıtı üretir; ardından tamamlanma raporu veya
  kapalı bir hata kodu döndürür. Tamamlanan rapor o taramada kullanılan değişmez Agent
  oturumu veritabanı özetini taşır: `databaseVersion`, `signatureCount`,
  `databaseReleaseSequence` ve `databasePackageSha256`. İstek ayrıca `maxDurationMs`
  taşır; Agent yalnız 1 ile 900.000 arasındaki değerleri kabul eder ve istemcinin kendi
  15 dakikalık üst sınırını yükseltmesine izin vermez. Süre veya dosya sınırına ulaşan tarama da
  rapor döndürür; bu rapor her zaman `incomplete` olur. `expectedSignatureGeneration` verilirse
  Agent tam o kuşakla tarar veya `signature_generation_gone` yanıtını verir.
- `scan_quick`: [Hızlı tarama](engine-integration.tr.md#hızlı-tarama) başlatır. `scanId`, `maxDurationMs` (en çok 600.000)
  ve `expectedSignatureGeneration` taşır, yol taşımaz: nereye bakılacağına yalnız Agent karar verir. İlerleme, rapor ve
  iptal `scan_path` ile aynıdır. Linux ve macOS'ta yanıt `quick_scan_unavailable` olur.
- `cancel_scan`: Ayrı bir IPC bağlantısından etkin taramanın iptal anahtarını tetikler.
- `start_signature_update`: Güncellemeyi başlatır ve hemen `signature_update_started` yanıtını
  verir: Agent'ın başlangıcından beri artan `run` sayısı ve `alreadyRunning`. `agreed: true`
  yoksa başka hiçbir şeye bakılmadan `signature_update_not_agreed` ile reddedilir.
- `cancel_signature_update`: Süren güncellemeyi kısa süre içinde bitirir; `wasActive`, süren bir
  güncelleme olup olmadığını söyler.

Hızlı tarama, 8. sürüme yeni bir numara verilmeden eklendi; çünkü masaüstü ve Agent'ı her zaman birlikte verilir.
Sürüm 7 dahil başka bir protokol sürümüyle gelen istek `unsupported_protocol` yanıtı alır.

### Tarama raporu

Rapor kapsamı, bulguyu ve eylemi ayrı tutar. Bulgu bir eksiği, eksik de bir bulguyu
gizlemez. Rapor; hedef, veritabanı kimliği ve `filesSeen`, `filesScanned`, `bytesScanned`
sayaçlarının yanında şunları taşır:

- `engines[]`: `id` (`nazar-hash` veya `clamav`), `programVersion`, `signatureSources[]`
  (`name`, `identity`), `signatureGeneration`, `signaturesBuiltAt` (en yeni yapım tarihi) ve
  `status`: `ran`, `not_configured`, `unavailable`, `failed` veya
  `timed_out`. Düzgün biten ve yalnız tek tek dosyalar için hata bildiren motorun durumu
  `ran` olur; o dosyalar incelenmemiş sayılır. Bir tarama motoru birkaç kez çalıştırabilir; durum,
  `ran` olmayan ilk sonuçtur.
- `coverageCounts`: sınıf başına dosya sayısı. Toplam `filesSeen` değerine eşittir. En iyiden
  en kötüye doğru; bir dosya hakkındaki en kötü gözlem geçerlidir:
  - `examined`: içerik motoru dosyayı işledi ve bir eksik fark edilmedi.
  - `structureVerified`: yapısı motordan bir şey gizlemeyen ZIP arşivi. Bu, içerik değil yapı
    hakkında bir ifadedir.
  - `coverageUnverified`: Nazar'ın tanıdığı ama denetleyemediği bir kapsayıcı, içinde arşiv
    bulunan bir dosya veya tamamlanamayan bir denetim. `clamav` `not_configured` ise veya daha
    başlamadan `unavailable` olduysa yalnız hash'ler karşılaştırılmıştır; hiçbir dosya bundan
    iyi bir sınıfta olmaz.
  - `partiallyExamined`: bir bölümün dışarıda kaldığı biliniyor; örneğin şifreli veya ZIP64
    girdiler, hasarlı arşiv, RAR arşivi, ek NTFS veri akışları veya aşılan motor sınırı.
  - `notExamined`: okunamadı, tarama sırasında değişti, adı güvenle açılamıyor, süre sınırından önce
    sıra gelmedi veya düzgün biten bir motor çalışması yok.
- `scanNotes[]`: `code` ve `count`; adı belli tek bir dosyayı değil taramanın bütününü ilgilendirenler. Kodlar:
  - `time_limit`: süre doldu; bu yüzden `count` dosya incelenmedi.
  - `file_limit`: dosya listesi `count` dosyada kesildi.
  - `engine_stopped`: motor arızalardan sonra bırakıldı; ondan sonraki `count` dosyanın yalnız hash'i
    karşılaştırıldı.
  - `signatures_changed`: imzalar tarama boyunca aynı kalmadı; bu yüzden `count` dosya incelenmiş sayılmaz.
  - `cloud_only_files`, `cloud_only_folders`: yalnız bulutta duruyorlar ve onlara dokunulmadı. `filesSeen` ve
    `coverageCounts` içinde yer almazlar.
  - `other_kind`, `too_large`, `unseen_programs`: yalnız hızlı taramada. Türü yüzünden dışarıda bırakılan ve `filesSeen`
    içinde yer almayan dosyalar; boyutu yüzünden dışarıda bırakılan ve `notExamined` olan dosyalar; Windows'un dosyasını
    göstermediği çalışan programlar.
- `scope`: hızlı taramada `quick`; seçilen bir yerde bulunmaz. Hızlı taramada hedef boştur. Masaüstü, istediğinden başka
  kapsamdaki bir raporu reddeder.
- `places[]`: yalnız hızlı taramada, tarama sırasıyla her yer için bir kayıt: `place` (`downloads`, `startup`, `desktop`,
  `temporary`, `programs`), `counts` (sınıflar; bütün yerlerin toplamı `coverageCounts` eder), `notReached` ve `tooLarge`
  (ikisi de `notExamined` içindedir), `otherKind` ve `cloudOnly` (ikisi de sayıların dışındadır), `withoutEffect`
  (boş olan veya var olmayan bir dosyayı gösteren başlangıç kayıtları; dosya değildir, yoksa bulunmaz) ve `complete`; yer
  baştan sona gezilemediyse `false`.
- `entriesWithoutEffect[]`: `withoutEffect` içinde sayılan kayıtların adları; yoksa bulunmaz. Eksik sayılmazlar,
  `overallCoverage` ve `complete` değerlerini değiştirmezler.
- `fileListComplete`: dosya listesi süre veya dosya sınırı yüzünden kesildiyse `false`. O zaman `filesSeen`,
  seçilen yerdeki bütün dosyaların sayısı değildir.
- `overallCoverage`: herhangi bir dosya kısmen incelendiyse veya incelenmediyse, dosya seçimi
  yarıda kesildiyse ya da bir şeyi atladıysa, bir liste kısaltıldıysa, yapılandırılmış bir motor işini
  tamamlamadıysa veya bulutla ilgili iki not, `other_kind` ve `unseen_programs` dışında bir not varsa `incomplete`;
  değilse, bir dosya `coverageUnverified` ise, bu dört nottan biri varsa, tarama hızlı taramaysa veya içerik motoru yapılandırılmamışsa `unverified`; değilse `no_known_gap`. Bunu yalnız Agent
  hesaplar. İstemci sonucu daha iyi gösteremez; `no_known_gap` dosyaların güvenli olduğu
  anlamına gelmez.
- `findings[]`: `path`, `sha256`, `engineId`, `ruleName`.
- `coverageIssues[]`: `path`, `source` (`nazar` veya motor kimliği), `code`. Kodlar:
  `additional_streams`, `depth_limit_reached`, `entry_unavailable`, `file_changed`,
  `file_too_large`, `file_unavailable`, `link_or_reparse_point_skipped`, `metadata_unavailable`,
  `unsupported_file_type`, `damaged_archive`, `embedded_archive`, `encrypted_content`,
  `inconsistent_archive`, `inspection_failed`, `limit_exceeded`, `unsupported_compression`, `unsupported_container`,
  `zip64_entry`, `changed_during_scan`, `engine_error`, `engine_interrupted`,
  `engine_no_result`, `engine_skipped`, `unreadable`, `unsupported_path` ve yalnız hızlı taramada `network_place`,
  `startup_entry_without_file`, `startup_entry_unclear`. Son ikisinde `path`, kayıt defterindeki kaydı veya kısayolu
  gösterir, komut satırını hiç göstermez. Yalnız türü
  nedeniyle `coverageUnverified` olan kapsayıcı sayılır ama listelenmez. `additional_streams`
  ve `unsupported_path` bir klasörü de gösterebilir: klasörün kendi akışları okunmadı veya
  klasöre girilmedi. `entry_unavailable`, tam listelenemeyen bir klasörü gösterir; tarama onsuz
  sürer.
- `actions[]`: her zaman boştur ve `actionPolicy` `report_only` olur: bilgisayarda hiçbir şey
  değiştirilmedi.
- `reportTruncated`: 4.096 kayıt sınırı veya çerçeve boyutu nedeniyle ya da motor bir dosya için
  saklanan 64 bulgudan fazlasını bildirdiği için `findings` veya `coverageIssues` içinde eksik
  kayıt var. Önce bulgular korunur. Kapsam sayıları kesin kalır.

Arşiv içindeki adlar raporda hiçbir zaman yer almaz. İçerik motoru yapılandırılmış ama
taramadan önce kullanılamaz bulunmuşsa sınıflar yalnız kesin hash motorunun ve yapı
denetiminin yaptığını anlatır; `overallCoverage` `incomplete` olur.

### İçerik motoru

Agent, mutlak dizinleri ortam değişkenlerinden okur; bunlar
[yapılandırma](engine-integration.tr.md#yapılandırma) başlığında listelenir. Hiçbiri yoksa veya yalnız
imza deposu verilmişse motor `not_configured`;
yalnız bir kısmı varsa veya biri geçersizse `unavailable` olur ve Agent günlüğü ayarın adını
değeri olmadan yazar. Program dosyaları başlangıçtan sonra arka planda doğrulanır; bu yüzden
`health` hemen yanıtlanır. Bu denetim sürerken istenen tarama kendi süre bütçesi içinde
bekler ve her tarama motoru yeniden doğrular. `health` başlangıç sonrası denetimi, rapor ise
taramanın kendisini anlatır.

### İmza güncellemeleri

Güncellemenin ilerlemesi ve sonucu `health` yanıtından okunur, başlatan bağlantıya gönderilmez.
Masaüstü sağlık bilgisini zaten sorar; güncelleme dakikalarca sürebilir ve bağlantının kapanmasıyla
bitmemelidir. Bütün zamanlar 1970'ten beri geçen saniyedir. Yalnız sayılar ve kapalı kodlar vardır:
serbest metin, yol, adres veya kimlik bulunmaz. Değeri olmayan alan `null` olur.

| `signatures` alanı | İçerik |
|---|---|
| `updates` | `available` veya neden yapılamadığı: `checking`, `engine_not_configured`, `engine_unavailable`, `developer_folder`, `updater_missing`, `store_unavailable` |
| `activity` | `idle`, `checking`, `downloading`, `waiting_for_scan`, `verifying`, `activating`, `going_back` |
| `generation`, `databases[]` | Etkin kuşak ve `main`, `daily`, `bytecode` için `version` ile `builtAt`; en çok üç tane |
| `lastProvenCheck` | Kullanılan imzalardan daha yenisinin sunulmadığı en son ne zaman kanıtlandı |
| `lastSuccess` | Bir güncelleme en son ne zaman yeni imza getirdi |
| `lastFailure` | `code` ve `at` |
| `waitUntil` | Sunucuya bu zamandan önce sorulmaz; her yanıtta yeniden hesaplanır |
| `clockProblem` | Yanıt anındaki saate göre `before_build_date` veya `ran_backwards` |
| `notices[]` | `fell_back`, `state_lost`, `state_not_saved`, `leftovers_remain` |
| `lastResult` | Agent başladığından beri biten son güncelleme: `run`, `outcome` (`updated`, `updated_not_newest`, `already_current`, `waiting`, `failed`), `failure`, `at` |
| `wentBack` | Bir tarama kuşağı yükleyemedi: `outcome` (`previous`, `none_left`, `kept`, `failed`) ve `at` |

Başarısızlık kodları: `offline`, `connection_failed`, `server_refused`, `server_error`,
`patch_unavailable`, `damaged_data`, `lower_version`, `refused_generation`, `not_enough_space`,
`cancelled`, `timed_out`, `updater_not_trusted`, `scanner_failed`, `busy`, `store_failed` ve
`unknown`.

Güncelleme sürerken gelen ikinci başlatma isteği, süren güncellemenin `run` değeriyle yanıtlanır.
Güncelleme `available` değilse başlatma isteği `signature_update_unavailable`, Agent önceki imzalara
dönerken gelirse `agent_busy` yanıtını alır.

**Sağlık bilgisi ve tarama.** Masaüstü, raporu taramayı ayırırken gördüğü motor kimliğine bağlar;
arada bir güncelleme başka imzaları yerine koyabilir. Bu yüzden masaüstü gördüğü kuşağı da gönderir.
O kuşak artık yoksa Agent hemen `signature_generation_gone` yanıtını verir ve motora arka planda bakar;
bu sürede `contentEngine.state` değeri `checking` olur. Masaüstü bu bitene kadar, en çok 30 saniye, sağlık
bilgisini okur ve bir kez daha ister; bunu aynı süre
bütçesi içinde ve yalnız imzalardan başka hiçbir şey değişmemişse yapar. Kimliğe uymayan rapor yine
reddedilir ve arada verilen iptal kaybolmaz.

Agent günlük satırları ve hata yanıtları taranan dosyaların yollarını içermez.

Agent, `scan_path` veya `scan_quick` isteğini kabul ettiğinde monotonik deadline oluşturur; kayıt ve
ilerleme-callback süresini de bütçeye katar ve tarayıcıya yalnız kalan süreyi verir.
İptal, zaman aşımından önce denetlendiği için kullanıcının açık iptal isteği ayrı kalır.
Agent işi deadline'dan önce bitirir (sürenin onda biri, en çok 20 saniye) ve kalanı rapora ayırır. Yalnız
seçilen yere daha bakılamadan süre dolmuşsa `scan_timed_out` döner. Hiçbiri temiz sonucuna dönüştürülmez.

## İşlem süre sınırları ve toparlanma

İstemci bağlantıdan önce tek bir mutlak işlem deadline'ı başlatır. Kontrol istekleri
3 saniyeyle sınırlıdır. Tarama; Agent'ın 900.000 ms (hızlı taramada 600.000 ms) bütçesi, raporun hâlâ gelebileceği 25.000 ms ve
5.000 ms taşıma payıyla sınırlıdır. İşletim sistemi taşıması yeniden denenebilir durum sunabildiğinde bağlantı
ve istek-yazma aşamalarında ayrıca 250 ms ve 1 saniyelik istemci sınırları vardır.
Sonraki yanıtı bekleme süresi 10 saniyedir; doğrulanmış ilerleme yalnız bu boşta-bekleme
sınırını yeniler, mutlak işlem deadline'ını yenilemez.

Unix'te istek yazmaları ve yanıt okumaları nonblocking stream kullanır; parçalı frame
baytları ve kesin yazma offset'leri yeniden denemelerde korunur. Windows kabul edilmiş
pipe modunu değiştirmez ve mevcut `FILE_FLAG_OVERLAPPED` tutamacında overlapped
`ReadFile`/`WriteFile` işlemleri başlatır. `GetOverlappedResultEx` yalnız kalan
deadline kadar bekler; zaman aşımında `CancelIoEx` tam o işlemi hedefler ve tampon, event
ya da overlapped state bırakılmadan önce tamamlanma sonucu alınır. Her yeniden deneme,
başarılı G/Ç, tamamlanan frame ve son yanıt mutlak deadline'ı yeniden denetler.

Masaüstü 900.000 ms (hızlı taramada 600.000 ms) tarama deadline'ını, rapor için 25.000 ms'yi ve 5.000 ms taşıma payını Agent sağlık/
başlatma işlerinden önce ayırır. Agent'a yalnız ilki bildirilir. Masaüstünün semantik deadline'ı ikincinin
sonudur; böylece sınırda yazılan rapor atılmaz. Başlatma, ilerleme ve tamamlanma olayları gönderenin
monotonik zaman damgasını taşır. Watchdog tüketici duvar saatini kullanmadan önce
kuyruktaki hazır olayları işler; böylece scheduler gecikmesi ne 10 saniyelik boşta
bütçesini uzatır ne de zamanında kuyruğa girmiş tamamlanmayı yanlış reddeder. Semantik
deadline'da veya sonrasında üretilen olay zaman aşımıdır; IPC istemcisindeki sınırlı
taşıma payı yalnız işlemin kapatılması içindir.

İptal niyeti iptal IPC'sinden önce kalıcılaştırılır, sonraki tüm worker sonuçlarına
üstün gelir ve bu IPC çözümlenene kadar yeni tarama ile veritabanı güncellemesini
engeller. Yetkili bir son yanıt olmayan her tarama-istemcisi hatası yalnız taramaya bağlı
kesin Agent PID'si ile süreç neslini durdurur. Hazırlık temizliği, eski nesle ait sağlık
sonuçları ve shutdown aynı nesil sınırını kullanır. Kill başarısızlığı yeni Agent
başlatılmasını engeller ve başarılı toparlanma olarak bildirilmez.

Tamamlanan rapor, taramanın yetkili köken sınırıdır. Veritabanı kimliği, istekten önce
frontend tarafından kopyalanan bir durum değerinden değil, taramayı yapan Agent
örneğinden gelir. Doğrulanmış etkin paket yoksa isteğe bağlı kimlik alanları bulunmaz.
Bu alanlar kullanılan kesin veritabanını tanımlar; veritabanının kapsamlı olduğunu,
eşleşmeyen dosyanın güvenli olduğunu veya gerçek zamanlı malware korumasının çalıştığını
iddia etmez. Depodaki geliştirme fixture'ı yalnızca zararsız test verisidir.

Her ilerleme yanıtı tarama kimliğini, hedefi, biliniyorsa güncel yolu, görülen dosya
sayısını, taranan dosya sayısını ve taranan baytları içerir. Agent bu olayları etkin
istek başına en fazla 100 milisaniyede bir göndererek sınırlar. Sayaçlar gözlemseldir;
dizin taramasında nihai dosya sayısı bitmeden bilinmediği için tahmini yüzde gösterilmez.
Son dosyanın hash'i alındıktan sonra Agent arşivleri denetler ve içerik motorunu çalıştırır;
bu sırada son sayaçları, biliniyorsa üzerinde çalışılan dosyayla birlikte her saniye yineler.
Böylece motor imzalarını sessizce yüklerken 10 saniyelik boşta bekleme sınırına ulaşılmaz.
Agent aynı anda en fazla iki taramayı kaydeder.
