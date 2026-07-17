# Ergenekon yerel IPC protokolü

[English](ipc-protocol.en.md)

Bu belge masaüstü uygulaması ile ayrı Ergenekon Agent süreci arasındaki yerel
iletişim sözleşmesini tanımlar.

## Mevcut taşıma katmanı

Agent, platformlar arası yerel soket soyutlaması kullanır. Windows'ta bu katman yerel
named pipe üzerinde çalışır. Uç nokta adları `ergenekon-` öneki, küçük ASCII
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
Tauri tarafındaki istemci, sidecar için beklenen süreç kimliğini de doğrular.
Agent anahtarı sabit süreli karşılaştırmaya uygun bir kontrolle doğrular.

Windows named pipe korumalı DACL ile oluşturulur; SYSTEM, yöneticiler ve nesnenin
sahibi dışında genel erişim verilmez. Bağlantıdan alınan eş süreç kimliği açılır
ve kullanıcı SID'i Agent kullanıcısıyla karşılaştırılır. Unix platformlarında
etkin kullanıcı kimliği karşılaştırılır.

Bu model kullanıcı yetkili Agent içindir. Gelecekteki ayrıcalıklı sistem servisi,
kurulum sırasında izin verilen kullanıcı SID'lerini ayrı bir servis politikasıyla
tanımlamadan bu kanalı yeniden kullanmaz.

## Protokol sürümü 5

- `health`: Agent, protokol, platform ve etkin veritabanı durumunu verir. Doğrulanmış
  etkin paket; sürüm, imza sayısı, `releaseSequence` ve kesin `.etdb` baytlarının
  SHA-256 digest'iyle tanımlanır. Boş geliştirme veritabanı yayın sırası veya paket
  digest'i bildirmez.
- `scan_path`: Sınırlı dosya veya dizin taraması başlatır, aynı doğrulanmış bağlantıda
  sıfır veya daha fazla `scan_progress` yanıtı üretir; ardından tamamlanma raporu veya
  kapalı bir hata kodu döndürür. Tamamlanan rapor o taramada kullanılan değişmez Agent
  oturumu veritabanı özetini taşır: `databaseVersion`, `signatureCount`,
  `databaseReleaseSequence` ve `databasePackageSha256`. İstek ayrıca `maxDurationMs`
  taşır; Agent yalnız 1 ile 900.000 arasındaki değerleri kabul eder ve istemcinin kendi
  15 dakikalık üst sınırını yükseltmesine izin vermez.
- `cancel_scan`: Ayrı bir IPC bağlantısından etkin taramanın iptal anahtarını tetikler.

Agent, `scan_path` isteğini kabul ettiğinde monotonik deadline oluşturur; kayıt ve
ilerleme-callback süresini de bütçeye katar ve tarayıcıya yalnız kalan süreyi verir.
İptal, zaman aşımından önce denetlendiği için kullanıcının açık iptal isteği ayrı kalır.
Süre sınırı aşılırsa tamamlanma raporu olmadan `scan_timed_out` döner; sonuç eşleşme yok
veya temiz sonucuna dönüştürülmez.

## İşlem süre sınırları ve toparlanma

İstemci bağlantıdan önce tek bir mutlak işlem deadline'ı başlatır. Kontrol istekleri
3 saniyeyle sınırlıdır. Tarama, Agent'ın 900.000 ms bütçesi ve 5.000 ms taşıma payıyla
sınırlıdır. İşletim sistemi taşıması yeniden denenebilir durum sunabildiğinde bağlantı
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

Masaüstü 900.000 ms semantik tarama deadline'ını ve 5.000 ms taşıma payını Agent sağlık/
başlatma işlerinden önce ayırır. Başlatma, ilerleme ve tamamlanma olayları gönderenin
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
Agent aynı anda en fazla iki taramayı kaydeder.
