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

## Protokol sürümü 4

- `health`: Agent, protokol, platform ve etkin veritabanı durumunu verir. Doğrulanmış
  etkin paket; sürüm, imza sayısı, `releaseSequence` ve kesin `.etdb` baytlarının
  SHA-256 digest'iyle tanımlanır. Boş geliştirme veritabanı yayın sırası veya paket
  digest'i bildirmez.
- `scan_path`: Sınırlı dosya veya dizin taraması başlatır, aynı doğrulanmış bağlantıda
  sıfır veya daha fazla `scan_progress` yanıtı üretir; ardından tamamlanma raporu veya
  kapalı bir hata kodu döndürür. Tamamlanan rapor o taramada kullanılan değişmez Agent
  oturumu veritabanı özetini taşır: `databaseVersion`, `signatureCount`,
  `databaseReleaseSequence` ve `databasePackageSha256`.
- `cancel_scan`: Ayrı bir IPC bağlantısından etkin taramanın iptal anahtarını tetikler.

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
