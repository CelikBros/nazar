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
gösterimidir. Gelecekteki masaüstü başlatıcısı her Agent oturumunda yeni anahtar
üretir. Agent anahtarı sabit süreli karşılaştırmaya uygun bir kontrolle doğrular.

Named pipe için açık Windows kullanıcı ACL'i ve eş süreç kimliği doğrulaması
henüz uygulanmamıştır. Bu nedenle mevcut kanal geliştirme temelidir; ayrıcalıklı
bir sistem servisi için henüz yeterli kabul edilmez.

## Protokol sürümü 1

- `health`: Agent, protokol, platform ve etkin veritabanı durumunu verir.
- `scan_path`: Sınırlı dosya veya dizin taraması başlatır ve tamamlanma raporu döndürür.
- `cancel_scan`: Ayrı bir IPC bağlantısından etkin taramanın iptal anahtarını tetikler.

Agent aynı anda en fazla iki taramayı kaydeder. Sonraki protokol değişikliğinde
ilerleme olayları ve masaüstü yaşam döngüsü mesajları eklenecektir.
