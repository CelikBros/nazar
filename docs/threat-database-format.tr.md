# Nazar tehdit veritabanı paket formatı

[English](threat-database-format.en.md)

## Amaç

İstemci, indirilen veya yerel diskte bulunan hiçbir tehdit verisini imza doğrulaması
yapmadan tarama motoruna yüklemez. JSON yalnızca taşıma kabıdır; imza, alanların
tanımlı ikili kanonik gösterimi üzerinde hesaplanır.

`.etdb` uzantısı, marka bağımsız ve dondurulmuş v1 **Endpoint Threat Database** taşıma
kimliğidir. Nazar; imzalı update hedefleri, active/previous store yolları ve rollback
kanıtları uyumlu kalsın diye bu uzantıyı korur. Farklı bir uzantı yeni format sürümü ve
açık bir çift-okuma migration'ı gerektirir.

## Paket alanları

- `formatVersion`: Paket şeması; mevcut değer `1`.
- `releaseSequence`: Geri alma politikasının kullandığı, her yayında artan yayın
  kimliği; bu sayı tek başına bir paketin en güncel yayın olduğunu kanıtlamaz.
- `version`: Kullanıcıya gösterilen sürüm kimliği.
- `createdAtUnix`: UTC Unix zamanı.
- `records`: SHA-256 değerine göre kesin artan sırada imza kayıtları.
- `signature`: 64 baytlık Ed25519 imzasının 128 karakterlik küçük harfli hexadecimal gösterimi.

Her kayıt SHA-256, Nazar imza kimliği, tehdit adı, kaynak kimliği ve kaynak
kayıt kimliği taşır. Bilinmeyen JSON alanları, yinelenen hash'ler, sırası bozuk
kayıtlar ve sınırı aşan paketler reddedilir.

## İmza doğrulama

Kanonik veri, dondurulmuş legacy-v1 `ergenekon-threat-database-v1` alan ayırıcısıyla
başlar. Nazar yeniden adlandırması imzalanmış bu baytları bilinçli olarak değiştirmez;
yeni bir domain yeni format sürümü gerektirir. Sayılar big-endian, metinler uzunluk
önekli UTF-8 olarak kodlanır. İstemci yalnızca sabitlenmiş
release build'ine seçilmiş açık anahtarla katı Ed25519 doğrulaması yapar. Özel anahtar
ve imzalama işlemi istemci deposunun dışında kalır.

Çevrimdışı builder'ın kanonik build kimliği bağımsız olarak dondurulmuş legacy-v1
`ergenekon-database-build-v1` ASCII domain'i ve ardından tek NUL baytı (`0x00`) ile
başlar. Bu kimlik deterministik build kanıtını bağlar; değiştirilmesi yeni model/kanonik
format sürümü ile yeniden üretilmiş kanıt gerektirir.

## Yerel paket yaşam döngüsü

Doğrulanan paket önce kanal kapsamlı kullanıcı store'unda (`demo`, `preview` veya
`stable`) özel izinli geçici dosyaya yazılır, diske eşitlenir ve `staged.etdb`
olarak yayımlanır. Etkinleştirme öncesinde diskten yeniden doğrulanır. Mevcut
`active.etdb`, `previous.etdb` olarak saklanır; yarım kalan taşıma işlemleri bir
sonraki açılışta toparlanır. Açık geri alma işlemi yalnız aynı kanal store'u içindeki
etkin ve önceki paketi yer değiştirerek daha önce etkin olan yayına döner.

## Mevcut sınır

Masaüstü arayüzü imzalı paketi seçip doğrulayabilir, release kanalına ayrılmış yerel
store'a aktive edebilir ve Agent'ı aktif veritabanıyla yeniden başlatabilir. Development
build'leri yerleşik demo public key'ini kullanır ve yalnız paket SHA-256 değeri de
sabitlenmiş kesin zararsız demo paketini kabul eder. Preview ve stable build'ler demo
anahtarından farklı, dışarıdan sağlanan ve build'e seçilen bir public key gerektirir;
bu koşul sağlanmazsa build başarısız olur. Uygulama preview ile stable'ın farklı
anahtarlar kullanmasını zorunlu kılmaz; bu ayrım ve production anahtar yaşam döngüsü
release politikasının sorumluluğundadır.

Doğrulayıcı, kabul edilen `.etdb` dosyasının kesin baytları üzerinde SHA-256 hesaplar.
Protokol sürümü 4 bu digest'i ve `releaseSequence` değerini Agent sağlık yanıtında
bildirir ve tamamlanan her tarama raporunda değişmez veritabanı kimliğini tekrarlar;
masaüstü yalnız Agent ile yerel store aynı kesin paket kimliğini raporlarsa taramayı
açar. Bu, önizlemedeki bir kimlik belirsizliğini kapatır ve sonucu taramayı yapan
veritabanına bağlar; fakat kullanıcıya ait durumu korumalı anti-rollback sınırına
dönüştürmez.

Önizleme, yalnızca kullanıcıya ait store bozulmadan kaldığı sürece imzalı etkin
pakete göre artmayan bir adayı reddeder. Bağımsız olarak korunan bir yüksek-su-işareti
yoktur. Bu nedenle etkin paketin veya yayın durumu dosyalarının silinmesi ya da
değiştirilmesi karşılaştırma noktasını ortadan kaldırabilir. Önizleme; aynı kullanıcı
yetkisiyle çalışan bir sürece, administrator/root saldırganına veya store ile durumun
disk, yedek ya da sanal makine snapshot'ı üzerinden birlikte geri alınmasına karşı
koruma sağlamaz.

Production sürümü; son kabul edilen yayın sırasını izin verilen etkin ve fallback
paketlerinin kesin digest'lerine bağlayan, ayrıcalıklı servise ait kalıcı durum
gerektirir. Eksik, bozuk veya tutarsız durumda veritabanı koruması fail-closed
davranmalıdır; rastgele eski bir paket ya da boş veritabanı sessizce yüklenmemelidir.
Production hedefinin tamamı
[güncelleme güven tasarımında](threat-database-update-trust.tr.md) tanımlanır.
