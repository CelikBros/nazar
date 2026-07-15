# Ergenekon tehdit veritabanı paket formatı

[English](threat-database-format.en.md)

## Amaç

İstemci, indirilen veya yerel diskte bulunan hiçbir tehdit verisini imza doğrulaması
yapmadan tarama motoruna yüklemez. JSON yalnızca taşıma kabıdır; imza, alanların
tanımlı ikili kanonik gösterimi üzerinde hesaplanır.

## Paket alanları

- `formatVersion`: Paket şeması; mevcut değer `1`.
- `releaseSequence`: Geri alma politikasının kullandığı, her yayında artan yayın
  kimliği; bu sayı tek başına bir paketin en güncel yayın olduğunu kanıtlamaz.
- `version`: Kullanıcıya gösterilen sürüm kimliği.
- `createdAtUnix`: UTC Unix zamanı.
- `records`: SHA-256 değerine göre kesin artan sırada imza kayıtları.
- `signature`: 64 baytlık Ed25519 imzasının 128 karakterlik küçük harfli hexadecimal gösterimi.

Her kayıt SHA-256, Ergenekon imza kimliği, tehdit adı, kaynak kimliği ve kaynak
kayıt kimliği taşır. Bilinmeyen JSON alanları, yinelenen hash'ler, sırası bozuk
kayıtlar ve sınırı aşan paketler reddedilir.

## İmza doğrulama

Kanonik veri `ergenekon-threat-database-v1` alan ayırıcısıyla başlar. Sayılar
big-endian, metinler uzunluk önekli UTF-8 olarak kodlanır. İstemci yalnızca sabitlenmiş
kök açık anahtarla katı Ed25519 doğrulaması yapar. Özel anahtar ve imzalama işlemi
istemci deposunun dışında kalır.

## Yerel paket yaşam döngüsü

Doğrulanan paket önce özel izinli geçici dosyaya yazılır, diske eşitlenir ve
`staged.etdb` olarak yayımlanır. Etkinleştirme öncesinde diskten yeniden doğrulanır.
Mevcut `active.etdb`, `previous.etdb` olarak saklanır; yarım kalan taşıma işlemleri
bir sonraki açılışta toparlanır. Açık geri alma işlemi etkin ve önceki paketi
yer değiştirerek daha önce etkin olan yayına döner.

## Mevcut sınır

Masaüstü arayüzü imzalı paketi seçip doğrulayabilir, yerel store'a aktive edebilir
ve Agent'ı aktif veritabanıyla yeniden başlatabilir. Bu geliştirme önizlemesi
development trust root kullanır; production public key yönetimi release sürecinde
ayrıca yapılmalıdır.

Doğrulayıcı, kabul edilen `.etdb` dosyasının kesin baytları üzerinde SHA-256 hesaplar.
Protokol sürümü 3 bu digest'i ve `releaseSequence` değerini Agent'dan bildirir; masaüstü
yalnız Agent ile yerel store aynı kesin paket kimliğini raporlarsa taramayı açar. Bu,
önizlemedeki bir kimlik belirsizliğini kapatır; fakat kullanıcıya ait durumu korumalı
anti-rollback sınırına dönüştürmez.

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
