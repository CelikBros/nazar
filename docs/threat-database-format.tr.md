# Ergenekon tehdit veritabanı paket formatı

[English](threat-database-format.en.md)

## Amaç

İstemci, indirilen veya yerel diskte bulunan hiçbir tehdit verisini imza doğrulaması
yapmadan tarama motoruna yüklemez. JSON yalnızca taşıma kabıdır; imza, alanların
tanımlı ikili kanonik gösterimi üzerinde hesaplanır.

## Paket alanları

- `formatVersion`: Paket şeması; mevcut değer `1`.
- `releaseSequence`: Her yayında artan ve geri alma saldırısını önleyen sayı.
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
yer değiştirerek son-bilinen-iyi sürüme döner.

## Mevcut sınır

Masaüstü arayüzü imzalı paketi seçip doğrulayabilir, yerel store'a aktive edebilir
ve Agent'ı aktif veritabanıyla yeniden başlatabilir. Bu geliştirme önizlemesi
development trust root kullanır; production public key yönetimi release sürecinde
ayrıca yapılmalıdır. Windows dizin ACL'i ve son kabul edilen yayın sırasının işletim
sistemi tarafından korunan kalıcı kaydı henüz uygulanmamıştır. Mevcut geri alma
koruması imzalı etkin paket ve çağıranın verdiği minimum sıra üzerinden çalışır.
