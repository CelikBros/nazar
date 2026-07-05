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

## Mevcut sınır

Paket ayrıştırma, kanonikleştirme, imza ve monoton sıra doğrulaması uygulanmıştır.
Atomik etkinleştirme ve yerel son-bilinen-iyi paket geri alma mekanizması sonraki
uygulama adımıdır.
