# Zararsız edinim doğrulama fixture'ı

[English](README.en.md)

Bu dizin ağsız collector-registry ve edinme-zarfı sözleşmesini uçtan uca kanıtlar.
Bütün kimlikler, zaman damgaları, lisans kararları, imzalar ve artifact baytları
sentetiktir. Sağlayıcı verisi, zararlı örneği, kimlik bilgisi, özel anahtar, production
onayı veya yeniden kullanılabilir trust root içermez.

Zarftaki kayıt kimliği sentetik bir `hmac-sha256` surrogate'dir. Production collector'lar
aynı alanı korunan ve kaynak-kapsamlı bir HMAC anahtarıyla türetmeli; ham provider kayıt
kimliğini immutable zarf ve makbuzların dışında tutmalıdır.

Sabit doğrulama zamanı, imzalı fixture'ın yeniden üretilebilir kalması için bilinçli
olarak kullanılır. Production doğrulamasını geçmiş zamana çekme yetkisi vermez.
Production gateway güvenilir saatini kullanmalı, iki checkpoint'i de korumalı ve
makbuzu kimliği doğrulanmış atomik ingestion transaction'ı üzerinden kaydetmelidir.

Artifact, digest'i imzalı zarfa bağlı olduğu için Nazar öncesindeki özgün baytlarını
korur. Bu tarihsel bir uyumluluk fixture'ıdır; güncel ürün markalaması değildir.

Depo kökünden şu komutu çalıştırın:

```powershell
cargo run -p nazar-db-builder -- verify-acquisition-audit --collector-registry tools/nazar-db-builder/examples/acquisition/collector-registry.synthetic.json --collector-registry-checkpoint tools/nazar-db-builder/examples/acquisition/collector-registry-checkpoint.none.json --collector-root-public-key tools/nazar-db-builder/examples/acquisition/root-public-key.hex --source-registry tools/nazar-db-builder/examples/acquisition/source-registry.synthetic.json --acquisition-envelope tools/nazar-db-builder/examples/acquisition/acquisition-envelope.synthetic.json --acquisition-checkpoint tools/nazar-db-builder/examples/acquisition/acquisition-checkpoint.none.json --artifact tools/nazar-db-builder/examples/acquisition/artifact.synthetic.txt --audit-at-unix 1700000100 --out target/acquisition-receipt.synthetic.json
```

Çıktı açıkça operatör-zamanlı tarihsel denetim olarak işaretlenir. Canlı veritabanı
kabul girdisi, veritabanı commit'i, zararlılık sınıflandırması veya veriyi yayınlama
yetkisi değildir. Normal `verify-acquisition` komutu çağıranın seçtiği zamanı kabul
etmez ve sistem saatini kullanır. İki komut da var olan çıktının üzerine yazmayı reddeder.
