# Sentetik veritabanı-builder örnekleri

[English](README.en.md)

Bu dosyalar katı kaynak-registry ve normalize SHA-256 sözleşmelerini gösterir. Gerçek
zararlı örneği, tehdit-feed kaydı, kimlik bilgisi, sözleşme onayı veya production
imzalama anahtarı içermez.

`synthetic-fixture` onaylı tek örnek kaynaktır. Hash ve kanıtları uydurma test
değerleridir. ClamAV, MalwareBazaar ve ThreatFox kayıtları bilinçli olarak devre dışı ve
`pending` durumundadır; tamamen sıfır terms digest'leri açık placeholder'lardır,
incelenmiş koşulların digest'i değildir. Hedeflenen materyal ve dağıtım modeli için
ticari kullanım, türetilmiş gösterge, özgün veriyi yeniden dağıtma ve türetilmiş veriyi
yeniden dağıtma hakları belgelenip onaylanmadan bu kaynakların verisi uygun sayılamaz.

Sentetik imzasız bundle'ı depo kökünden şu komutla derleyin:

```powershell
cargo run -p ergenekon-db-builder -- compile --registry tools/ergenekon-db-builder/examples/source-registry.example.json --policy tools/ergenekon-db-builder/examples/release-policy.example.json --build tools/ergenekon-db-builder/examples/build-spec.example.json --indicators tools/ergenekon-db-builder/examples/normalized.synthetic.jsonl --out target/synthetic-bundle.json
```

Komut ağ erişimi veya imzalama yapmaz. Yeni dosya oluşturur ve var olan çıktının üzerine
yazmayı reddeder; örneği yeniden çalıştırmadan önce sentetik çıktıyı kaldırın ya da
yeniden adlandırın. Harici-imzalama adımları ayrı bir test public key'i ve imzalayıcı
gerektirir; bunlar bilinçli olarak örneklere eklenmemiştir.

Ayrı [zararsız edinim fixture'ı](acquisition/README.tr.md); çevrimdışı-root collector
registry'sini, kaynak-policy bağını, collector zarfını ve kesin artifact doğrulamasını
çalıştırır. Yalnızca imzalar ve public key'ler içerir; özel anahtar içermez.
