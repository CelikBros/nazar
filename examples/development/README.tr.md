# Geliştirme tarama örneği

[English](README.en.md)

Bu dizin, Ergenekon geliştirme önizlemesi için zararsız ve yeniden üretilebilir bir
uçtan uca test örneği içerir. Zararlı yazılım, tehdit akışı veya üretim imza paketi
değildir.

## İçerik

- `sample-scan-file.txt`: zararlı davranış içermeyen düz metin dosyası.
- `development-sample-1.etdb`: yalnızca bu metin dosyasının SHA-256 değerini içeren,
  Ed25519 ile imzalı geliştirme veritabanı.

## Elle doğrulama

Geliştirme build'inde önerilen yol, Ana Sayfa veya Tarama ekranındaki **Zararsız test
taramasını çalıştır** eylemidir. Uygulama sabitlenmiş paketin kesin kimliğini doğrular,
onu yalıtılmış demo store'unda tutar, zararsız metni cache dizininde oluşturur, Agent'ı
yeniden başlatır ve gerçek tarama zincirini çalıştırır. Farklı bir etkin veritabanı
sessizce değiştirilmez.

Depo destekli yol da kullanılabilir:

1. Masaüstü uygulamasını `npm.cmd run tauri dev` ile başlatın.
2. **Tehdit veritabanı** bölümünden `development-sample-1.etdb` dosyasını seçip etkinleştirin.
3. **Tarama** ekranını açın, `sample-scan-file.txt` dosyasını seçin ve taramayı başlatın.
4. Sonuçta `Development.Sample.Detection` adlı bir bilinen eşleşme görünmelidir.

Paket, önizlemeye gömülü geliştirme güven kökü ile imzalanmıştır. Bu anahtar kasıtlı
olarak üretim güven kökü değildir; herkes bu örneği yeniden üretebilir. Bu nedenle
geliştirme istemcisi kesin paket SHA-256 kimliğini de sabitler ve ayrı demo store'u
kullanır. Preview ve stable build'ler dışarıdan sağlanan farklı bir public key
gerektirir. Paketi tehdit istihbaratı olarak dağıtmayın ve bu sonuçla koruma iddiasında
bulunmayın.
