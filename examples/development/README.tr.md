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

1. Masaüstü uygulamasını `npm.cmd run tauri dev` ile başlatın.
2. **Tehdit veritabanı** bölümünden `development-sample-1.etdb` dosyasını seçip etkinleştirin.
3. **Tarama** ekranını açın, `sample-scan-file.txt` dosyasını seçin ve taramayı başlatın.
4. Sonuçta `Development.Sample.Detection` adlı bir bilinen eşleşme görünmelidir.

Paket, önizlemeye gömülü geliştirme güven kökü ile imzalanmıştır. Bu anahtar kasıtlı
olarak üretim güven kökü değildir; herkes bu örneği yeniden üretebilir. Paketi tehdit
istihbaratı olarak dağıtmayın ve bu sonuçla koruma iddiasında bulunmayın.
