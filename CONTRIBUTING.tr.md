# Nazar'a katkı

[English](CONTRIBUTING.en.md)

## İlk ilke

Program, sağlamadığı korumayı asla varmış gibi göstermez; eksik bir tarama hiçbir zaman
tamamlanmış gibi gösterilmez. Kod, arayüz metni ve belgeler bu ilkeye uyar.

## Başlamadan önce

- Büyük değişikliklerden önce hedefi anlatan bir issue açın. Çalışma sırası
  [yol haritasındadır](docs/roadmap.tr.md).
- Güvenlik açıklarını issue olarak açmayın; [güvenlik rehberini](SECURITY.tr.md) izleyin.

## Derleme ve doğrulama

Geliştirme sürümünü çalıştırmak için:

```powershell
npm install
npm.cmd run tauri dev
```

Değişikliği göndermeden önce:

```powershell
npm.cmd run build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Windows'ta paketlenmiş masaüstü hedefini zararsız demo taramalarıyla sınamak için:

```powershell
npm.cmd run desktop:verify
```

Gerçek ClamAV motorunu gerektiren testler yalnız `NAZAR_CLAMAV_*` ayarları varsa çalışır; yoksa
her biri çalıştırılmadığını yazar (`cargo test -- --nocapture` ile görünür) ve yine de geçmiş
sayılır. [Tarama motorunun bağlanması](docs/engine-integration.tr.md) belgesine bakın. Depoya
hiçbir zaman gerçek zararlı yazılım veya EICAR test dosyası eklemeyin.

Ayrıntılar [README](README.tr.md) belgesindedir.

## Depo kuralları

- Açıklayıcı belgeler Türkçe (`*.tr.md`) ve İngilizce (`*.en.md`) eşler halinde tutulur.
  İkisini birlikte güncelleyin; aynı anlamı taşımalıdırlar.
- Depoya parola, anahtar, erişim bilgisi, gerçek tehdit verisi veya gerçek zararlı yazılım
  örneği koymayın. Yalnızca zararsız test dosyaları kullanın.
- Üçüncü taraf veri veya kuralların kaynağı ve lisansı bilinmelidir;
  [veri politikasına](docs/third-party-data-policy.tr.md) bakın.

## Lisans

Katkılar, projenin lisansı olan [Mozilla Public License 2.0](LICENSE) altında kabul edilir.
