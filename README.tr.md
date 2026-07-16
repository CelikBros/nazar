# Ergenekon

[English](README.en.md)

Ergenekon; Windows, macOS ve Linux için geliştirilen, açık kaynak çekirdekli bir
siber güvenlik platformudur. Bu depo şu anda ürünün ilk masaüstü temelini içerir.

## Mevcut temel

- Tauri 2 masaüstü kabuğu
- React ve TypeScript ile ayrıcalıksız kullanıcı arayüzü
- Türkçe ve İngilizce yerleşik arayüz altyapısı
- Güvenlik, Ağ ve Gizlilik, Ergenekon Zekâsı ve Etkinlik Merkezi ürün alanlarına sahip
  sabit masaüstü komuta merkezi
- Vaat edilen kullanıcı yeteneklerinin arayüzden kaybolmasını engelleyen tek tipli katalog
- Kalıcı geliştirme önizlemesi/etkin koruma yok açıklaması ile izlenebilir sürüm, build,
  kanal, profil ve platform bilgisi
- Rust tarafından sağlanan, dile bağımlı olmayan tipli durum modeli
- Ayrı Ergenekon Agent süreci ve sürümlü yerel IPC protokolü
- Sınırlı dosya/dizin okuma ve SHA-256 eşleştirmeli ilk tarama çekirdeği
- Native dosya veya klasör seçimi, arka plan tarama durumu ve kullanıcı tarafından istenen tarama iptali
- Uydurma tamamlanma yüzdesi olmadan dosya ve taranan bayt için hız sınırlandırılmış canlı sayaçlar
- Uzak içerik yüklemeyen sıkı Content Security Policy
- Shell, dosya sistemi ve URL açma izinleri bulunmayan minimal capability
- Henüz etkin olmayan modüller için dürüst hazırlık durumu

## Proje belgeleri

- [Başlangıç mimarisi](docs/architecture.tr.md)
- [Geliştirme yol haritası](docs/roadmap.tr.md)
- [Masaüstü arayüz sözleşmesi](docs/interface-design.tr.md)
- [Tehdit modeli](docs/threat-model.tr.md)
- [Yerel IPC protokolü](docs/ipc-protocol.tr.md)
- [Tehdit veritabanı paket formatı](docs/threat-database-format.tr.md)
- [Tehdit veritabanı güncelleme güven tasarımı](docs/threat-database-update-trust.tr.md)
- [Tehdit verisi üretim hattı](docs/threat-data-pipeline.tr.md)
- [Tehdit verisi edinme güven sözleşmesi](docs/acquisition-trust.tr.md)
- [Güncel geliştirme durumu](docs/status.tr.md)
- [Üçüncü taraf tehdit verisi politikası](docs/third-party-data-policy.tr.md)
- [Geliştirme tarama örneği](examples/development/README.tr.md)

## Güven sınırı

Tauri süreci yalnızca kullanıcı arayüzüdür. Tarama motoru, gerçek zamanlı koruma,
firewall ve VPN gibi ayrıcalıklı işlemler ilerleyen aşamalarda ayrı bir Ergenekon
Agent sürecinde çalışacaktır. Arayüz bu servise dar ve doğrulanan yerel IPC
mesajlarıyla erişecektir.

## Geliştirme

```powershell
npm install
npm.cmd run tauri dev
```

Geliştirme sürümünü test ederken bu terminali açık tutun. Debug çalıştırılabilir
dosyası `http://localhost:1420` adresindeki Vite sunucusunu kullanır ve bağımsız
bir çıktı değildir.

Arayüzü içine gömülmüş bağımsız masaüstü çalıştırılabilir dosyasını oluşturmak için:

```powershell
npm.cmd run desktop:standalone
.\target\release\ergenekon.exe
```

## Doğrulama

```powershell
npm.cmd run build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Belge standardı

Dosya ve klasör adları İngilizcedir. Açıklayıcı belgeler Türkçe (`*.tr.md`) ve
İngilizce (`*.en.md`) eşleriyle birlikte tutulur.

## Lisans

Kaynak kod [Mozilla Public License 2.0](LICENSE) ile yayımlanır.
