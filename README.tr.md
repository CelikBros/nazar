# Nazar

[English](README.en.md)

> "Dürüst insanların endişe duymadan, güvenle yaşayabileceği bir dünya için; açık,
> denetlenebilir ve kimseye bağımlı olmayan güvenlik."

Hedef: Kurumların kendi sunucusunda çalıştırabildiği, açık kaynak bilgisayar koruma
platformu.

Nazar; Windows, macOS ve Linux için geliştirilen, açık kaynak bir
siber güvenlik platformudur. Bu depo şu anda ürünün ilk masaüstü temelini içerir.

## Mevcut temel

- Tauri 2 masaüstü kabuğu
- React ve TypeScript ile ayrıcalıksız kullanıcı arayüzü
- Türkçe ve İngilizce yerleşik arayüz altyapısı
- Güvenlik, Ağ ve Gizlilik, Nazar Zekâsı ve Etkinlik Merkezi ürün alanlarına sahip
  sabit masaüstü komuta merkezi
- Vaat edilen kullanıcı yeteneklerinin arayüzden kaybolmasını engelleyen tek tipli katalog
- Kalıcı geliştirme önizlemesi/etkin koruma yok açıklaması ile izlenebilir sürüm, build,
  kanal, profil ve platform bilgisi
- Rust tarafından sağlanan, dile bağımlı olmayan tipli durum modeli
- Ayrı Nazar Agent süreci ve sürümlü yerel IPC protokolü
- Sınırlı dosya/dizin okuma ve SHA-256 eşleştirmeli ilk tarama çekirdeği
- Gerçek imzalı-veritabanı ve Agent zincirini kullanan, yalnız geliştirmeye açık tek tık
  zararsız tespit; bu bir motor testidir, malware koruması değildir
- Yalnız geliştirme için: ayrı çalıştırılan ClamAV motoruyla içerik taraması, bugün yalnız
  Windows'ta; Nazar ile birlikte motor dağıtılmaz ve bu bir koruma değildir
- Neyin incelenemediğini, ne bulunduğundan ayrı bildiren Nazar'ın kendi kapsam denetimi; ZIP
  arşivlerinin içeriğini değil yapısını denetler
- Build kanalına göre ayrılmış veritabanı güven store'ları; preview/stable build'ler
  yeniden üretilebilir geliştirme demo köküne geri dönemez
- Windows'ta tehditlerin genellikle geldiği veya başladığı yerlere bakan hızlı tarama ve adıyla sunulan USB bellekler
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
- [Tarama motorunun bağlanması](docs/engine-integration.tr.md)
- [Yerel IPC protokolü](docs/ipc-protocol.tr.md)
- [Tehdit veritabanı paket formatı](docs/threat-database-format.tr.md)
- [Tehdit veritabanı güncelleme güven tasarımı](docs/threat-database-update-trust.tr.md)
- [Tehdit verisi üretim hattı](docs/threat-data-pipeline.tr.md)
- [Tehdit verisi edinme güven sözleşmesi](docs/acquisition-trust.tr.md)
- [Güncel geliştirme durumu](docs/status.tr.md)
- [Üçüncü taraf tehdit verisi politikası](docs/third-party-data-policy.tr.md)
- [Geliştirme tarama örneği](examples/development/README.tr.md)
- [Katkı rehberi](CONTRIBUTING.tr.md)
- [Güvenlik açığı bildirme rehberi](SECURITY.tr.md)

## Güven sınırı

Tauri süreci yalnızca kullanıcı arayüzüdür. Tarama motoru, gerçek zamanlı koruma,
firewall ve VPN gibi ayrıcalıklı işlemler ilerleyen aşamalarda ayrı bir Nazar
Agent sürecinde çalışacaktır. Arayüz bu servise dar ve doğrulanan yerel IPC
mesajlarıyla erişecektir.

PostgreSQL edinme defteri yalnızca özel tehdit-verisi backend'inin metadata ve
köken sözleşmesidir. Nazar masaüstü uygulamasına dahil edilmez, kullanıcı cihazına
kurulmaz ve dosya taraması sırasında istemci tarafından bağlantı kurulmaz.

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
.\target\release\nazar.exe
```

### Release kanalı veritabanı güveni

Development build'leri varsayılan olarak
`NAZAR_RELEASE_CHANNEL=development` değerini ve yalnız demo için anahtar/paket
sabitlemesini kullanır; yerel geliştirmede iki değişken de tanımsız bırakılabilir.
Preview veya stable release build'i için derlemeden önce kanalı ve public key'i seçin:

```powershell
$env:NAZAR_RELEASE_CHANNEL = "preview" # veya "stable"
$env:NAZAR_DATABASE_PUBLIC_KEY_HEX = "<64-hex-karakterli-Ed25519-public-key>"
npm.cmd run desktop:standalone
```

`NAZAR_DATABASE_PUBLIC_KEY_HEX`, 64 hexadecimal karakterle kodlanmış 32 baytlık
Ed25519 public key'dir. Değer eksik/geçersizse veya development demo anahtarıyla aynıysa
preview/stable build başarısız olur. Karşılık gelen private key'i hiçbir zaman depoya
veya istemci build'ine koymayın.

Yeniden adlandırma öncesindeki build ortamı adları, development kanalına sessizce
düşmek yerine reddedilir. Release otomasyonu yukarıdaki `NAZAR_*` adlarını kullanmalıdır.

### 1.0 öncesi kimlik sıfırlaması

Yeniden adlandırma, masaüstü bundle kimliğini `com.celikbros.nazar` olarak değiştirir.
Bu kimlik sıfırlamasından önce desteklenen production yükseltme yolu veya GitHub release'i
yoktu; bu nedenle önceki geliştirme kurulumları ayrı uygulama kabul edilir ve app data
otomatik kopyalanmaz. Nazar'da imzalı veritabanını yeniden seçin; eski store'u doğrulamadan
kopyalamayın. Kayıtlı arayüz dili bulunursa bir kez taşınır.

## Doğrulama

```powershell
npm.cmd run build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Windows'ta paketlenmiş masaüstü hedefini oluşturup gerçek GUI ve Agent zincirinde
iki zararsız demo taraması çalıştırmak için:

```powershell
npm.cmd run desktop:verify
```

Smoke betiği yalnız development build'lerinde geçerli
`NAZAR_SMOKE_DATA_ROOT` değişkenini ayarlayarak veritabanı store'unu ve zararsız
örnekleri rastgele geçici çalışma dizinine zorlar. Ayrıca `APPDATA`, `LOCALAPPDATA`,
WebView2 verisi ve süreç geçici dosyalarını yönlendirir. Yalnız doğrulanmış smoke
dizinini temizler; normal Nazar/Tauri uygulama verilerini silmez veya yeniden
adlandırmaz.

## Belge standardı

Dosya ve klasör adları İngilizcedir. Açıklayıcı belgeler Türkçe (`*.tr.md`) ve
İngilizce (`*.en.md`) eşleriyle birlikte tutulur.

## Lisans

Kaynak kod [Mozilla Public License 2.0](LICENSE) ile yayımlanır.
