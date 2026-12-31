# Nazar başlangıç mimarisi

[English](architecture.en.md)

Bu belge ilk masaüstü temelinin sınırlarını tanımlar. Planlanan bir modül,
uygulanmış veya koruma sağlıyor gibi gösterilmez.

## Bileşenler

### Desktop UI

Tauri 2, React ve TypeScript tabanlı ayrıcalıksız kullanıcı arayüzüdür. Uzak web
içeriği yüklemez; frontend tarafında shell, dosya sistemi veya URL açma yetkisi
verilmez. Dosya seçimi native işletim sistemi dialog'u üzerinden Rust komutuyla yapılır.

### Tauri bridge

Arayüz ile Rust arasındaki dar komut sınırıdır. Mevcut sürüm dashboard durumunu,
Agent sağlığını, hızlı taramayı ve kullanıcının seçtiği dosya, klasör veya USB bellek taramasını yönetir.
Tarama, frontend kendi başına süreç başlatmadan durumunu sorgulayabilsin ve iptal isteği
gönderebilsin diye masaüstünün yönettiği bir arka plan işi olarak çalışır. Agent sidecar'ı
Rust tarafında başlatılır; frontend shell komutu çalıştırmaz. Güvenlik kararları frontend
tarafından verilmez. Agent görülen dosya, taranan dosya ve taranan bayt için hız sınırlandırılmış
canlı sayaçlar sağlar. Dizin taramasının nihai boyutu bitmeden bilinmediği için arayüz bu
sayaçları yüzde olarak göstermez.

### Nazar Agent

Tarama, gerçek zamanlı koruma, karantina, firewall ve VPN işlemlerinin gelecekteki ayrı
servis sınırıdır. Tauri sürecinin içine gömülmez. İlk dikey dilimde Agent kullanıcı
yetkileriyle ayrı bir süreç olarak çalışır. M3, diğer platform koruma özelliklerinden
önce daha dar bir ayrıcalıklı veritabanı güncelleme otoritesi getirir; kullanıcı Agent'ı
bu otoritenin trust root veya store yolunu seçemez. Masaüstü şu anda önizleme Agent'ına
oturuma özel rastgele anahtar ve beklenen süreç kimliği ile bağlanır.

Agent başlatılırken doğrulanmış veritabanının değişmez kimlik özetini tutar. Sağlık
yanıtı ile tamamlanan IPC v6 tarama raporları aynı sürüm, imza sayısı, yayın sırası ve
kesin paket SHA-256 değerini bildirir. Bir taramayı hangi veritabanının yaptığına ilişkin
yetkili kayıt frontend durum kopyası değil, tamamlanan rapordur. Bu izlenebilirlik,
zararsız geliştirme fixture'ını malware kapsamına veya etkin uç nokta korumasına
dönüştürmez.

### Tarama motoru sınırı

Agent'ın harici bir tarama motorunu çalıştırdığı `nazar-engine` crate'idir. Hangi dosyaların
taranacağına Agent karar verir; motor yalnız bu listeyi alır ve tek bir tarama süresince ayrı,
sınırlandırılmış bir süreç olarak çalışır. İlk motor ClamAV'dır ve Nazar'ın içine bağlanmaz. Bir
çalışma ancak listedeki her dosyanın sonucu varsa ve motor düzgün bitmişse tam sayılır. Bu parça
yalnız geliştirme içindir: hiçbir motor dağıtılmaz ve ClamAV bugün yalnız Windows'ta
kullanılabilir. Ayrıntılar [tarama motorunun bağlanması](engine-integration.tr.md) belgesindedir.

### Kapsam denetleyicisi

Agent'ın kapsayıcı dosyaları tanıdığı ve ZIP arşivlerinin yapısını onları açmadan denetlediği
`nazar-coverage` crate'idir. Motorun "OK" demesi her şeyin incelendiğini kanıtlamadığı için
vardır. İçeriği değil yapıyı değerlendirir: düzgün yapılı bir arşivin içindeki bozuk
sıkıştırılmış veri fark edilmez. Agent bu sonucu motorun sonucuyla birleştirir; kapsamı, bulguyu
ve eylemi ayrı ayrı bildirir.

### Threat database

İmzalanmış, sürümlenmiş ve geri alınabilir Nazar tehdit veritabanıdır. Nazar, kendi `.etdb`
paketlerinde istemcilere ham üçüncü taraf verisi göndermez. ClamAV imzaları bu paketlerden
ayrıdır: [yol haritasının](roadmap.tr.md) 3. aşaması tamamlandığında onları cihaz resmî kaynaktan
indirecek, Nazar yeniden dağıtmayacaktır. Masaüstü arayüzü
yalnızca derleme sırasında seçilen public key ile doğrulanmış `.etdb` paketlerini
kanala özel yerel store'a aktive eder. Geliştirme derlemeleri,
`threat-database/demo` altında tam paket özeti sabitlenmiş zararsız demo paketini
kullanır. Preview ve stable derlemeleri ayrı `preview` ve `stable` store'larını
kullanır, derleme sırasında dışarıdan bir public key verilmesini zorunlu tutar ve bu
anahtar yoksa ya da yeniden üretilebilir demo köküyle aynıysa derlemeyi durdurur.
Demo anahtarı ve paketi production güven kökü değildir.
Production metadata, korumalı durum, etkinleştirme ve rollback sınırı
[tehdit veritabanı güncelleme güven tasarımında](threat-database-update-trust.tr.md)
tanımlanır.
Özel toplayıcı, deterministik build, harici imzalama ve yayınlama sınırı
[tehdit verisi üretim hattında](threat-data-pipeline.tr.md) tanımlanır.
Çevrimdışı-root toplayıcı registry'si, imzalı edinme zarfı, replay zinciri ve yalnızca
metadata tutan depolama sınırı
[tehdit verisi edinme güven sözleşmesinde](acquisition-trust.tr.md) tanımlanır.

## Değişmez güvenlik kuralları

1. GUI yönetici veya root yetkisiyle çalışmaz.
2. Frontend sır, imza anahtarı veya üçüncü taraf API anahtarı tutmaz.
3. IPC mesajları şemalı, kapsamı dar ve servis tarafında doğrulanmış olur.
4. Güncellemeler uygulanmadan önce kriptografik olarak doğrulanır.
5. Motor etkin değilken arayüz kullanıcıya korunduğunu söylemez.
6. İşletim sistemine özel ayrıcalıklı kod ortak GUI katmanından ayrılır.
7. Tehdit veritabanını imzalayan özel anahtar istemci yazılımında bulunmaz.
8. VPN için yeni bir kriptografik protokol tasarlanmaz; denetlenmiş standartlar kullanılır.

## Depo sınırları

Masaüstü uygulaması, ortak Rust çekirdeği ve Agent bu depoda tutulur. API anahtarı
gerektiren veri toplama işleri, ham zararlı yazılım örnekleri ve çevrimdışı imzalama
anahtarları bu depoya girmez. Bu depo ağ erişimsiz veritabanı builder sözleşmelerini ve
zararsız sentetik fixture'ları içerebilir; sağlayıcı kimlik bilgilerini, gerçek feed
snapshot'larını, zararlı örneklerini veya özel-anahtar imzalama işlemlerini içermez.
Nazar'ın istemcilere kendisinin ulaştırdığı tehdit verisi yalnızca kökeni izlenebilir,
derlenmiş ve kriptografik olarak doğrulanabilir Nazar veri paketleridir.

## Platform yönü

- Windows: Rust kullanıcı modu servisi, ileride minifilter ve WFP entegrasyonu.
- macOS: Rust çekirdeği, Endpoint Security ve Network Extension köprüsü.
- Linux: Rust systemd servisi, fanotify ve nftables entegrasyonu.

macOS sürekli entegrasyonda derlenir ve test edilir, ancak onun için henüz bir söz verilmez.
Bilinen bir eksik vardır: macOS'ta yerel soket istemcisi karşı sürecin kimliğini öğrenemez; bu
yüzden masaüstünün beklenen Agent süreci denetimi orada çalışamaz.
