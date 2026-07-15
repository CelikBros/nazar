# Ergenekon güncel geliştirme durumu

[English](status.en.md)

Son güncelleme: 15 Temmuz 2026

## Tamamlanan temel

- M0 mimari, tehdit modeli, yol haritası ve üçüncü taraf veri politikası.
- Rust workspace ve `core`, `protocol`, `agent`, `threat-db` crate sınırları.
- 64 KiB sınırlı, sürümlü ve oturum anahtarlı yerel IPC.
- Agent sağlık, dosya/dizin tarama ve etkin taramayı iptal komutları.
- Akış halinde SHA-256, dosya boyutu, dosya sayısı, dizin derinliği ve reparse point/symlink kontrolleri.
- Kesin SHA-256 eşleşmesi yapan bellek içi tehdit indeksi.
- Kanonik veri gösterimi, kaynak kökeni, Ed25519 `verify_strict` kontrolü ve kesin paket
  baytları üzerinde SHA-256 kimliği sağlayan imzalı paket okuyucusu.
- Katı kaynak/lisans ve normalize-gösterge sözleşmeleri, deterministik yayın hazırlığı ve
  özel anahtar kabul etmeyen harici imzalama arayüzü bulunan ağ erişimsiz
  `ergenekon-db-builder` sınırı. Bu bir build altyapısıdır; production feed veya imzalama
  servisi değildir. Ayrıntılar için
  [tehdit verisi üretim hattına](threat-data-pipeline.tr.md) bakın.
- Kesin artifact kökenini koruyan ve yalnızca inceleme-gerekli adaylar üreten, sınırlı ve
  ağ erişimsiz ClamAV `.hsb` SHA-256 içe aktarıcısı. Eski hash'ler, wildcard kayıtları,
  desen imzaları, bytecode ve CVD/CLD açma bu adapter'ın dışındadır; örnek ClamAV kaynağı
  açık haklar onaylanana kadar devre dışı kalır.
- Bozulmamış etkin store yayın sırasına göre artmayan paketlerin reddedilmesi.
- Doğrulanmış paket için staging, ikinci doğrulama, etkinleştirme, yarım işlem toparlama
  ve store düzeyinde son-bilinen-iyi rollback primitive'i. Agent yeniden başlatma hatası
  henüz uçtan uca otomatik rollback transaction'ı değildir.
- Windows named pipe için korumalı sahip DACL'i, eş süreç PID sorgusu ve kullanıcı SID eşleştirmesi.
- Ayrı `ergenekon-ipc-client` crate'i ve Tauri tarafında beklenen Agent PID doğrulaması.
- Tauri sidecar hazırlama akışı; geliştirme ve paketleme öncesinde Agent binary'si hedef triple adına kopyalanır.
- Masaüstü arayüzünde Agent durum okuma ile native dosya ve klasör seçimi.
- Masaüstünün yönettiği kuyrukta, çalışıyor, tamamlandı, iptal edildi ve hata tarama durumları; durum sorgulama ile kullanıcı tarafından istenen Agent iptal akışı.
- Görülen dosya, taranan dosya ve taranan bayt için hız sınırlandırılmış canlı sayaçlar; bilinmeyen dizin toplamı için yanıltıcı yüzde gösterilmez.
- Masaüstü arayüzünden imzalı `.etdb` paketi seçme, doğrulama, yerel store'a aktive etme ve Agent'ı aktif veritabanıyla yeniden başlatma akışı.
- IPC protokolü v3 Agent sağlık yanıtı; sürüm ve imza sayısına ek olarak etkin paketin
  `releaseSequence` değerini ve kesin paket SHA-256 kimliğini bildirir.
- Paket etkinleştirmeyi ve kesin hash tespitini uçtan uca doğrulayan zararsız, imzalı geliştirme örneği.
- V3 masaüstü komuta merkezi: sabit Ana Sayfa ve Tarama çalışma alanları, mevcut duruma göre tek bir birincil eylem ve çalışan işlemleri planlanan ürün modüllerinden ayıran işlevsel Yol Haritası çalışma alanı.
- M0–M7 güvenlik kapıları ile tehdit veritabanı, algılama derinliği, gerçek zamanlı koruma, karantina, firewall, VPN, etkinlik kapsamı ve Ergenekon zekâsını görünür tutan; planlanan hiçbir modülü etkin koruma gibi sunmayan sürümlü ürün kataloğu.
- Desteklenen en küçük `980x680` görünümde Ana Sayfa, Tarama ve Yol Haritası için sayfa düzeyinde kaydırma yoktur; uzun tarama sonuçları kendi panelinde kaydırılır.
- Kullanıcı arayüzü mevcut yöntemi açıkça kesin SHA-256 bilinen-hash eşleştirmesi olarak tanımlar; eşleşme bulunmaması dosyanın güvenli olduğu iddiasına dönüştürülmez.
- Tarama sorunları ve hataları için kararlı, yerelleştirilmiş özet etiketleri; etkilenen yollar sonuçlarda kalırken ham hata kodları ve alt katman mesajları yalnızca Teknik ayrıntılar altında gösterilir. Eksik, iptal edilmiş veya sınır nedeniyle kesilmiş taramalar yeşil başarı durumu olarak gösterilmez.
- Durum denetimi, eksik veritabanı kurulumu, isteğe bağlı tarama hazırlığı, bozulmuş durum ve kullanılamayan Agent'ı ayıran dürüst kullanıcı hazırlık modeli; çalışan Agent etkin yerel paketle aynı sıfırdan büyük veritabanı sürümünü, imza sayısını, `releaseSequence` değerini ve kesin paket SHA-256 kimliğini bildirmeden tarama eylemleri açılmaz.
- Satır içi stil izni kaldırılmış; nesne, çerçeve, form ve base URI kısıtları eklenmiş sıkılaştırılmış masaüstü içerik güvenlik politikası.
- Tauri uygulaması kapanırken açık ve idempotent Agent yan süreç sonlandırması.
- Gömülü production arayüzünü kullanan, Vite'tan bağımsız standalone masaüstü derleme komutu.
- Biçim, sidecar hazırlama, Rust testleri, Clippy ve arayüz derlemesi için Windows, Linux ve macOS sürekli entegrasyon işleri.

## Doğrulanan davranış

Windows yerel Agent süreci gerçek IPC üzerinden sağlık yanıtı vermiş ve depo
`README.md` dosyasını gerçekten taramıştır. Varsayılan geliştirme veritabanı boş
olduğu için bu sonuç yalnızca hash hesaplandığını ve bilinen eşleşme olmadığını
gösterir; dosyanın güvenli olduğu iddia edilmez. Otomatik uçtan uca test ayrıca
zararsız geliştirme örneğini etkinleştirir ve eş metin dosyasının taranmasıyla
beklenen kesin hash tespitinin üretildiğini doğrular. Tauri dışındaki 89 Rust testinin
tamamı ve workspace Clippy denetimleri geçmektedir. Bu Windows makinesinde 12 Tauri
birim testi, testler başlamadan yerel WebView2 test-loader entry-point hatasıyla
engellenmektedir; optimize standalone uygulama yine de derlenmekte, Vite portu kapalı
olarak açılmakta ve normal pencere kapanışında Agent yan sürecini sonlandırmaktadır.

## Devam eden iş

- Uçtan uca taşınan paket digest kimliğini koruyan, ayrıcalıklı servise ait kalıcı yayın
  durumu; kullanıcıya ait mevcut preview store tam bir anti-rollback güven sınırı
  değildir. Production hedefi
  [güncelleme güven tasarımında](threat-database-update-trust.tr.md) belgelenmiştir.
- Gelecekteki ayrıcalıklı servis için kurulumla yönetilen izinli kullanıcı SID politikası.
- Dizin sonuçlarının arayüzde kademeli gösterimi.
- Yerel Windows WebView2 Tauri-test loader hatasının tanılanması veya CI'da yeniden üretilmesi.
- Production tehdit veritabanı imzalama public key'inin release yönetimi ve development trust root'un kaldırılması.
- Özel toplayıcılar, yönetilen raw/verified saklama, onaylı gerçek-kaynak hak kararları,
  çevrimdışı/HSM imzalayıcı ve TUF destekli yayınlama.

## Henüz koruma sağlamayan alanlar

Gerçek zamanlı koruma, otomatik karantina, firewall, VPN, bulut itibarı ve davranış
motoru henüz uygulanmamıştır.
