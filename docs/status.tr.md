# Ergenekon güncel geliştirme durumu

[English](status.en.md)

Son güncelleme: 12 Temmuz 2026

## Tamamlanan temel

- M0 mimari, tehdit modeli, yol haritası ve üçüncü taraf veri politikası.
- Rust workspace ve `core`, `protocol`, `agent`, `threat-db` crate sınırları.
- 64 KiB sınırlı, sürümlü ve oturum anahtarlı yerel IPC.
- Agent sağlık, dosya/dizin tarama ve etkin taramayı iptal komutları.
- Akış halinde SHA-256, dosya boyutu, dosya sayısı, dizin derinliği ve reparse point/symlink kontrolleri.
- Kesin SHA-256 eşleşmesi yapan bellek içi tehdit indeksi.
- Kanonik veri gösterimi, kaynak kökeni ve Ed25519 `verify_strict` kontrollü imzalı paket okuyucusu.
- Monoton yayın sırası ile eski paket yükleme girişiminin reddedilmesi.
- Doğrulanmış paket için staging, ikinci doğrulama, etkinleştirme, yarım işlem toparlama ve son-bilinen-iyi geri alma.
- Windows named pipe için korumalı sahip DACL'i, eş süreç PID sorgusu ve kullanıcı SID eşleştirmesi.
- Ayrı `ergenekon-ipc-client` crate'i ve Tauri tarafında beklenen Agent PID doğrulaması.
- Tauri sidecar hazırlama akışı; geliştirme ve paketleme öncesinde Agent binary'si hedef triple adına kopyalanır.
- Masaüstü arayüzünde Agent durum okuma ile native dosya ve klasör seçimi.
- Masaüstünün yönettiği arka plan tarama yaşam döngüsü, durum sorgulama ve kullanıcı tarafından istenen Agent iptal akışı.
- Görülen dosya, taranan dosya ve taranan bayt için hız sınırlandırılmış canlı sayaçlar; bilinmeyen dizin toplamı için yanıltıcı yüzde gösterilmez.
- Masaüstü arayüzünden imzalı `.etdb` paketi seçme, doğrulama, yerel store'a aktive etme ve Agent'ı aktif veritabanıyla yeniden başlatma akışı.
- Paket etkinleştirmeyi ve kesin hash tespitini uçtan uca doğrulayan zararsız, imzalı geliştirme örneği.

## Doğrulanan davranış

Windows yerel Agent süreci gerçek IPC üzerinden sağlık yanıtı vermiş ve depo
`README.md` dosyasını gerçekten taramıştır. Varsayılan geliştirme veritabanı boş
olduğu için bu sonuç yalnızca hash hesaplandığını ve bilinen eşleşme olmadığını
gösterir; dosyanın güvenli olduğu iddia edilmez. Otomatik uçtan uca test ayrıca
zararsız geliştirme örneğini etkinleştirir ve eş metin dosyasının taranmasıyla
beklenen kesin hash tespitinin üretildiğini doğrular.

## Devam eden iş

- Son kabul edilen yayın sırasının işletim sistemi tarafından korunan kalıcı kaydı.
- Gelecekteki ayrıcalıklı servis için kurulumla yönetilen izinli kullanıcı SID politikası.
- Dizin sonuçlarının arayüzde kademeli gösterimi.
- Production tehdit veritabanı imzalama public key'inin release yönetimi ve development trust root'un kaldırılması.

## Henüz koruma sağlamayan alanlar

Gerçek zamanlı koruma, otomatik karantina, firewall, VPN, bulut itibarı ve davranış
motoru henüz uygulanmamıştır.
