# Ergenekon geliştirme yol haritası

[English](roadmap.en.md)

Bu yol haritası uygulama sırasını ve her aşamanın tamamlanma koşulunu tanımlar.
Bir sonraki aşama, kendisinden önceki güvenlik kapıları geçilmeden ürün durumu olarak
sunulmaz.

Planlanan yetenekler uygulamanın Yol Haritası çalışma alanında görünür tutulur;
ancak güvenlik kapıları geçilmeden çalışan kontrol, etkin koruma veya tamamlanmış
ürün yeteneği olarak gösterilmez.

## İlk kullanılabilir dikey dilim

İlk hedef, GUI tarafından seçilen bir dosyanın ayrı Ergenekon Agent süreci
tarafından taranması, imzalı bir test veritabanından gerçek sonuç dönmesi ve işlemin
iptal edilebilmesidir. Bu hedef tamamlanmadan gerçek zamanlı koruma, firewall veya
VPN geliştirilmez.

## M0 — Sözleşmeler ve güven sınırları

- Mimari, tehdit modeli ve üçüncü taraf veri politikasını sabitle.
- IPC mesajlarını sürümle, boyut ve zaman aşımı sınırlarını tanımla.
- Windows'u ilk çalışan platform olarak kullan; ortak çekirdeği platformdan bağımsız tut.

Tamamlanma kapısı: Tüm güven sınırları Türkçe ve İngilizce belgelerde aynı anlamla yer alır.

## M1 — Rust çekirdeği ve Agent

- `ergenekon-core`: tarama alan modeli ve dosya tarama orkestrasyonu.
- `ergenekon-protocol`: dile bağımsız, sürümlü IPC veri tipleri.
- `ergenekon-agent`: GUI'den ayrı çalışan Agent süreci.
- `ergenekon-threat-db`: tehdit veritabanını okuma ve doğrulama katmanı.

Tamamlanma kapısı: Agent sağlık isteğine yanıt verir; bozuk ve bilinmeyen IPC mesajlarını güvenli biçimde reddeder.

## M2 — İlk gerçek tarama

- Dosyaları akış halinde oku ve SHA-256 hesapla.
- Dosya ve dizin taramasına boyut, derinlik, süre ve reparse point/symlink sınırları uygula.
- Kuyruğa alındı, taranıyor, tamamlandı, iptal edildi ve hata durumlarını raporla.
  Tamamlanan her raporu, taramayı yapan veritabanının değişmez Agent-tarafı kimliğine
  bağla.
- İlk tespiti kesin SHA-256 eşleşmesiyle yap.

Tamamlanma kapısı: Sentetik bir test imzası bulunur, temiz test dosyası temiz kalır,
tarama iptal edilebilir ve monotonik toplam süre son sınırı uçtan uca tarama yolunda
zorlanır; sınırın aşılması açık bir hata durumuyla sonuçlanır.

Mevcut durum: M2 kapısı v0.1.0 geliştirme hattında karşılanmıştır. Kesin-hash tespiti,
eşleşmeme davranışı, iptal, Agent tarafında monotonik 15 dakikalık tarama bütçesi,
sınırlı IPC yanıt beklemeleri, açık zaman aşımı gösterimi ve PID-artı-nesil bağlı Agent toparlaması
test edilmiştir. Yetenek hâlâ sınırlı, isteğe bağlı tarama önizlemesidir; M2'nin
tamamlanması production veritabanı, algılama derinliği, gerçek zamanlı koruma, karantina,
firewall veya VPN kapılarını tamamlamaz.

## M3 — İmzalı tehdit veritabanı

- Sürüm, oluşturma zamanı, kaynak kökeni ve imza sayısı içeren Ergenekon paket formatını oluştur.
- Paketleri istemci dışında tutulan Ed25519 anahtarıyla imzala.
- `staging -> verification -> activation -> rollback` güncelleme akışını uygula.

Production tamamlanma kapısı: Değiştirilmiş veya yanlış imzalanmış paket, korumalı
high-watermark'ın altındaki normal güncelleme ya da kesin digest'iyle yetkilendirilmemiş
paket baytları etkinleştirilemez. Açık rollback yalnız korumalı fallback kimliğini
seçebilir ve high-watermark'ı asla düşürmez. Kullanıcıya ait mevcut önizleme bu production
kapısını geçmez; [güncelleme güven tasarımına](threat-database-update-trust.tr.md) bakın.

## M4 — Masaüstü entegrasyonu

- Yerel dosya ve klasör seçimini güvenli bir sistem iletişim kutusuyla sağla.
- Gerçek ilerleme, iptal, sonuç, Agent durumu ve tamamlanan raporun yetkili veritabanı
  kimliğini göster.
- Karantina uygulanana kadar algılanan bir nesneyi silme veya temizleme iddiasında bulunma.

Tamamlanma kapısı: Kullanıcı arayüzü, başarılı ve başarısız tüm Agent durumlarını doğru
gösterir ve tamamlanan sonuç kökeni yerine tarama öncesi frontend durum kopyasını
kullanmaz.

## M5 — Algılama derinliği

- Kendi byte-pattern eşleştirme motorunu geliştir.
- PE, ELF ve Mach-O ayrıştırma; arşiv ve belge analizi ekle.
- Harici kuralları doğrudan çalıştırmak yerine lisansı uygun girdileri iç ara gösterime dönüştür.
- Yanlış pozitif, kaçırma ve performans kıyaslamalarını sürüm kapısı yap.

## M6 — Platform koruması

1. Windows gerçek zamanlı koruma ve karantina.
2. Linux `fanotify` sensörü ve systemd servisi.
3. macOS Endpoint Security köprüsü.
4. Ortak politika motoru ve Windows WFP ile başlayan firewall adaptörleri.
5. Denetlenmiş bir protokol üzerine kurulan VPN yönetimi.

Her platform modülü ayrı tehdit modeli, yetki incelemesi, performans testi ve geri alma planıyla yayımlanır.

## M7 — Ergenekon zekâsı

- Statik ve davranışsal özellik çıkarımı.
- Yerel sezgisel puanlama ve isteğe bağlı bulut itibarı.
- Kaynağı bilinen, etiket kalitesi ölçülen veri kümesi.
- Sürümden önce sabit benign/malicious doğrulama setiyle model kapısı.

Makine öğrenmesi, ölçülebilir bir veri ve test temeli oluşmadan kullanıcıya koruma katmanı olarak sunulmaz.
