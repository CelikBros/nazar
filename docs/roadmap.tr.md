# Nazar geliştirme yol haritası

[English](roadmap.en.md)

Bu yol haritası uygulama sırasını ve her aşamanın tamamlanma koşulunu tanımlar.
Bir sonraki aşama, kendisinden önceki güvenlik kapıları geçilmeden ürün durumu olarak
sunulmaz.

Planlanan yetenekler uygulamanın Yol Haritası çalışma alanında görünür tutulur;
ancak güvenlik kapıları geçilmeden çalışan kontrol, etkin koruma veya tamamlanmış
ürün yeteneği olarak gösterilmez.

## Amaç

> "Dürüst insanların endişe duymadan, güvenle yaşayabileceği bir dünya için; açık,
> denetlenebilir ve kimseye bağımlı olmayan güvenlik."

Hedef: Kurumların kendi sunucusunda çalıştırabildiği, açık kaynak bilgisayar koruma
platformu. İlk kullanıcılar kendi bilgisayarını yöneten kişilerdir; kurumlar aynı
çekirdek üzerinde sonra gelir.

İlk ilke: Program, sağlamadığı korumayı asla varmış gibi göstermez; eksik bir tarama
hiçbir zaman tamamlanmış gibi gösterilmez. Her sonuç üç bilgiyi ayrı tutar:

- **Kapsam:** neyin incelenebildiği.
- **Bulgu:** ne gözlemlendiği.
- **Eylem:** ne yapıldığı.

## Yön kararı — 30 Aralık 2026

1. **Tarama motoru (koşullu).** Gerçek tehdit verisine en kısa yoldan ulaşmak için
   ClamAV, Nazar'ın yanında çalışan **ayrı ve düşük yetkili bir program** olarak
   değerlendirilecek; Nazar'ın içine bağlanmayacak. 1. aşama ürünün dışında yapılan bir
   deneydir. Yazılı raporundan sonra proje sahibi "devam" ya da "dur" kararı verir.
   Bugün üründe ClamAV ile ilgili hiçbir şey yoktur.
2. **Bağımsızlık.** ClamAV temel değil, başlangıçtır. Motorlar değiştirilebilecek biçimde
   bağlanır; ClamAV kullanılamaz hale gelirse ürün ayakta kalmalıdır. Nazar'ın kendi
   imzalı tehdit veritabanı (`.etdb`) ve veri hattı bırakılmaz; ikinci ve bağımsız hat
   olarak, 0.2 sürümüne kadar daha düşük öncelikle sürer.
3. **İmzalar.** Nazar, ClamAV imzalarını yeniden dağıtmaz. 1. aşama geçilirse imzalar
   kullanıcının cihazında resmî kaynaktan indirilir; koşulların buna izin verip vermediği
   1. aşamada okunur. Ayrıntılar
   [üçüncü taraf veri politikasındadır](third-party-data-policy.tr.md).
4. **Lisans.** Nazar MPL-2.0 olarak kalır. GPLv2 lisanslı ClamAV'ın ayrı bir program
   olarak birlikte sunulması 1. aşamada incelenir. Bu bir mühendislik görüşüdür, hukuki
   görüş değildir.
5. **İlk sistemler.** Windows 11 x64 ve bir Ubuntu LTS x64 sürümü. macOS sürekli
   entegrasyonda derlenmeye devam eder, ancak onun için henüz bir söz verilmez.

Aşağıdaki M0–M7 bölümleri teknik güvenlik kapıları olarak geçerliliğini korur; 0–8
arasındaki aşamalar ise çalışma sırasını gösterir ve hiçbir güvenlik kapısını kaldırmaz.

> **Not:** Bu yön kararıyla M5'te anlatılan, Nazar'ın kendi algılama motoru
> ertelenmiştir; iptal edilmemiştir. Uygulama içindeki yol haritası kataloğu, 2. aşama
> ürünü değiştirdiğinde bu kararla uyumlu hale getirilecektir. M5'teki "harici kuralları
> doğrudan çalıştırmak yerine" dönüştürme maddesi Nazar'ın kendi motorunu anlatır; kendi
> imzalarıyla ayrı çalışan ClamAV için geçerli değildir.

## Sürüm 0.2'ye giden aşamalar

Sürüm 0.2 kapalı bir önizlemedir ve 5. aşamada, yalnız Windows 11 x64 için çıkar; 6–8. aşamalar onu izler. Her
aşama proje sahibinin "devam" kararıyla biter.

| # | Aşama | Ne yapılır | Ne zaman biter |
|---|---|---|---|
| 0 | Kararların yazılması | Yol haritası, veri politikası, durum belgesi, katkı ve güvenlik bildirimi rehberleri güncellenir | Türkçe ve İngilizce belgeler aynı şeyi söylediğinde |
| 1 | ClamAV deneyi | Ürünün dışında, komut satırında: zararsız EICAR test dosyası, parola korumalı arşiv, çok büyük arşiv, motorun çökmesi. Süre ve bellek ölçülür; lisans ve imza indirme koşulları okunur | Yazılı rapor ve proje sahibinin "devam" ya da "dur" kararı verildiğinde |
| 2 | Motorun bağlanması | Agent, motoru düşük yetkiyle ayrı bir süreç olarak çalıştırır. Rapor kapsamı, bulguyu ve eylemi ayırır. Motor durursa sonuç "eksik" olur | Parola korumalı arşiv, zaman aşımı ve motor çökmesinin hiçbiri tamamlanmış tarama olarak görünmediğinde |
| 3 | İmza güncellemeleri | İmzalar cihazda resmî kaynaktan indirilir. Son başarılı denetim ve imza sürümü görünür; çevrimdışı taramalar son doğrulanmış imzaları kullanır | Bozuk veya yarım inmiş bir güncelleme çalışan kurulumu bozmadığında |
| 4 | Sonuç ekranı ve geçmiş | Ekran kapsamı "12 dosyanın 11'i incelendi" gibi açıkça söyler. Geçmiş cihazda kalır; dışa aktarılan rapordan dosya yolları ve kullanıcı adları çıkarılabilir | Beş deneme kullanıcısından dördü eksik taramayı yardım almadan fark ettiğinde |
| 4a | Taranacak yeri seçme | Ana düğme hızlı taramadır: tehditlerin en sık durduğu ve başladığı yerler. Seçerek tarama sürücüyü ve USB belleği de kapsar. Bütün bir diskin ne kadar sürdüğü ölçülür | Hızlı tarama nerelere bakıp nerelere bakmadığını gösterdiğinde ve bütün disk ölçümü raporlandığında |
| 5 | Sürüm 0.2 (Windows) | Kurulum programı, kod imzalama, üçüncü taraf lisans bildirimleri; 1.000 zararsız dosyada yanlış alarm sayımı | Zararsız test uyarısı Nazar'ın kendi zincirinden geldiğinde; hiçbir eksik inceleme tam görünmediğinde; varsayılan taramada imza güncellemesi dışında dışarıya bağlantı kurulmadığında; yanlış alarm sayısı ile süre ve bellek ölçümleri raporlandığında |
| 6 | Ubuntu | Aynı akış Ubuntu'da baştan sona doğrulanır | Aynı örnek klasör iki sistemde de aynı sonucu verdiğinde |
| 7 | Klasör değişikliği takibi | Seçilen klasörün başlangıç kaydı alınır; sonraki denetimler eklenen, değişen ve silinen dosyaları gösterir | Başlangıç kaydı kullanıcının onayı olmadan hiç değişmediğinde |
| 8 | Karantina ve geri yükleme | Yalnızca kullanıcının onayıyla yapılır | 100 zararsız dosyanın tamamı kayıpsız geri döndüğünde ve var olan hiçbir dosyanın üzerine yazılmadığında |

**31 Aralık 2026 itibarıyla durum:** 0–3. aşamalar bitti; 2 ve 3. aşamalar yalnız geliştirme içindir,
ayrıntılar [tarama motorunun bağlanması](engine-integration.tr.md) belgesindedir. İmza
güncellemesi resmî sunucudan bir kez başarıyla yapıldı. 4. aşama yapıldı,
yalnız beş kişilik deneme kaldı. 4a. aşamada hızlı tarama ve USB bellek listesi geliştirme için yapıldı, gerçek bir
bilgisayarda denenmeyi bekliyor; bütün disk ölçümü açık. 5–8. aşamalar başlamadı.
Yukarıdaki yön kararı, 1. aşamadan önce yazıldığı
biçimiyle korunmuştur.

**31 Aralık 2026'da sıra değişti:** Windows önceliklidir. Program proje dışındaki kişilere daha erken
denetilebilsin diye 0.2 sürümü ile Ubuntu yer değiştirdi; Ubuntu'dan vazgeçilmedi.

**31 Aralık 2026'da 4a aşaması eklendi:** 4. aşamadaki beş kişilik denemeden önce yapılır. Bütün bilgisayarı
tarama ancak ölçümden sonra kararlaştırılır. Dosya yöneticisinden tarama, sürükleyip bırakma ve zamanlanmış
tarama sonra; gerçek zamanlı koruma 0.2 sürümünden sonra gelir.

Tarih sözü verilmez: 1. aşamanın ölçümlerinden önce verilecek her tarih tahmin olur.

## Kurum yolu

Aşağıdakiler planlanmaktadır; hiçbiri bugün yoktur. 0.2 sürümünden sonra bu sırayla ele
alınır:

1. Sessiz/toplu kurulum ve yöneticinin kilitleyebildiği ayarlar.
2. Kurumun kendi sunucusunda çalışan bir yönetim merkezi.
3. İnternete kapalı ağları da kapsayan, kurum içinde imza dağıtımı.
4. Sonradan değiştirilirse belli olan etkinlik kaydı ve denetimler için dışa
   aktarılabilir raporlar.
5. Karantina ve gerçek zamanlı koruma.
6. Ağ tarafı (firewall): en son ve en büyük iş.

## Bağımsızlık kolu: Nazar motoru ClamAV veritabanını okur

30 Aralık 2026 kararı. 2. aşama ClamAV motoruyla başlar; onun yanında Nazar'ın kendi motoru,
cihaza resmî kaynaktan inen ClamAV veritabanını adım adım kendisi okumayı öğrenir. Böylece
"ClamAV başlangıçtır, temel değil" kararı somutlaşır. Nazar veritabanını yeniden dağıtmaz.

1. aşamada veritabanı açılıp sayıldı (ClamAV 1.5.5 ile inen 3,63 milyon imza):

| Adım | İmza türü | Yaklaşık adet | Zorluk |
|---|---|---|---|
| Bugün | Dosyanın tam SHA-256 kimliği | 228 | Hazır |
| 1 | Dosyanın tam MD5 kimliği | 542 bin | Kolay |
| 2 | Program dosyasının bölüm kimlikleri | 2,67 milyon | Orta: program dosyası ayrıştırması gerekir |
| 3 | Desen ve mantık kuralları; arşiv ve belge açma | 430 bin | Zor: M5'teki asıl motor işi |

Adet payı koruma payı değildir: günlük güncellemedeki imzaların çoğu 3. adımın türündendir.
Bu kol 2. aşamadan sonra başlar ve sürüm 0.2'yi bekletmez. Bağımlı olunan şey motor değil
veridir: imzaları iki yolda da ClamAV projesi üretir; veride bağımsızlık Nazar'ın kendi
imzalı veritabanı (`.etdb`) hattının işidir.

## Ertelenenler

Bunlar "planlanan" olarak görünmeye devam eder; hiçbiri bugün çalışmaz: gerçek zamanlı
koruma, firewall, VPN, Nazar Zekâsı (AI), ikinci bir motor (YARA-X) ve Nazar'ın kendi
algılama motoru.

## Başlıca riskler

- **Motorun "OK" demesi "incelendi" demek değildir.** 1. aşama, ClamAV'ın bazı içerikleri
  sessizce atladığını gösterdi. Buna Nazar'ın kendi kapsam denetimi yanıt verir; bilinen sınırları
  vardır: düzgün yapılı bir arşivdeki bozuk sıkıştırılmış veri ve iç içe arşivlerin içindeki
  eksikler fark edilmez.
- **Bellek ve açılış süresi.** 1. aşamada tarama sırasında yaklaşık 1 GB bellek ve imzaların
  yüklenmesi için yaklaşık 9–13 saniye ölçüldü. Aynı anda iki tarama bu belleği iki kez kullanır;
  bu, küçük bir bilgisayar için fazla olabilir. Boş bir makinede tarama hızı ölçülmedi.
- **İmza kullanım koşulları.** Koşullar cihazda indirmeye izin vermeyebilir; bu yüzden
  ürüne bir şey eklenmeden önce, 1. aşamada okunur.
- **İşletim sisteminin kendi koruması.** Test dosyasını Nazar'dan önce yakalayabilir.
  Testler buna göre kurulur; böyle bir sonuç Nazar'ın tespiti sayılmaz.
- **Motoru çökerten kötü niyetli arşiv.** Motor bu yüzden ayrı ve düşük yetkili bir
  süreçte çalışır; çökme, eksik tarama demektir.

## İlk kullanılabilir dikey dilim

İlk hedef, GUI tarafından seçilen bir dosyanın ayrı Nazar Agent süreci
tarafından taranması, imzalı bir test veritabanından gerçek sonuç dönmesi ve işlemin
iptal edilebilmesidir. Bu hedef tamamlanmadan gerçek zamanlı koruma, firewall veya
VPN geliştirilmez.

## M0 — Sözleşmeler ve güven sınırları

- Mimari, tehdit modeli ve üçüncü taraf veri politikasını sabitle.
- IPC mesajlarını sürümle, boyut ve zaman aşımı sınırlarını tanımla.
- Windows'u ilk çalışan platform olarak kullan; ortak çekirdeği platformdan bağımsız tut.

Tamamlanma kapısı: Tüm güven sınırları Türkçe ve İngilizce belgelerde aynı anlamla yer alır.

## M1 — Rust çekirdeği ve Agent

- `nazar-core`: tarama alan modeli ve dosya tarama orkestrasyonu.
- `nazar-protocol`: dile bağımsız, sürümlü IPC veri tipleri.
- `nazar-agent`: GUI'den ayrı çalışan Agent süreci.
- `nazar-threat-db`: tehdit veritabanını okuma ve doğrulama katmanı.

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
sınırlı IPC yanıt beklemeleri, süre sınırında eksik olduğunu söyleyen rapor ve PID-artı-nesil bağlı Agent toparlaması
test edilmiştir. Yetenek hâlâ sınırlı, isteğe bağlı tarama önizlemesidir; M2'nin
tamamlanması production veritabanı, algılama derinliği, gerçek zamanlı koruma, karantina,
firewall veya VPN kapılarını tamamlamaz.

## M3 — İmzalı tehdit veritabanı

- Sürüm, oluşturma zamanı, kaynak kökeni ve imza sayısı içeren Nazar paket formatını oluştur.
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

## M7 — Nazar Zekâsı

- Statik ve davranışsal özellik çıkarımı.
- Yerel sezgisel puanlama ve isteğe bağlı bulut itibarı.
- Kaynağı bilinen, etiket kalitesi ölçülen veri kümesi.
- Sürümden önce sabit benign/malicious doğrulama setiyle model kapısı.

Makine öğrenmesi, ölçülebilir bir veri ve test temeli oluşmadan kullanıcıya koruma katmanı olarak sunulmaz.
