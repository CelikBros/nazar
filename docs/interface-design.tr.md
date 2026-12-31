# Nazar masaüstü arayüz sözleşmesi

[English](interface-design.en.md)

Durum: temel uygulandı, 28 Temmuz 2026; görünüş yenilendi, 30 Aralık 2026

## Amaç

Nazar, dikey olarak uzayan bir web sayfası değil; sakin bir yerel güvenlik konsolu
gibi hissettirmelidir. Rakip ürünler kullanılabilirlik araştırmasına katkı sağlayabilir;
ancak onların görsel kimliği, çizimleri, ikonları, metinleri ve ekran kompozisyonları
kopyalanmaz. Arayüz nötr bir açık ve bir koyu temayla gelir; düz yüzeyler, tek düzey
çerçeveli bölmeler ve tek bir mavi vurgu rengi kullanır. Yeşil, sarı ve kırmızı yalnız
durum bildirir. Renk geçişi, parlama ve süs amaçlı çizim kullanılmaz.

Arayüz, pazarlamadan önce ürün gerçeğini anlatmalıdır:

- her sayfa uygulamanın etkin uç nokta koruması sağlamayan bir geliştirme önizlemesi
  olduğunu kalıcı biçimde belirtir;
- görünür bir yetenek mutlaka etkin koruma anlamına gelmez;
- çalışan, geliştirilen, sıradaki, planlanan ve kapsamı tanımsız durumlar ayrıdır;
- bilinen hash eşleşmesinin bulunmaması dosyanın güvenli olduğunun kanıtı gibi sunulmaz;
- Nazar Zekâsı, ölçüm kapısını geçene kadar M7 planı olarak kalır.

Yerel Agent'ın çalışması, cihazın ürün tarafından korunduğunun kanıtı gibi değil yalnızca
çalışan bir süreç olarak gösterilir. İmzalı bir veritabanı; sınırlı, kullanıcı başlatmalı
tam SHA-256 tarama önizlemesini açabilir. Geliştirme build'lerinde dosya ve klasör
taramasını hazır durumdaki içerik motoru (ClamAV) açar. Ana sayfadaki yeşil durum işareti
yalnız taramanın başlatılabildiğini söyler, cihazın korunduğunu değil. Gerçek zamanlı koruma, otomatik müdahale,
güvenlik duvarı, VPN, karantina ve AI koruması henüz kullanılamaz.

Geliştirme build'leri tek bir yönlendirmeli **Zararsız test taramasını çalıştır** eylemi
sunar. Bu eylem yalnız kesin kimliği sabitlenmiş demo paketini etkinleştirebilir ve
gömülü zararsız metni gerçek Agent yolunda tarar. Eylem daima motor testi olarak
etiketlenir; malware koruması gibi sunulmaz. Demo, preview ve stable veritabanı
store'ları birbirinden ayrıdır. Development kanalı sabitlenmiş demo anahtarını ve kesin
paket digest'ini kullanır; preview/stable build'ler demo anahtarından farklı, dışarıdan
sağlanan bir public key olmadan build zamanında başarısız olur. Preview ve stable
kanallarında farklı anahtar kullanılması harici release politikası kararıdır; mevcut
uygulama bunu garanti etmez.

Tamamlanan taramanın teknik köken bilgisi, tarama öncesi frontend durumundan yeniden
üretilmez; Agent'ın IPC raporundan gösterilir. Sonuç kapsamı, bulguları
ve eylemi ayrı gösterir; ekran, Agent'ın bildirdiği kapsamı yükseltemez. Sonuç ayrıca veritabanı sürümünü, imza
sayısını, yayın sırasını, kesin paket SHA-256 kimliğini ve masaüstü build'inin güven
modunu gösterebilir. Geliştirme akışında bu değerler tam olarak sabitlenmiş zararsız
fixture'ı tanımlamalıdır. Bunlar yalnızca izlenebilirlik sağlar; gerçek malware kapsamı,
güvenlik kararı veya etkin koruma olarak sunulamaz.

Hızlı tarama, tarama sayfasının ve tarama başlatılabiliyorsa Ana Sayfa'nın tek dolu düğmesidir. Altında nerelere baktığı
yazar. Sonucunun başlığı hızlı taramayı söyler, yeşil işareti hiç kullanmaz ve her yer için bir satırı olan bir tablo gösterir: incelenen,
incelenmeyen ve nedeni, dokunulmayan. Tablonun altında hızlı taramanın hiç bakmadığı yerler yazar. Geçmiş, dışa
aktarılan rapor ve açılan kayıt da aynı şeyi söyler.

## Bilgi mimarisi

| Alan | Kullanıcıya dönük yetenekler | Mevcut sunum |
| --- | --- | --- |
| Ana Sayfa | Durum, ana eylem, bileşenler ve son tarama | Sabit genel bakış |
| Tarama | Hızlı tarama, adıyla USB bellekler, dosya ve klasör taraması, motor durumu ve sonuç | İki bölme; sonuç kendi bölmesinde kayar |
| Güvenlik | İsteğe bağlı tarama, tehdit veritabanı, algılama derinliği, gerçek zamanlı koruma ve karantina | Her yeteneğin gerçek durumunu gösteren tek katalog sayfası |
| Ağ ve Gizlilik | Güvenlik duvarı ve VPN | Yol haritası kanıtına bağlı planlı yetenekler |
| Nazar Zekâsı | İmza, statik analiz, davranış, itibar ve ölçülmüş ML korelasyonu | M7 planlandı; etkin AI koruması gibi gösterilmez |
| Geçmiş | Bu bilgisayardaki taramalar, sonuçları ve dışa aktarılan rapor | Liste ve açılan kayıt; silinebilir ve kapatılabilir |
| Yol Haritası | M0–M7 kapıları ve teknik temeller | Tam katalog ve bağımlılıklar |

src/productRoadmap.ts, kullanıcıya dönük tek katalog kaynağıdır. Vaat edilen herhangi
bir kullanıcı yeteneği dört ürün alanından çıkarılırsa TypeScript derleme zamanı
koruması başarısız olur. Backend dashboard özeti çalışma zamanı kanıtıdır; ürünün
tamamına ilişkin vaadi tanımlamaz.

## AI sınırı

Nazar, AI'ya bağımlı değil AI destekli olacak şekilde tasarlanır. Planlanan karar
zinciri; deterministik imza ve kuralları, statik özellikleri, davranış sinyallerini,
isteğe bağlı itibarı ve ölçülmüş makine öğrenmesi çıktısını birleştirir. Model, kanıtını
ve güven düzeyini açıklamalı; tek başına dosya silmemelidir. İlk müdahale politikası,
kanıt belirsiz olduğunda inceleme veya geri alınabilir karantinayı tercih etmelidir.

Bu nedenle arayüz zekâ alanını M7 · Planlandı olarak işaretler. Planlanan öğeler gridir;
çalışan bir AI koruma motoru izlenimi veremez.

## Masaüstü yerleşim sözleşmesi

- Uygulama kabuğu görünüm alanını sahiplenir; desteklenen masaüstü boyutunda belge
  gövdesi kaymaz.
- Varsayılan Tauri penceresi 1180x760, desteklenen minimum boyut 980x680 değeridir.
- Yoğun yükseklik düzeni, belge kaydırmasını açmadan önce boşlukları ve kart ölçülerini
  küçültür. Yükseklik geri dönüşü ancak desteklenen masaüstü sınırının altında başlar.
- Uzun tarama sonuçları, teknik tanılar, yol haritası modülleri ve büyük yetenek
  koleksiyonları yalnızca sınırlandırılmış kendi panellerinde kayabilir.
- Tamamlanmış taramalarda tespitler ve taranamayan öğeler ilk sekiz kayıtla başlar;
  listeler birbirinden bağımsız ve kontrollü büyüyen dilimler açar. Tek adım en fazla 512
  kayıt ekler. Her liste görünür/toplam/kalan sayısını canlı bildirir; açma düğmesini
  görünür tutar ve son düğme kaldırıldığında klavye odağını görünür tamamlanma durumuna
  aktarır.
- Yan menü sabit kalır ve çalışmayan uzun kontrol listesi yerine bütün ürün alanlarını
  gösterir.
- Dar tarayıcı önizlemeleri açılır-kapanır yan menü ve tek sütun düzenine geçer.

## Sürüm ve build kimliği

Her build; semantik uygulama sürümünü, deterministik build kimliğini, sürüm kanalını,
build profilini ve platformu gösterir. Build kimliği; açık bir yayın override değeri,
Git commit kimliği veya kaynak kontrol bilgisi yoksa dürüst local geri dönüşüdür.
Cargo, npm ve Tauri sürüm değerleri CI içinde aynı olmak zorundadır. Tekrarlanabilirliği
azalttığı için tarih-saat, build kimliği olarak kullanılmaz.

## Erişilebilirlik ve güvenlik

Klavye odak hareketi, görünür odak stilleri, ARIA current/pressed/live anlamları,
azaltılmış hareket, zorunlu renk işaretleri, yalnız yerel varlıklar ve sıkı Tauri içerik
güvenlik politikası korunmalıdır. Planlı satırlar, çalışmayan bir anahtar göstermek yerine
kanıta veya yol haritası ayrıntısına gider.

Tarama düğmesinin görünür durumu yalnızca kullanıcı yönlendirmesidir; güven sınırı native
komuttadır. Native komut, seçici açılmadan önce ve seçimden sonra kilit altında etkin
paket ile Agent kimliğini karşılaştırır; doğrulanan Agent neslini gönderime sabitler ve
tamamlanan raporun aynı veritabanı ve içerik motoru kimliğini taşımasını zorunlu kılar.
Geliştirme build'lerinde içerik motoru hazırsa kurulu veritabanı olmadan da tarama yapılır;
o zaman Agent'ın da veritabanı bildirmemesi gerekir.

## Doğrulama

Mevcut kapı; sıkı TypeScript/Vite üretim derlemesini, arayüz ve marka sözleşmesi
denetimlerini, sonuç sayfalamasının saf sınır testini ve varsayılan pencere boyutunda bağımsız Tauri smoke testini kapsar. Gelecek
frontend test aşaması; mock IPC birim
testlerini, role dayalı klavye testlerini ve 1180x760 ile 980x680 boyutlarında ekran
görüntüsü/taşma kontrollerini eklemelidir. Sonuç başlığı testi (`npm run
test:scan-headline`) şimdilik yerelde çalıştırılır; CI'da henüz yoktur.
