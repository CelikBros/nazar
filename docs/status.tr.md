# Nazar güncel geliştirme durumu

[English](status.en.md)

Son güncelleme: 31 Aralık 2026

## Yön kararı

Projenin yönü 30 Aralık 2026'da kararlaştırıldı; amaç, aşamalar ve riskler
[yol haritasındadır](roadmap.tr.md). Ürünün dışında yapılan ClamAV deneyi (1. aşama) aynı gün
tamamlandı ve proje sahibi devam kararı verdi. Motorun bağlanması (2. aşama) da aynı gün
tamamlanıp ana dala birleştirildi. İmza güncellemeleri (3. aşama) 31 Aralık'ta
tamamlandı. İkisinin ekledikleri aşağıda listelenmiştir. ClamAV ile ilgili her
şey yalnız geliştirme içindir: hiçbir parçası kullanıcılara dağıtılmaz ve koruma değildir.

## Tamamlanan temel

- M0 mimari, tehdit modeli, yol haritası ve üçüncü taraf veri politikası.
- Rust workspace ve `core`, `protocol`, `agent`, `threat-db` crate sınırları.
- 64 KiB sınırlı, oturum anahtarlı ve işlem süreleri sınırlanmış sürümlü yerel IPC v8. Süre
  veya dosya sınırına ulaşan tarama, eksik olduğunu söyleyen bir rapor döndürür.
- Agent sağlık, dosya/dizin tarama ve etkin taramayı iptal komutları.
- Akış halinde SHA-256; dosya boyutu, dosya sayısı, dizin derinliği, monotonik toplam
  süre ve reparse point/symlink kontrolleri.
- Kesin SHA-256 eşleşmesi yapan bellek içi tehdit indeksi.
- Kanonik veri gösterimi, kaynak kökeni, Ed25519 `verify_strict` kontrolü ve kesin paket
  baytları üzerinde SHA-256 kimliği sağlayan imzalı paket okuyucusu.
- Katı kaynak/lisans ve normalize-gösterge sözleşmeleri, deterministik yayın hazırlığı ve
  özel anahtar kabul etmeyen harici imzalama arayüzü bulunan ağ erişimsiz
  `nazar-db-builder` sınırı. Bu bir build altyapısıdır; production feed veya imzalama
  servisi değildir. Ayrıntılar için
  [tehdit verisi üretim hattına](threat-data-pipeline.tr.md) bakın.
- Kesin artifact kökenini koruyan ve yalnızca inceleme-gerekli adaylar üreten, sınırlı ve
  ağ erişimsiz ClamAV `.hsb` SHA-256 içe aktarıcısı. Eski hash'ler, wildcard kayıtları,
  desen imzaları, bytecode ve CVD/CLD açma bu adapter'ın dışındadır; örnek ClamAV kaynağı
  açık haklar onaylanana kadar devre dışı kalır.
- Kaynak, lisans, adapter, stream, nesne, uzunluk ve digest bağlarını kesin olarak
  denetleyen; ağsız, çevrimdışı-root imzalı collector registry'si ve edinme-zarfı
  doğrulama sözleşmesi. Collector kimlik doğrulaması veriyi zararlı veya yayın-onaylı
  yapmaz; ayrıntılar için
  [edinme güven sözleşmesine](acquisition-trust.tr.md) bakın.
- Sabit binary kaynak/lisans-policy imza codec'i, depodaki golden vector, sınırlı
  O(n log n) lisans-zinciri doğrulaması, katı `hmac-sha256` upstream-kayıt surrogate'leri
  ve canlı aday, mevcut-kabul lookup ile operatör-zamanlı tarihsel audit'i ayıran
  fail-closed kalıcılık talimatları.
- Replay, fork, sıra atlama, bozuk önceki özet, doğrulanmamış nesne, çelişkili
  idempotency anahtarı, yol biçimli nesne tutamağı ve runtime değişikliğini reddeden;
  yalnızca metadata tutan PostgreSQL edinme-defteri migration'ı ve entegrasyon testi.
- Defter head'i yeniden özetlenmeden önce üç nesne-replica taahhüdü immutable
  snapshot'lardan tekrar kurulur; PostgreSQL 18 entegrasyon testleri owner düzeyinde
  trigger-bypass kurcalamasını da kapsar. Sabitlenmiş CI servisi bu sözleşmeyi her
  değişiklikte çalıştıracak biçimde yapılandırılmıştır.
- Builder çıktısı Windows'ta atomik ve no-replace yayımlanır; iki saldırgan eşzamanlı
  publisher yarış testi de bunu doğrular.
- Bozulmamış etkin store yayın sırasına göre artmayan paketlerin reddedilmesi.
- Doğrulanmış paket için staging, ikinci doğrulama, etkinleştirme, yarım işlem toparlama
  ve store düzeyinde son-bilinen-iyi rollback primitive'i. Agent yeniden başlatma hatası
  henüz uçtan uca otomatik rollback transaction'ı değildir.
- Windows named pipe için korumalı sahip DACL'i, eş süreç PID sorgusu ve kullanıcı SID eşleştirmesi.
- Ayrı `nazar-ipc-client` crate'i ve Tauri tarafında beklenen Agent PID doğrulaması.
- Tauri sidecar hazırlama akışı; geliştirme ve paketleme öncesinde Agent binary'si hedef triple adına kopyalanır.
- Masaüstü arayüzünde Agent durum okuma ile native dosya ve klasör seçimi.
- Masaüstünün yönettiği kuyrukta, çalışıyor, tamamlandı, iptal edildi, zaman aşımına
  uğradı ve hata tarama durumları; durum sorgulama ile kullanıcı tarafından istenen
  Agent iptal akışı.
- Görülen dosya, taranan dosya ve taranan bayt için hız sınırlandırılmış canlı sayaçlar; bilinmeyen dizin toplamı için yanıltıcı yüzde gösterilmez.
- Masaüstü arayüzünden imzalı `.etdb` paketi seçme, doğrulama, yerel store'a aktive etme ve Agent'ı aktif veritabanıyla yeniden başlatma akışı.
- IPC protokolü v8 Agent sağlık yanıtı; sürüm ve imza sayısına ek olarak etkin paketin
  `releaseSequence` değerini ve kesin paket SHA-256 kimliğini bildirir. Tamamlanan her
  tarama raporu aynı değişmez Agent-oturumu veritabanı özetini taşır; böylece sonuç
  kökeni tarama öncesinde frontend tarafından alınmış bir durum kopyasına dayanmaz.
- Agent başlatılmadan önce ayrılan 15 dakikalık semantik tarama bütçesi, 3 saniyelik
  kontrol-işlemi sınırı, 10 saniyelik yanıt-boşta sınırı, raporun hâlâ gelebileceği
  25 saniye ve 5 saniyelik tarama taşıma payı. Agent'a yalnız kalan semantik bütçe verilir.
- Deadline güvenli IPC taşıması: Unix nonblocking G/Ç; Windows overlapped `ReadFile`/
  `WriteFile`, `GetOverlappedResultEx` ve tam işlemi hedefleyen `CancelIoEx` kullanır.
  Parçalı frame'ler ile yazma offset'leri korunur ve başarılı yollar süreyi yeniden denetler.
- Gönderen-zaman-damgalı masaüstü watchdog'u rezervasyon kökenli 900 saniyelik sınırı ve
  raporun 25 saniyesini, sınırlı 5 saniyelik taşıma kapanışını ve boşta sınırını uygular. Duvar saati
  sona ermeden önce kuyruktaki olaylar işlenir. Çözümlenmemiş iptal IPC'si yeni işi
  engeller; belirsiz her tarama taşıma sonucu yalnız kesin Agent PID'sini ve süreç neslini
  durdurur, kill başarısızlığı ise başarı bildirmeden replacement'ı engeller.
- Paket etkinleştirmeyi ve kesin hash tespitini uçtan uca doğrulayan zararsız, imzalı geliştirme örneği.
- İmzalı örneği ve eş metni gömen; yine de gerçek veritabanı doğrulama, Agent yeniden
  başlatma, IPC ve tarama yolunu kullanan, yalnız geliştirmeye açık tek tık zararsız tarama.
- Geliştirme derlemeleri genel dosya/klasör tarama komutlarını native Tauri sınırında yalnız
  içerik motoru hazırken kabul eder; öteki kanalların derlemeleri Agent'a motor ayarı vermez.
  Yönetilen zararsız örnek önbelleği, ilgisiz girdilere dokunmadan
  kesin adlı sekiz dosyayla sınırlıdır.
- Kanal bazında ayrılmış veritabanı güven store'ları. Geliştirme yalnız sabitlenmiş kesin
  zararsız paketi kabul eder; preview ve stable build'ler build zamanında dışarıdan
  sağlanan, geliştirme anahtarından farklı bir public key gerektirir.
- Sabit development paket kimliği hem masaüstü durum yüklemesinde hem Agent tarafından
  yeniden denetlenir; `active.etdb` dosyasını public demo anahtarıyla imzalanmış başka
  bir paketle değiştirmek fail-closed sonuçlanır.
- Atomik veritabanı-güncelleme → tarama geçişi ile zararsız demo sonucuna kalıcı olarak
  bağlanan köken bilgisi. Masaüstü sonucu build tarafından seçilen güven modunu ekler;
  tamamlanan Agent raporu veritabanı sürümünü, imza sayısını, yayın sırasını ve kesin
  paket SHA-256 kimliğini yetkili olarak sağlar.
- Yalnız development için yalıtılmış runtime veri kökü kullanan; iki gerçek zararsız
  tarama, veritabanı/Agent kimliği, sabit kabuk overflow'u ve temiz masaüstü/Agent
  kapanışını doğrulayan paketli Windows GUI smoke betiği.
- Ana Sayfa ve Tarama çalışma alanları sabit; mevcut duruma göre tek ana eylem sunan,
  Güvenlik, Ağ ve Gizlilik, Nazar Zekâsı, Etkinlik Merkezi ve Yol Haritası katalog
  sayfalarına sahip yumuşak masaüstü komuta merkezi.
- M0–M7 güvenlik kapıları ile tehdit veritabanı, algılama derinliği, gerçek zamanlı koruma, karantina, firewall, VPN, etkinlik kapsamı ve Nazar Zekâsı'nı görünür tutan; planlanan hiçbir modülü etkin koruma gibi sunmayan sürümlü ürün kataloğu.
- Kullanıcıya dönük bütün yetenekleri dört görünür ürün alanından birine bağlayan derleme
  zamanı tamlık koruması; vaat edilen bir yeteneğin arayüzden çıkarılması TypeScript
  derlemesini başarısız yapar.
- Desteklenen en küçük 980x680 görünümde Ana Sayfa, Tarama, ürün alanı katalogları ve
  Yol Haritası için sayfa düzeyinde kaydırma yoktur; uzun sonuçlar kendi panelinde
  kaydırılır.
- Yerel düzeni, erişilebilirliği, özgünlük sınırını ve M7 AI planlarının etkin koruma
  gibi gösterilemeyeceğini tanımlayan iki dilli
  [masaüstü arayüz sözleşmesi](interface-design.tr.md).
- Etkin uç nokta korumasının bulunmadığını belirten ve çalışan Agent sürecini gerçek
  ürün korumasından ayıran kalıcı geliştirme önizlemesi açıklaması.
- Semantik sürümü, deterministik Git/local build kimliğini, sürüm kanalını, build
  profilini ve platformu gösteren çalışma zamanı köken bilgisi; CI ayrıca Cargo, npm ve
  Tauri sürümlerinin ayrışmasını engeller.
- Kullanıcı arayüzü mevcut yöntemi açıkça kesin SHA-256 bilinen-hash eşleştirmesi olarak tanımlar; eşleşme bulunmaması dosyanın güvenli olduğu iddiasına dönüştürülmez.
- Tarama sorunları ve hataları için kararlı, yerelleştirilmiş özet etiketleri; etkilenen yollar sonuçlarda kalırken ham hata kodları ve alt katman mesajları yalnızca Teknik ayrıntılar altında gösterilir. Eksik, iptal edilmiş veya sınır nedeniyle kesilmiş taramalar yeşil başarı durumu olarak gösterilmez.
- Durum denetimi, eksik veritabanı kurulumu, isteğe bağlı tarama hazırlığı, bozulmuş durum ve kullanılamayan Agent'ı ayıran dürüst kullanıcı hazırlık modeli; çalışan Agent etkin yerel paketle aynı sıfırdan büyük veritabanı sürümünü, imza sayısını, `releaseSequence` değerini ve kesin paket SHA-256 kimliğini bildirmeden tarama eylemleri açılmaz.
- Native dosya/klasör tarama komutları bu hazırlık kuralını frontend'den bağımsız olarak
  uygular. Eksik kimlik native seçici açılmadan reddedilir; seçimden sonra veritabanı
  değişikliği kilidi altında tekrar doğrulanan Agent nesli tarama rezervasyonuna ve IPC
  gönderimine sabitlenir. Tamamlanan rapor aynı sürüm, yayın sırası, paket SHA-256 değeri
  ve imza sayısını taşımazsa sonuç reddedilir ve yalnızca bağlı Agent nesli durdurulur.
- Tamamlanmış taramalardaki tespit ve taranamayan-öğe listeleri ilk sekiz kaydı
  gösterir; iki liste birbirinden bağımsız ve kontrollü büyüyen dilimler açar, kalan kayıt
  sayısını canlı bildirir ve son düğme kaybolduğunda klavye odağını tamamlanma durumuna
  taşır. 4.096 kayıtlık rapor sınırına 13 açma adımında ulaşılır ve tek adım 512 kayıtla
  sınırlıdır.
- Satır içi stil izni kaldırılmış; nesne, çerçeve, form ve base URI kısıtları eklenmiş sıkılaştırılmış masaüstü içerik güvenlik politikası.
- Tauri uygulaması kapanırken açık ve idempotent Agent yan süreç sonlandırması.
- Gömülü production arayüzünü kullanan, Vite'tan bağımsız standalone masaüstü derleme komutu.
- Biçim, sidecar hazırlama, Rust testleri, Clippy ve arayüz derlemesi için Windows, Linux ve macOS sürekli entegrasyon işleri.

### 2. aşamanın ekledikleri (yalnız geliştirme)

Ayrıntılar ve sınırlar [tarama motorunun bağlanması](engine-integration.tr.md) belgesindedir.

- ClamAV 1.5.5 bağdaştırıcısı içeren motor sınırı (`nazar-engine`): tarama başına sınırlandırılmış
  tek bir tarayıcı süreci, sabitlenmiş listeyle denetlenen program dosyaları ve ancak kanıtlanınca
  tam sayılan çalışma. Dosya listesi yalnız Windows x64 için vardır; bu yüzden ClamAV bugün yalnız
  orada kullanılabilir.
- Kapsayıcı dosyaları tanıyan ve ZIP arşivlerinin yapısını onları açmadan denetleyen kapsam
  denetleyicisi (`nazar-coverage`). Şifreli ve ZIP64 girdileri, desteklenmeyen sıkıştırmayı,
  yarım kalmış arşivleri, girdiler arasına gizlenmiş veriyi ve başka türden dosyaların içindeki
  arşivleri de bildirir. Düzgün yapılı bir arşivdeki bozuk sıkıştırılmış veriyi fark etmez.
- Tam olmayan bir incelemenin tam görünebildiği açıklar kapatıldı: Windows'un değiştireceği adlar,
  NTFS veri akışları, zamanı geri alınarak değiştirilen dosyalar, boş olan veya çalışma sırasında
  değişen imza dosyaları ve bir dosya için saklanandan fazla bulgu. Listelenemeyen bir alt klasör
  artık taramayı bitirmez, eksik sayılır. Agent, zorla kapatılan bir Agent'ın bıraktığı çalışma
  dizinlerini de siler.
- Kapsamı, bulguyu ve eylemi ayrı tutan IPC raporu: beş kapsam sınıfı, yalnız Agent'ın
  hesapladığı genel düzey ve her zaman boş olan eylem listesi.
- Kesin hash motorunu, kapsam denetleyicisini ve isteğe bağlı içerik motorunu birlikte yöneten
  Agent; tarama sırasında değişen dosyaları da yakalar. Motor yapılandırılmamışsa genel kapsam en
  iyi durumda `unverified` olur ve hiçbir dosya `examined` sayılmaz.
- Masaüstünün sonuç ekranı kapsamı, bulguyu ve eylemi ayrı ayrı gösterir; tam incelenemeyen dosyaları
  adıyla bildirir.

### 3. aşamanın ekledikleri (yalnız geliştirme)

- Güncelleyicisi olan bir imza deposu: resmî imzaları `freshclam` getirir, tarayıcı bir kopya üzerinde
  doğrular ve imzalar tek adımda yerine konur; öncekiler saklanır.
- Agent depoyla tarar, istek üzerine onu günceller, durumu ve sonucu IPC v8 ile bildirir ve motor imzaları
  yükleyemezse geri döner. Güncelleme taramayı hiç bekletmez.
- Onayı ve zamanlamayı masaüstü tutar. Ekranları Türkçe ve İngilizce olarak onayı sorar, imzaların
  tarihini, yaşını ve durumunu gösterir; güncellemeyi başlatır, iptal eder ve kapatır.
- Ana sayfa yedi günden eski imzalar için uyarır; tarama sonucu, kullandığı imzaların tarihini yazar. Eski
  imzalar taramayı hiç engellemez.
- Bilerek bozulan ve yine de çalışanlar: güncellemenin her adımında zorla kapatılan Agent; bağlantıyı
  kesen, susan, reddeden, başka yere yönlendiren veya hiç bitirmeyen sunucular; elle değiştirilen imza
  dosyaları; yanlış saat; aynı depoda iki Agent ve art arda yirmi güncelleme. Agent, tarayıcısı ve
  güncelleyicisi, zorla kapatılan masaüstüyle birlikte sona erer.
- Testler aynı makinedeki bir sunucuyu kullanır; ekranlar yerine konmuş yanıtlarla denetlendi.
- 31 Aralık 2026'da Windows'ta resmî sunucudan ilk güncelleme pencereden başlatıldı: onay, indirme,
  tarayıcıyla doğrulama ve geçiş yaklaşık yarım dakika sürdü; zararsız örnek ardından bu imzalarla
  tarandı. Resmî sunucudan yalnız değişen bölümün indirilmesi henüz denenmedi.

### 4. aşamanın ekledikleri (yalnız geliştirme ve deneme kurulumu)

- Kapsamı sayılarla söyleyen sonuç ekranı. Bakılamayan dosyaları nedeni ve yapılabilecek şeyle birlikte
  yazar. Eşleşen bir dosya için onu açmayı veya çalıştırmayı gerektiren öneri verilmez.
- Tarama geçmişi: her tarama için başlangıcını, sonunu, seçilen yolu ve raporu tutan bir dosya. Yarıda
  kesilen ve okunamayan kayıtlar öyle gösterilir. Kayıtlar bu bilgisayarda, kullanıcının yerel uygulama
  verilerinde durur; şifrelenmez, bu yüzden aynı kullanıcının başka programları onları okuyabilir.
- Geçmiş baştan açıktır; tek tek veya bütünüyle silinebilir ve kapatılabilir. En çok 500 tarama tutulur. 90
  günden eski kayıtlar Nazar açılınca veya bir taramadan sonra silinir. Saatin yanlış olabileceği
  düşünülerek silme bir gün arayla iki bakış ister; Nazar uzun süre açılmazsa bir kayıt daha uzun kalabilir.
- Metin dosyası olarak rapor. Dosya adları ve yollar kullanıcı eklemedikçe yazılmaz; önizleme, kaydedilecek
  metnin kendisidir. Nazar raporu hiçbir yere göndermez.
- Windows için yayımlanmayan, imzasız [deneme kurulumu](engine-integration.tr.md#windows-deneme-kurulumu).
- **Bilinen eksikler:** Tarama 15 dakikada veya 100.000 dosyada biter; bu yüzden büyük bir klasörün yalnız bir
  bölümü incelenir ve tarama sonra sürdürülemez. Bulut programının tarama sırasında bilgisayardan kaldırdığı dosyalar
  yine de indirilebilir; kendini sıradan disk gibi gösteren bulut sürücüsü tanınmaz
  ([ayrıntılar](engine-integration.tr.md#yalnız-bulutta-duran-dosyalar)). Pencereyi çizen Microsoft WebView2, Nazar istemeden kendi bağlantılarını açar.

### 4a aşamasının ekledikleri (yalnız geliştirme)

- Windows'ta [hızlı tarama](engine-integration.tr.md#hızlı-tarama): İndirilenler, sistemle birlikte başlayanlar,
  Masaüstü, kişinin geçici dosyaları ve çalışan programların dosyaları; en çok on dakika. Sonuç her yer için kaç
  dosyanın incelendiğini, dışarıda bırakıldığını veya sıra gelmediğini söyler. En iyi durumda hızlı taramada eşleşme
  bulunmadığını söyler; bilgisayarın temiz olduğunu hiç söylemez.
- USB bellekler ve hafıza kartları tarama sayfasında adıyla sunulur. Harici diskler bunların arasında yer almaz;
  onlar "Klasör seç" ile taranır.
- Yalnız bulutta duran dosyalara dokunulmaz; ayrı sayılır ve sonuçta sayı olarak yazılır. Bir ağ sürücüsü veya
  bulut programının sürücüsü taranmadan önce masaüstü sorar, çünkü dosyalar indirilebilir.
- Süre veya dosya sınırına ulaşan tarama, o ana kadar yapılan her şeyi gösterir ve kaç dosyanın eksik kaldığını
  söyler. Bulgular korunur. İçerik motoru parçalar hâlinde çalışır; durdurma en çok bir parçanın incelemesini kaybettirir.
- Tarama geçmişi bu notları da saklar ve hangi taramanın hızlı tarama olduğunu söyler. Daha önce yazılmış kayıtlar
  okunmayı sürdürür.
- **Hızlı taramanın bilinen eksikleri:** Hizmetlere, zamanlanmış görevlere, belleğe, yüklenmiş kitaplıklara ve
  tarayıcı eklentilerine bakmaz; resim, film ve düz metin gibi başka türden dosyalara da bakmaz. Daha yüksek yetkiyle
  çalışan programların dosyalarını göremez, yalnız sayar. Çözülemeyen bir başlangıç kaydı sonucu eksik
  yapar; bazı bilgisayarlarda bu her seferinde olur. Boş olan veya var olmayan bir dosyayı gösteren kayıt yalnız sayılır. Büyük bir İndirilenler klasörü süresinde bitmez;
  en yeni dosyalar önce gelir. Süre payları ve boyut sınırı tek bilgisayardaki ölçümlere dayanır. Gerçek bir
  bilgisayarda bir kez çalıştırıldı; sürenin bölünmesi ondan sonra düzeltildi ve orada yeniden denenmedi. Bellek listesi
  gerçek bir bellekle denenmedi. Linux ve macOS'ta ikisi de yoktur.

## Doğrulanan davranış

Windows yerel Agent süreci gerçek IPC üzerinden sağlık yanıtı vermiş ve depo
`README.md` dosyasını gerçekten taramıştır. Boş bir veritabanı tehdit tanıyamadığı
için bu sonuç yalnız hash ve taşıma zincirini kanıtlar; dosyanın güvenli olduğu iddia
edilmez. Paketli Windows GUI smoke testi kesin sabitlenmiş zararsız fixture'ı
etkinleştirir, ayrı üretilmiş iki kopyayı gerçek veritabanı, Agent, IPC ve arayüz
zincirinden tarar ve iki seferde de beklenen kesin-hash demo tespitini alır. Ayrıca sabit
kabuğun taşmadığını, etkin veritabanı, Agent sağlık yanıtı ve tamamlanan tarama
sonucunun aynı paket kimliğini bildirdiğini, masaüstünün 0 koduyla kapandığını ve
Agent'ın sonlandığını doğrular. Bu, zararsız fixture'ın taşıma ve kimlik zincirini
kanıtlar; gerçek malware kapsamını veya uç nokta korumasını kanıtlamaz.

Temmuz 2026'daki tam doğrulama koşusu geçmiştir: Rust ve Tauri testleri, uyarıları hata sayan
workspace Clippy, production arayüz build'i, arayüz sözleşmesi, paketli GUI smoke testi,
PostgreSQL 18.4 migration/entegrasyon paketi, zararsız edinim CLI fixture'ı ve `npm audit`
(bildirilen sıfır güvenlik açığı). O gün yazılan test sayıları artık güncel değildir; çünkü 2. ve
3. aşamalar yeni testler eklemiştir.

30 Aralık 2026'da yeni crate'lerin ve Agent'ın testleri Windows'ta GNU araç zinciriyle, sürekli
entegrasyonda ise Linux ve macOS üzerinde geçti. Gerçek ClamAV ile yapılan testler yalnız motorun
bulunduğu yerde çalışır: bir Windows geliştirme makinesinde geçtiler, sürekli entegrasyonda
çalışmazlar. Kendi zararsız imzalarımızı ve dosyalarımızı kullanırlar; zararlı yazılım tespitini
değil, eksiklerin ve arızaların bildirildiğini kanıtlarlar. Yukarıda anlatılan paketli GUI smoke
testi 31 Aralık 2026'da aynı makinede IPC v7 ile, içerik motoru olmadan geçti.

Yerel Windows GNU Tauri test executable'ı üretilmiş Common Controls
v6 kaynağının açıkça bağlanmasını gerektirir; bu yalnız test koşusuna uygulanmış ve
sonrasında ürün build scriptinden kaldırılmıştır.

## Devam eden iş

- Karantinaya kadar 4–8. aşamalar başlamadı; sıraları ve tamamlanma
  kapıları [yol haritasındadır](roadmap.tr.md).
- Uçtan uca taşınan paket digest kimliğini koruyan, ayrıcalıklı servise ait kalıcı yayın
  durumu; kullanıcıya ait mevcut preview store tam bir anti-rollback güven sınırı
  değildir. Production hedefi
  [güncelleme güven tasarımında](threat-database-update-trust.tr.md) belgelenmiştir.
- Gelecekteki ayrıcalıklı servis için kurulumla yönetilen izinli kullanıcı SID politikası.
- Devam eden dizin taramalarının sonuçlarını, taramanın tamamlanmasını beklemeden
  arayüze akıtmak. Tamamlanmış raporların kontrollü açılması artık hazırdır.
- Tarayıcı içinde daha ince toparlanma için işletim sistemine özgü iptal edilebilir dosya
  G/Ç'si. Mevcut süreç-yalıtımlı watchdog, blocking dosya sistemi çağrısı dönmezse bağlı
  Agent'ı durdurur.
- Yerel Windows GNU Common Controls test kaynağı bağlantısı için depoya alınacak kolaylık
  komutunun eklenmesi; alttaki Tauri testleri bu açık, yalnız-test bağlantısıyla Temmuz
  2026'da geçmiştir.
- Preview/stable tehdit veritabanı imzalama anahtarı release yönetimi. Yeniden
  üretilebilir geliştirme kökü yalnız sabitlenmiş zararsız paket ve yalıtılmış demo
  store'u ile sınırlandırılmıştır.
- Özel toplayıcılar, yönetilen raw/verified saklama, onaylı gerçek-kaynak hak kararları,
  production runtime rolleri ve RLS, çevrimdışı/HSM imzalayıcı, dışarıda imzalanmış
  ledger checkpoint'leri ve TUF destekli yayınlama. Depodaki doğrulayıcı ile SQL bu
  izole kurulumun sözleşmeleridir; çalışan bir feed servisi değildir.

## Henüz koruma sağlamayan alanlar

Gerçek zamanlı koruma, otomatik karantina, firewall, VPN, bulut itibarı ve davranış
motoru henüz uygulanmamıştır.
