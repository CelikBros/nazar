# Nazar tehdit modeli

[English](threat-model.en.md)

## Korunan varlıklar

- Kullanıcı dosyaları, kimliği ve ağ trafiği.
- Tarama kararlarının bütünlüğü.
- Agent ve tehdit veritabanı güncellemelerinin bütünlüğü.
- İmzalama anahtarları ve üçüncü taraf veri kaynağı kimlik bilgileri.
- Karantina kayıtları ve yerel güvenlik olayları.

## Güvenilmeyen girdiler

- Taranan her dosya, klasör, arşiv ve dosya adı.
- Frontend tarafından gönderilen her IPC mesajı.
- Ağdan indirilen her veri paketi ve metadata alanı.
- Üçüncü taraf kuralları, hash'ler, sınıflandırmalar ve dosya türü etiketleri.
- İşletim sisteminden gelen dosya ve ağ olayları.
- Hızlı taramanın okuduğu her başlangıç kaydı, her kısayol ve her program yolu.
- Harici tarama motorunun ve imza güncelleyicisinin her çıktı satırı ve çıkış kodu.
- Güncelleyicinin indirdiği her imza dosyası, tarayıcı onu doğrulayana kadar.

## Başlıca tehditler ve kontroller

| Tehdit | Zorunlu kontrol |
| --- | --- |
| Zararlı dosyanın ayrıştırıcıyı çökertmesi | Sınırlı okuma, taşma kontrolleri, fuzz testleri ve işlem izolasyonu |
| Frontend'in Agent yetkisini kötüye kullanması | İzin listeli komutlar, şema doğrulama, kimlik kontrolü ve en az yetki |
| Yerel başka kullanıcının IPC'ye bağlanması | Kullanıcıya özel kanal ACL'i ve oturum doğrulama |
| Sahte tehdit veritabanı güncellemesi | Sabitlenmiş kök açık anahtar, paket imzası ve servise ait geri alma durumu |
| Veritabanının eski sürüme döndürülmesi | Servise ait yüksek-su-işareti ile digest'e bağlı etkin ve fallback paket kimlikleri |
| Üçüncü taraf verisinin zehirlenmesi | Kaynak kökeni, karantina alanı, çoklu kaynak doğrulama ve geri çekme listesi |
| Yanlış pozitif nedeniyle veri kaybı | İlk aşamada yalnızca raporlama; geri alınabilir karantina olmadan silme yok |
| GUI tedarik zinciri saldırısı | Kilitli bağımlılıklar, denetim, uzak içerik yasağı ve dar Tauri capability |
| Kötü niyetli dosyanın harici motoru ele geçirmesi veya çökertmesi | Tarama başına ayrı süreç; Windows'ta düşürülmüş yetki ve iş nesnesi (job object); başarısız çalışma eksik olarak bildirilir |
| Harici motorun her şeyi incelemeden "OK" demesi | Çalışmanın tam olduğunun kanıtlanması, Nazar'ın kendi kapsam denetimi, kapsam ile bulgunun ayrı bildirilmesi |
| Motor dosyalarının değiştirilmesi veya aralarına dosya eklenmesi | Her taramadan önce sabitlenmiş SHA-256 listesi ve sürüm denetimi; listede olmayan kitaplık ve sertifikalar reddedilir |
| İmza dosyalarının boşaltılması veya motor yüklerken değiştirilmesi | Motor en az bir imza yüklediğini bildirmelidir; Windows'ta dosyalar çalışma boyunca açık tutulur; iki dizin çalışmadan önce ve sonra karşılaştırılır |
| İçeriğin ne Nazar'ın ne de motorun baktığı bir yere gizlenmesi | Windows'un değiştireceği adlar, NTFS veri akışları, ZIP girdileri arasındaki veri ve başka dosyaların içindeki arşivler eksik olarak bildirilir |
| Dosyanın tarama sırasında değiştirilip boyut ve zamanının geri alınması | Motor çalışmasından sonra durum değişikliği zamanının (change time) ve dosya kimliğinin karşılaştırılması |
| Kötü niyetli dosya adının motorun sonuç satırını taklit etmesi | Arşiv içindeki adlar hiç istenmez; satır ancak listedeki tek bir yolla tam eşleşirse geçerlidir; satır sonu içeren yollar motora verilmez; tanınmayan tek satır çalışmayı eksik yapar |
| Başlangıç kaydının veya kısayolun hızlı taramayı tuzağa götürmesi | Komutlar yalnız okunur; hiç çalıştırılmaz, hiçbir kabuğa verilmez; ağ ve bulut sürücüsündeki dosyalar ve yalnız bulutta duranlar açılmaz; anlaşılmayan kayıt sonucu eksik yapar |
| Başlangıç komutunun içinde parola bulunması | Rapor ve geçmiş kaydın adını yazar, komut satırını hiç yazmaz; günlük ikisini de yazmaz |
| Programın zararsız bir ad altında gizlenmesi | Hızlı tarama, başka adlı dosyaları dışarıda bırakmadan önce ilk baytlarına bakar |
| Kısmi taramanın tam sanılması | Hızlı tarama hiçbir zaman `unverified` düzeyinden iyi olmaz; rapor kapsamını taşır, masaüstü başka kapsamdaki raporu reddeder |
| İmza güncellemesinin bozuk, yarım veya kesilmiş olması | Kopya üzerinde çalışma, tarayıcının kendisiyle doğrulama ve tek adımda geçiş; önceki kuşak saklanır |
| Sunucunun eski veya eksik imza vermesi ya da güncelleyicinin yanlışlıkla başarı bildirmesi | Sürümlerin öncesiyle, sonrasıyla ve bugüne kadar etkin olmuş en yüksekle karşılaştırılması; yalnız beklenen dosyalar; tek başına çıkış kodu 0 kanıt değildir |
| Güncelleyicinin değiştirilmesi, ele geçirilmesi veya çalışmayı sürdürmesi | Sabitlenmiş dosyalar, ayrıcalıksız süreç, iş nesnesi, bellek ve süre sınırı; Windows'ta Agent ile birlikte biter |

## Harici tarama motoru

Geliştirme derlemelerinde Agent, ClamAV'ı harici motor olarak çalıştırabilir. Motor, Nazar'ın
denetiminde olmayan büyük bir kod tabanıyla kötü niyetli girdiyi ayrıştırır; bu yüzden
arızalanabilecek veya ele geçirilebilecek bir bileşen sayılır. Kontrollerin nasıl çalıştığı
[tarama motorunun bağlanması](engine-integration.tr.md) belgesinde anlatılır. Şu sınırlar
sürmektedir:

- Motor kullanıcının kendi hesabıyla çalışır. Windows'ta yetkisi, kullanıcının dosyalarını
  değiştiremeyecek biçimde düşürülür; ancak onları okuyabilir. Linux ve macOS'ta Agent ile aynı
  yetkiye sahiptir; bu sistemler için sabitlenmiş dosya listesi olmadığından ClamAV orada henüz
  kullanılamaz.
- İşletim sistemi motorun ağ erişimini kesmez. Ele geçirilmiş bir motor, okuyabildiklerini
  dışarı gönderebilir.
- Önizlemede motor dizinine kullanıcı yazabilir. Sabitlenmiş liste değiştirilen program
  dosyalarını yakalar; ancak aynı kullanıcıya ait olup Agent'ı, ayarlarını veya imza dizinini de
  değiştiren bir sürece karşı korumaz. Resmî imza veritabanlarını yüklerken ClamAV doğrular;
  başka imza dosyaları yalnız raporda belirtilir.
- Nazar'ın kapsam denetimi; düzgün yapılı bir arşivdeki bozuk sıkıştırılmış veriyi, iç içe
  arşivlerin içindeki eksikleri, arşivin açıklama ve ek alanlarındaki veriyi, `Zone.Identifier`
  akışının içeriğini ve başka bir dosyanın içinde başlığı değiştirilmiş arşivi fark etmez.
- Windows'ta bir program, yerinde değiştirdiği dosyanın durum değişikliği zamanını da geri
  alabilir; bu fark edilmez.
- macOS'ta motor, zorla kapatılan Agent'tan sonra çalışmayı sürdürür; Linux ve macOS'ta `": "` içeren
  bir dosya adı da sonuç satırını belirsiz yapabilir. İkisi de motor orada kullanılmadan önce
  çözülecektir.

## İmza güncelleyicisi

Geliştirme derlemelerinde Agent, imzaları indirmek için resmî `freshclam` programını başlatabilir. Nasıl
çalıştığı [tarama motorunun bağlanması](engine-integration.tr.md) belgesinde
anlatılır. Nazar'ın ağa gereksinim duyan ilk programıdır ve tarayıcıdan daha çok yetkisi vardır:

- Kişinin onayı olmadan hiçbir şey ağa bağlanmaz. Kararı web sayfası değil, masaüstünün kendi kodu verir;
  Agent da kişinin onayladığını söylemeyen bir isteği reddeder. Onay, kullanıcıya ait bir dosyadadır; aynı
  kullanıcının başka bir programı onu değiştirebilir veya güncelleyiciyi kendisi başlatabilir.
- Windows'ta kullanıcının hesabıyla, orta bütünlük düzeyinde ve kaldırılabilen ayrıcalıklar olmadan
  çalışır. Tarayıcının düşük düzeyinde HTTPS çalışmaz. Sistem nereye yazdığını sınırlamaz; bu yüzden ele
  geçirilmiş bir güncelleyici kullanıcının dosyalarını değiştirebilir. İndirdikleri, kullanılmadan önce
  düşük bütünlük düzeyindeki tarayıcı tarafından incelenir.
- Agent yönetici olarak çalışırsa güncelleyici yöneticiler grubu üyeliğini korur. Agent'ın böyle
  çalıştırılması amaçlanmamıştır.
- Windows deposundaki bütün kök sertifikalara güvenir; başka programların ekledikleri de buna dahildir.
  Böyle bir program bağlantıyı okuyabilir. Veritabanlarını taklit edemez; çünkü bunları yayımcıları imzalar.
- Cihazdan şunlar çıkar: bir DNS sorgusu, IP adresi, programın sürümü, işletim sistemi, mimari, hep aynı
  kalan rastgele bir kimlik ve eldeki imzaların tarihi (`If-Modified-Since`). Dosya adı, hash veya sonuç
  çıkmaz. Sunucu başka bir adrese yönlendirirse o adres de aynı şeyleri öğrenir.
- Bir pencerede geri alınan onay, başka bir pencerede süren güncellemeyi en çok bir dakika sonra durdurur.
- Depo kullanıcıya aittir. Sağlama değerleri ve en yüksek sürüm kaydı, aynı kullanıcıya ait olup bunları
  bilerek değiştiren bir sürece karşı korumaz. Sonraki bölümdeki sınırlar burada da geçerlidir.
- Eski bir sürümü sürekli en yeni diye gösteren bir sunucu, güncellemeleri fark edilmeden durdurabilir;
  bunu yalnız yapım tarihi gösterir.
- Linux ve macOS'ta Agent'ın yetkileriyle çalışırdı; macOS'ta zorla kapatılan Agent'tan sonra da sürerdi. Bu
  sistemler için sabitlenmiş dosya listesi olmadığından orada henüz kullanılamaz.

## Geri alma korumasının sınırı

Mevcut build'ler kullanıcıya ait veritabanı durumunu ayrı `demo`, `preview` ve
`stable` store'larında tutar. Development yalnız hem yerleşik demo public key'iyle hem
de sabitlenmiş kesin paket digest'iyle eşleşen zararsız demo paketini kabul eder.
Preview ve stable build'ler demo anahtarı olmayan, dışarıdan sağlanıp build'e seçilen
bir public key gerektirir. Uygulama preview ile stable'ın farklı anahtarlar kullanmasını
garanti etmez; bu, harici release politikasının kararıdır.

Önizleme, seçilmiş kanal store'u bozulmadan kaldığı sürece `releaseSequence` değeri
imzalı etkin paketi aşmayan bir adayı reddeder. Bu koruma; aynı kullanıcı yetkisiyle
çalışan bir sürecin etkin paketi veya yayın durumu dosyalarını silmesine ya da
değiştirmesine, administrator/root saldırganına veya tüm disk, yedek ya da sanal makine
snapshot'ının geri alınmasına karşı koruma sağlamaz.

Production tasarımı, ayrıcalıklı servisin kalıcı yüksek-su-işaretine sahip olmasını ve
bunu izin verilen etkin ve fallback paketlerinin kesin digest'lerine bağlamasını
gerektirir. Eksik, bozuk veya tutarsız durum fail-closed davranmalı ve korumanın
kullanılamadığını bildirmelidir; Agent rastgele paket dosyalarından yeniden güven
oluşturmamalı veya boş veritabanıyla sessizce başlamamalıdır.

## Gizlilik varsayımı

Yerel tarama varsayılandır. Dosya içeriği veya hash'i, kullanıcının açıkça
etkinleştirdiği ve belgelenmiş bir bulut özelliği olmadan cihazdan ayrılmaz.

## Kapsam dışı iddialar

İlk dikey dilim tam uç nokta koruması, sıfır-gün tespiti, otomatik temizleme,
firewall veya VPN sağlamaz. Arayüz bu özellikleri etkinmiş gibi göstermez.
