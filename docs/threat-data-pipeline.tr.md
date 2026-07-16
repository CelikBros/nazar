# Ergenekon tehdit verisi üretim hattı

[English](threat-data-pipeline.en.md)

> **Durum:** Bu belge ilk kesin-SHA-256 üretim diliminin veri ve güven sınırlarını
> tanımlar. Production feed, imzalama servisi veya otomatik istemci güncelleme
> servisinin çalıştığını iddia etmez.

## Amaç

Üçüncü taraf istihbaratı Ergenekon veritabanlarını besleyebilir; fakat indirilen bir
feed tek başına hiçbir zaman istemci veritabanı değildir. Yayınlanan her kayıt;
varsayılan-red kaynak ve hak kararı, normalizasyon, köken doğrulaması, zararlı/zararsız
incelemesi, yayın kontrolleri, deterministik derleme ve kriptografik imzalama
aşamalarından geçmelidir.

Mevcut `.etdb` sürümü yalnızca kesin SHA-256 tespitlerini içerir. MD5, SHA-1, byte
pattern, YARA kuralı, URL, domain, IP adresi, sertifika ve davranışsal özellikler kendi
incelenmiş dönüştürme ve paket formatlarını gerektirir; bunlar kesin-hash formatına
sessizce zorlanamaz.

## Uçtan uca akış

```text
özel toplayıcılar ve izole araştırma sistemleri
                    |
                    v
 değişmez ham nesneler + edinme metadata'sı
                    |
                    v
       staged normalize kaynak beyanları
                    |
                    v
  doğrulanmış kayıtlar + allowlist/revocation kapıları
                    |
                    v
 deterministik ergenekon-db-builder (ağ/anahtar yok)
                    |
                    +--> imzasız yayın manifesti ve uygunluk denetimi
                    +--> kanonik harici-imzalama isteği
                    |
                    v
       harici çevrimdışı veya HSM destekli imzalayıcı
                    |
                    v
    imzalı .etdb payload'u + imzasız paketleme makbuzu
                    |
                    v
      TUF targets/snapshot/timestamp yayını
                    |
                    v
 ayrıcalıklı güncelleyici TUF ve .etdb'yi tekrar doğrular
```

### 1. Özel toplama

Toplayıcılar onaylı sağlayıcılara sunucu tarafındaki secret manager üzerinden kimlik
doğrular. Masaüstü/istemci deposunun dışında çalışırlar ve sağlayıcı kimlik bilgilerini
GUI, Agent, `.etdb` paketi, build raporu veya kaynak registry'sine göndermezler. Ham
yanıtlar ve zararlı örnekleri yalnızca ayrı saklama ve yok etme politikalarına sahip,
izole ve erişim kontrollü altyapıda tutulur.

Her edinme; değişmez nesne digest'i, kaynak kimliği, upstream kayıt kimliği, adapter
sürümü, edinme zamanı ve varsa ilk/son görülme zamanlarını kaydeder. Toplayıcı bir
kaydın yayına uygun olduğuna karar vermez.

Mevcut komut satırı içe aktarıcısı, beş dakikadan fazla gelecekte olan edinme zamanını
reddeder ve kaynağın güncel lisans kararını yeniden denetler; ancak operatörün verdiği
zaman damgası kimliği doğrulanmış bir toplayıcı zarfı değildir. Üretim edinmesi hâlâ
güvenilir saatli, kimliği doğrulanmış ve yalnızca eklemeli bir toplayıcı kaydı gerektirir.
Bu sınırın ağsız sözleşmesi
[edinme güven sözleşmesinde](acquisition-trust.tr.md) tanımlanır.

### 2. Kaynak ve hak registry'si

Registry; kaynak durumu, izin verilen veri sınıfları, sürümlü adapter allowlist'i,
deterministik köken önceliği ve sürümlü hak kararları için yetkili build girdisidir. Onaylı karar,
incelenen koşulları SHA-256 ile bağlamalı ve ilgili build'in gerektirdiği ticari
kullanım, türetilmiş gösterge oluşturma, upstream materyali yeniden dağıtma ve türetilmiş
istemci paketini yeniden dağıtma haklarının tamamını vermelidir. Kesin upstream hash'leri
normalizasyondan sonra da sağlayıcı verisi sayılabilir; bu yüzden Ergenekon yayını hem
`redistribute_original` hem `redistribute_derived` hakkını ister ve birini diğerinden
varsaymaz.

`pending`, `rejected`, `suspended`, `expired`, devre dışı ve geri çekilmiş kaynaklar
yayın kapısını geçemez. Erişim için ödeme yapmak tek başına dönüştürme veya yeniden
dağıtım hakkını kanıtlamaz; bunu incelenmiş sözleşme ve karar kaydı kanıtlar.

**ClamAV `review_required`/`pending` durumunda kalır.** Seçilen veritabanı materyali ve
dağıtım modeli için ticari kullanım, türetilmiş çalışma ve yeniden dağıtım hakları açıkça
belgelenip onaylanmadan hiçbir ClamAV kaydı Ergenekon yayınına giremez. ClamAV motoru ve
yabancı bytecode bu hattın parçası değildir.

### 3. Normalize edilmiş ve doğrulanmış kayıtlar

İlk şema, bilinmeyen alanları reddeden katı SHA-256 kayıtlarını kabul eder. Bir kayıt;
tespit kimliğini ve sınıflandırmasını bir veya daha fazla kaynak gözlemine, kesin ham
artifact digest'lerine, lisans-kararı kimliklerine, sürümlü doğrulama kararına, tamsayı
baz puan cinsinden güvene, kanıt referanslarına ve denetlenebilir allowlist veya
revocation kontrollerine bağlar. İlk/son görülme değerleri açık bir durum ve neden taşır;
böylece bilinmeyen upstream zamanı eksik alanla karıştırılmaz.

Yalnızca açık yayın politikasını karşılayan `accepted_malicious` kararı uygundur. Etkin
allowlist veya revocation kaydı dışarıda bırakır. Çelişkili kanıt ya da bozuk kontrol
geçmişi kolay bir sonuç seçmek yerine varsayılan-red hata üretir.

### 4. Deterministik builder sınırı

`tools/ergenekon-db-builder` çevrimdışı/sunucu taraflı bir build bileşenidir. Bilinçli
olarak feed indiricisi, ağ istemcisi, zararlı çalıştırma yolu veya özel-anahtar imzalama
API'si içermez. Girdileri açık bir registry snapshot'ı, normalize edilmiş doğrulanmış
kayıtlar ve sürümü, sırası ve zamanı release orchestrator tarafından verilen yayın
tanımıdır. Deterministik `compile` yolu duvar saatine bakmaz ve yayın sırası tahmin
etmez. Ayrı ClamAV içe aktarıcısı yalnızca yukarıda açıklanan kaba gelecek-zamanı koruması
için yerel saate bakar.

Builder uygunluğu doğrular, bütün koleksiyonları kanonikleştirip sıralar, yinelenen ya
da çelişkili kimlikleri reddeder, `.etdb` payload'unu üretir ve manifest ile uygunluk
denetimi oluşturur. Aynı kanonik girdiler, girdi sırasından bağımsız olarak aynı imzasız
payload ve imzalama baytlarını üretir. Manifest ve uygunluk denetimi şu anda doğrulanan
builder çıktılarıdır; fakat `.etdb` imzası bunların kimliğini doğrulamaz.

`.etdb` v1 yalnızca bir birincil `SourceReference` taşısa da denetim raporu katkı veren
bütün gözlemleri korur. Bir kaynak kaydından veya lisans kararından türetilen bütün
yayınlar bulunabilsin diye bu denetim release sisteminde saklanır.
Her kayıt ayrıca seçilen gözlem ve lisans-kararı kimliklerini bağlar; katkı veren her
gözlem kendi kaynak/lisans uygunluk sonucunu ve nedenini ayrı olarak taşır. Gösterge
düzeyindeki allowlist, revocation ve doğrulama sonuçları kaynak kararı gibi gösterilmeden
kayıt düzeyinde kalır.

### 5. Harici imzalama ve paketleme

Builder, harici imzalayıcı için domain ayrımlı kanonik baytları ve digest'lerini hazırlar.
Ed25519 özel anahtarı çevrimdışı törende veya onaylı HSM destekli serviste kalır; builder,
masaüstü, Agent ya da bu depo tarafından hiçbir zaman kabul edilmez.

Ed25519 imzası yalnızca domain ayrımlı kanonik `DatabasePayload` baytlarını kapsar.
Paketleme yalnızca dönen imzayı ve public key'i kabul eder, bunları doğrular, imzalı
`.etdb` paketini serileştirir ve son paketi aynı istemci doğrulayıcısıyla tekrar denetler.
Paketleme makbuzu kesin paket SHA-256'sını, yayın sırasını, kayıt sayısını ve imzalayıcı
public-key fingerprint'ini kaydeder; ancak şu anda imzasız bir denetim artifact'idir ve
kriptografik bağ olarak kullanılamaz.

İki dosya yayımlayan komutlar request, receipt veya içe aktarma raporunu son tamamlanma
işareti olarak kullanır. Bu işaret yoksa tüketiciler öksüz imzalama girdisini, paketi veya
aday dosyasını yok saymalıdır. Çıktı dosyaları atomik yayımdan önce diske eşitlenir; ancak
mevcut uygulama Windows'ta üst dizin girdisini eşitleyemediği için güç kesintisine karşı
üst-dizin kalıcılığı iddia edilmez.

### 6. Yayınlama ve istemci güncellemesi

Dahili olarak imzalanmış `.etdb` henüz kuruluma yetkili değildir. Production yayını,
kesin paket uzunluğu ve digest'ini ayrıca TUF rolleriyle bağlar. Ayrıcalıklı güncelleyici;
etkinleştirmeden önce güncel TUF metadata'sını, kesin hedef baytlarını, dahili `.etdb`
imzasını ve korumalı anti-rollback durumunu doğrular. Ayrıntılar için
[güncelleme güven tasarımına](threat-database-update-trust.tr.md) bakın.

Kökenin bir yayına kriptografik olarak bağlı olduğu iddia edilmeden önce, ayrı imzalı
release attestation veya TUF tarafından doğrulanan custom metadata manifest digest'ini
aynı hedefin kesin uzunluk ve digest'ine bağlamalıdır. Mevcut `.etdb` imzası veya
paketleme makbuzu bu bağı uygulamaz.

## Depo ve saklama sınırı

Bu depoya yalnızca kaynak kodu, dokümantasyon ve zararsız sentetik fixture'lar girer.
`threat-data/raw`, `threat-data/staged`, `threat-data/verified` ve
`threat-data/release` adlı yerel çalışma dizinleri son çare güvenlik ağı olarak ignore
edilir; bu, saklama veya erişim kontrolü değildir. Gerçek veri checkout dışındaki
yönetilen veritabanları ve nesne deposunda bulunur.

`tools/ergenekon-db-builder/examples` altındaki örnek registry ve JSONL kaydı sentetik
sözleşmelerdir. Hash, karar, gözlem ve kanıtları gerçek feed, zararlı örneği, hukuki
onay veya production yayın yetkisi değildir.

Mevcut Rust G/Ç katmanı path preflight sırasında gördüğü link ve Windows reparse
point'lerini reddeder; ancak henüz saldırgan dizine karşı handle-relative no-follow
garantisi değildir. İşletim sistemine özel no-follow açma ve yarış testleri eklenene
kadar builder, üst dizinlerine güvenilmeyen kullanıcıların yazamadığı, yalnızca sahibine
açık bir çalışma alanında çalıştırılmalıdır.

## Hâlâ gerekli production kapıları

- Hedeflenen dağıtım için incelenmiş sağlayıcı sözleşmeleri ve karar kanıtları.
- Kimliği doğrulanmış toplayıcılar, değişmez ham-nesne deposu ve append-only köken kaydı.
- Sabit zararlı ve zararsız doğrulama corpus'ları ile yanlış-pozitif yayın kapıları.
- Kalıcı source-record-to-release indeksi ve test edilmiş acil revocation.
- Bağımsız kontrol edilen çevrimdışı/HSM imzalama töreni ve anahtar rotasyonu.
- Manifest digest'ini yayınlanan kesin hedefe bağlayan ayrı imzalı release attestation
  veya TUF tarafından doğrulanan custom metadata.
- Windows, Linux ve macOS üzerinde saldırgan-path yarış testlerine sahip, işletim
  sistemine özel handle-relative/no-follow girdi ve çıktı işlemleri.
- TUF repository rolleri, freshness zorlaması, ayrıcalıklı etkinleştirme ve korumalı
  anti-rollback durumu.
- `.etdb` v1 paket, kayıt sayısı ve istemci bellek sınırlarına karşı ölçek testleri.
