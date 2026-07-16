# Ergenekon tehdit veritabanı güncelleme güven tasarımı

[English](threat-database-update-trust.en.md)

> **Durum:** Bu belge, tamamlanmış bir koruma katmanını değil production tasarım
> hedefini tanımlar. Mevcut masaüstü akışı demo, preview ve stable durumunu kullanıcıya
> ait ayrı store'larda tutar. Development; yerleşik demo anahtarını kullanır ve yalnız
> build içinde kesin digest'i sabitlenmiş paketi kabul eder. Preview/stable build'ler
> demo anahtarı olmayan, dışarıdan sağlanıp build'e seçilen bir public key gerektirir.
> Aşağıda tanımlanan metadata rolleri, threshold politikası, korumalı yayın durumu veya
> ayrıcalıklı servis sınırı henüz uygulanmamıştır.

## Amaç ve değişmezler

Ergenekon `.etdb` paketi, tarama motorunun kullandığı imzalı ve sürümlü tehdit verisi
ürünü olarak kalır. Production güncelleme metadata'sı; bu ürünün çevresine repository
kimlik doğrulaması, güncellik, anahtar rotasyonu ve kesin hedef seçimi ekler; `.etdb`
formatının yerini almaz veya onu sessizce yeniden yazmaz.

Production tasarımının değişmezleri şunlardır:

1. İndirilen dosya veridir, yetki değildir. Bir güncellemeyi yalnızca installer içine
   yerleştirilmiş kökten başlayan güven zinciri yetkilendirebilir.
2. Etkinleştirmeden önce hem güncelleme metadata'sı hem `.etdb` paketi doğrulanır.
3. Metadata; kesin paket baytlarını hedef yolu, uzunluk ve SHA-256 digest'iyle tanımlar.
   Digest, ayrıştırma veya yeniden serileştirmeden önce hesaplanır.
4. Paketin katı kanonik şema ve Ed25519 doğrulaması zorunlu kalır. Ergenekon sürümü ve
   `releaseSequence` için metadata değerleri doğrulanmış paketle aynı olmalıdır.
5. İmzalama private key'leri, üçüncü taraf kimlik bilgileri ve ham toplama pipeline'ları
   istemci yazılımında hiçbir zaman bulunmaz.
6. Güvenilen kökleri, kabul edilmiş metadata'yı, active/fallback paket kimliklerini veya
   yayın high-watermark'ını yalnız ayrıcalıklı Ergenekon servisi değiştirebilir.
7. Eksik, bozuk, süresi dolmuş, tutarsız ya da belirsiz biçimde kurtarılmış güncelleme
   durumu hiçbir pakete yetki vermez.

Production repository istemcisi, uyumlu ve bağımsız olarak incelenmiş bir TUF uygulaması
ve repository formatı kullanmalıdır. Ergenekon'a özel bir yaklaşım, ilgili specification
ve birlikte çalışabilirlik testlerini geçmeden TUF uyumlu olarak adlandırılmamalıdır.

## İki doğrulama katmanı

### Ergenekon payload katmanı

Mevcut `.etdb` formatı ve domain-separated Ed25519 imzası içerik düzeyinde bir güvenlik
sınırı sağlar. Katı ayrıştırma; bilinmeyen alanları, yinelenen hash'leri, kanonik olmayan
kayıt sırasını, geçersiz imzaları ve [paket formatı belgesinde](threat-database-format.tr.md)
tanımlanan sınır ihlallerini reddeder.

Production metadata'sı yalnız paketin içindeki sürüm numarasını değil, kesin `.etdb`
dosyasını yetkilendirir. Paket imzalama anahtarının rotasyonu, örneğin hedef metadata'sının
referans verdiği imzalı paket anahtarı politikası aracılığıyla, önceden güvenilen
güncelleme metadata'sı tarafından yetkilendirilmelidir. Yalnız güvenilmeyen paketin içine
konan bir anahtar hiçbir zaman trust root değildir.

### Repository metadata katmanı

Production repository'si aşağıdaki TUF rol ayrımını kullanır. Rol metadata'sı imzalıdır,
sürümlüdür ve süre sonuna sahiptir.

| Rol | Sorumluluk | Anahtar yaklaşımı |
| --- | --- | --- |
| `root` | Rol anahtarlarını, threshold'ları, algoritmaları ve gelecek root sürümlerini yetkilendirir | Offline, bağımsız sahiplerde tutulan threshold anahtarları |
| `targets` | Kesin `.etdb` yollarını, uzunluklarını, digest'lerini ve Ergenekon yayın niteliklerini yetkilendirir | Online repository'den yalıtılmış threshold politikası |
| `snapshot` | Hedef metadata sürümleri ve digest'lerinden oluşan tek bir tutarlı kümeyi bağlar | Ayrı online imzalama yetkisi |
| `timestamp` | En yeni snapshot'ı bağlar ve istemcilere kısa ömürlü güncellik kanıtı verir | Ayrı, sık döndürülen online anahtar ve kısa süre sonu |

Delegated targets rolleri ileride stable, preview, emergency veya platform kanallarını
ayırabilir. Bir delegation yetkiyi daraltabilir; üst rolünün verdiği yetkiyi genişletemez.

Consistent snapshot adlandırması ve kesin metadata referansları, farklı repository
durumlarındaki dosyaların kabul edilen tek bir güncellemede karıştırılmasını önler.
Metadata süre sonu freeze saldırılarını sınırlar; ancak güvenilir saat ve açık bir offline
kullanım politikasına dayanır.

## Threshold'lar ve root rotasyonu

Yüksek etkili roller, bağımsız güvenlik alanlarında tutulan threshold imzaları kullanır.
Root anahtarları offline kalır. Targets imzalaması ancak ayrılmış yayın kontrolleri ve
korumalı anahtar saklama arkasında otomatikleştirilebilir. Snapshot ve timestamp
anahtarları birbirinden ayrı online rollerdir; böylece bir rolün ele geçirilmesi root
yetkisi vermez. Kesin threshold değerleri, sorumlular, recovery share'leri, hardware
saklama ve ceremony kayıtları production yayın gereksinimleridir; henüz seçilmemiş veya
uygulanmamıştır.

İstemci, o anda güvenilen root sürümü `N` üzerinden root sürümü `N+1`'i yalnızca şunları
doğruladıktan sonra kabul eder:

- eski root'un yeni root üzerindeki gerekli threshold'u;
- yeni root'un kendi üzerindeki gerekli threshold'u;
- sürüm atlanmadan tam ve sıralı tek sürüm artışı; ve
- şema, algoritma ve süre sonu politikası.

İstemci bu işlemi her sürüm için tek tek yineler ve güvenilen en yüksek root sürümünü
kalıcı olarak kaydeder. Sunucu yalnızca daha yeni bir anahtar duyurdu diye güveni
değiştirmez. Böylece iptal veya threshold değişiklikleri hem önceki root'un hem gelen
root'un yetkilendirdiği bir zincir üzerinden taşınır.

## Doğrulama sırası

Ayrıcalıklı servis her yenilemede şu sırayı uygular:

1. Korumalı yerel durumu ve o anda güvenilen root'u yükler.
2. Eski ve yeni threshold'ları doğrulayarak mevcut tüm root güncellemelerini sırasıyla
   uygular.
3. Geri alınmamış ve süresi dolmamış `timestamp` metadata'sını indirip doğrular.
4. `timestamp` tarafından referans verilen kesin `snapshot` sürümünü indirir; imzasını,
   sürümünü, uzunluğunu, digest'ini ve süre sonunu doğrular.
5. `snapshot` tarafından referans verilen kesin `targets` metadata'sını indirir;
   imzasını, sürümünü, uzunluğunu, digest'ini, süre sonunu ve delegation sınırlarını
   doğrular.
6. Yapılandırılmış kanal için yetkilendirilen `.etdb` hedefini seçer; kesin yolunu,
   uzunluğunu ve SHA-256 digest'ini doğrular.
7. Paketi katı biçimde ayrıştırır, iç imzasını doğrular ve bildirdiği sürüm ile
   `releaseSequence` değerini hedef metadata'sıyla karşılaştırır.
8. Önerilen yayın durumunu oluşturur ve kalıcı etkinleştirme transaction'ını başlatır.

Herhangi bir adımdaki hata adayı reddeder. Ağ yanıtları, yönlendirmeler, mirror'lar,
masaüstü arayüzü ve indirme süreci bu kontrollerin sırasını değiştiremez veya onları
atlayamaz.

## Korumalı yayın durumu

Ayrıcalıklı servis en az şunları içeren kalıcı bir yayın durumuna sahip olur:

- durum şema sürümü ve generation;
- güvenilen root sürümü ve root metadata'sının kesin digest'i;
- kabul edilmiş en yüksek timestamp, snapshot ve targets metadata sürümleri;
- kabul edilmiş en yüksek Ergenekon `releaseSequence` değeri;
- kesin active ve isteğe bağlı fallback paket kimlikleri;
- kabul edilmiş paket imzalama politikası kimliği ve digest'i; ve
- açıksa mevcut etkinleştirme transaction kimliği ve phase'i.

Her paket kimliği; hedef yolu, bayt uzunluğu, kesin `.etdb` baytlarının SHA-256 digest'i,
iç sürümü ve `releaseSequence` değerini içerir. Dolayısıyla fallback, `previous.etdb`
adındaki herhangi bir dosya değil, daha önce doğrulanmış belirli bir nesnedir.

Durum dizini ve güncelleme işlemleri yalnız ayrıcalıklı servis tarafından yazılabilir;
masaüstü kullanıcısına ve ağa bakan fetcher'a doğrudan yazma erişimi verilmez. Platform
adaptörleri kısıtlayıcı ACL/ownership, atomik değiştirme primitive'leri, dosya ve üst
dizin senkronizasyonu ile bunların dayanıklılık garantilerine yönelik testler sağlamalıdır.
Düz bir checksum kazara oluşan hasarı algılar; fakat hem durumu hem checksum'ı yeniden
yazabilen saldırgana karşı kimlik doğrulaması değildir.

Servis ownership'i ayrıcalıksız süreçlere karşı korur; administrator/root veya offline
disk saldırganına karşı korumaz. Tüm diskin, backup'ın veya virtual-machine snapshot'ının
geri alınmasına karşı koruma ayrıca platform-backed monotonic değer, sealed storage ya da
bağımsız biçimde güncel sunucu kanıtı gerektirir. Bu daha güçlü sınır bir production
güvenlik kararıdır ve mevcut önizlemede uygulanmamıştır.

## Etkinleştirme ve çökme sonrası kurtarma

Etkinleştirme, kalıcı kaydı hem etkinleştirme öncesindeki tam durumu hem önerilen
etkinleştirme sonrası durumu digest'leriyle tanımlayan journal'lı bir transaction'dır:

1. **Hazırlama:** Adayı, doğrulanmış metadata kümesini ve transaction journal'ını özel
   staging dosyalarına yaz. Dosyaları ve dizini senkronize et. Diskten yeniden okuyup
   doğrula.
2. **Yayımlama:** Commit edilmiş active/fallback nesnelerini silmeden kesin aday nesneyi
   atomik olarak yayımla. Yeni transaction phase'ini kaydet ve senkronize et.
3. **Durumu commit etme:** Yeni active nesneyi ve kesin önceki active nesneyi fallback
   olarak gösteren yeni yayın durumu generation'ını atomik olarak commit et. Yayın
   high-watermark'ını koru. Durumu ve üst dizini senkronize et.
4. **Temizleme:** Transaction'ı tamamlandı olarak işaretle; yalnız bundan sonra referans
   verilmeyen staging veya eski nesneleri kaldır.

Çökme sonrasında servis bir veritabanı yüklemeden önce korumalı durumu, journal'ı,
metadata'yı ve referans verilen her paket digest'ini doğrular:

- Hazırlanmış fakat yayımlanmamış aday atılabilir veya yeniden doğrulanıp sürdürülebilir.
- Yayımlanmış fakat commit edilmemiş aday yalnız journal'daki tam post-state hâlâ
  doğrulanıyorsa commit edilebilir; aksi hâlde kesin pre-state geri yüklenir.
- Commit edilmiş generation yalnız active ve fallback referansları diskteki kesin
  baytlarla eşleşiyorsa kullanılır; ardından temizleme idempotent biçimde sürdürülebilir.
- Eksik journal, çelişkili generation, digest uyuşmazlığı veya tam pre-state ya da tam
  post-state olduğu kanıtlanamayan durum, veritabanı korumasını kullanılamaz yapar ve
  sistemi recovery-only moda geçirir.

Kurtarma, güveni hiçbir zaman dizini olası paketler için tarayarak yeniden oluşturmaz ve
sessizce boş veritabanı yaratmaz.

## Açık geri alma politikası

Rollback, daha eski bir indirmenin kabul edilmesinin yan etkisi değil, ayrı ve kimliği
doğrulanmış bir servis işlemidir. İlk production politikası yalnız korumalı durumda zaten
commit edilmiş kesin fallback kimliğine yetki verir.

Rollback öncesinde servis fallback digest'ini, uzunluğunu, paket imzasını ve metadata
soyunu yeniden doğrular. İşlem, açıkça yetkilendirilmiş yerel istek gerektirir; caller,
gerekçe, kaynak kimliği, hedef kimliği ve sonucu içeren audit event üretir. Active ve
fallback kimlikleri transaction ile yer değiştirir; ancak kabul edilmiş en yüksek
`releaseSequence` ve metadata sürümleri asla azalmaz. Sonraki normal güncelleme korunmuş
high-watermark'ı aşmalıdır.

Transaction kurtarması yarıda kesilmiş commit sonrasında pre-state'i geri yükleyebilir;
bu, rastgele daha eski yayın seçme yetkisi değildir. Kesin kayıtlı fallback dışındaki
publisher-directed emergency downgrade, ayrıca threat modeling yapılmış, kısa ömürlü ve
threshold ile imzalanmış recovery authorization gerektirir. Bu tasarımın ilk production
kapısının dışındadır ve sıradan targets metadata'sından çıkarılamaz.

## Fail-closed davranış

| Koşul | Gerekli davranış |
| --- | --- |
| Aday hash, uzunluk, imza, şema veya yayın nitelikleri farklı | Adayı reddet; kesin commit edilmiş active paketi koru |
| Metadata süresi dolmuş, geri alınmış, dondurulmuş veya kendi içinde tutarsız | Etkinleştirmeyi reddet; güncelleme korumasını stale veya unavailable olarak bildir |
| Ağ veya mirror kullanılamıyor | Tutarlı commit edilmiş active paketi koru; güncellik iddiasında bulunma |
| Korumalı durum eksik, bozuk veya paket baytlarıyla tutarsız | Rastgele paketi veya boş veritabanını yükleme; recovery-only moda geç |
| Active veya kayıtlı fallback kimliği diskle eşleşmiyor | Commit edilmiş yayın kümesini tutarsız say ve güvenilen kurtarma iste |
| Rollback isteği kesin yetkili fallback dışında bir nesne belirtiyor | İsteği reddet ve audit kaydı oluştur |

Önceden commit edilmiş active paket, korumalı kimliği hâlâ eşleştiği sürece açık ürün
güncellik politikası altında geçici ağ hatasında taramaya devam edebilir. Süresi dolmuş
repository metadata'sı hiçbir zaman yeni etkinleştirmeye yetki vermez. Arayüz; “son
doğrulanmış veritabanı hâlâ etkin”, “güncellemeler stale” ve “veritabanı koruması
kullanılamıyor” durumlarını birbirinden ayırmalıdır.

## Mevcut uygulama farkı ve production kapısı

Mevcut önizleme katı `.etdb` doğrulaması, staging, etkinleştirme, yarıda kalan dosya
işlemlerini kurtarma ve kullanıcıya ait ayrı `demo`, `preview` ve `stable` store'ları
içinde fallback değişimi sağlar. Development build'i yalnız hem yerleşik demo public
key'iyle hem de sabitlenmiş kesin paket digest'iyle eşleşen paketi kabul eder. Preview
veya stable build'i public key'i dışarıdan alıp build zamanında seçer ve development
demo anahtarını reddeder. Uygulama preview ile stable'ın farklı anahtarlar kullanmasını
zorunlu kılmaz. Rollback karşılaştırması hâlâ o kanalın store'undaki bozulmadan duran
imzalı active pakete ve seçilmiş public key'e dayanır.

Şu anda TUF metadata doğrulaması, threshold imzaları, süre sonu/güncellik zorlaması,
sıralı root rotasyonu, ayrıcalıklı servise ait digest-bound yayın durumu,
platform-backed anti-rollback veya production imzalama ceremony'si **sağlanmaz**. Bu
kontroller etkin koruma olarak sunulmamalıdır.

Production güncelleme sınırı yalnız şunlardan sonra tamamlanmış sayılır:

- seçilen TUF istemcisi resmi testleri ve Ergenekon negative/birlikte çalışabilirlik
  testlerini geçtiğinde;
- root, targets, snapshot, timestamp ve paket anahtarı ceremony'leri ile incident
  prosedürleri incelenip uygulandığında;
- rollback, freeze, mix-and-match, arbitrary-installation, bozuk durum ve key-compromise
  testleri güvenli biçimde başarısız olduğunda;
- etkinleştirme Windows, Linux ve macOS'ta her transaction phase'inde zorunlu sonlandırma
  ve güç kaybı testlerinden geçtiğinde;
- servis ownership'i ve installer ACL politikaları her platformda doğrulandığında; ve
- arayüz ile telemetry tüm degraded, stale, rollback ve recovery-only durumlarını mevcut
  olmayan korumayı iddia etmeden bildirdiğinde.

## Kaynaklar

- [The Update Framework specification](https://theupdateframework.github.io/specification/)
- [Ergenekon tehdit veritabanı paket formatı](threat-database-format.tr.md)
- [Ergenekon tehdit modeli](threat-model.tr.md)
