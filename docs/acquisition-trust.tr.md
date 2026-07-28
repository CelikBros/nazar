# Tehdit verisi edinme güven sözleşmesi

[English](acquisition-trust.en.md)

## Kapsam

Bu sözleşme, özel bir collector'dan Nazar'ın izole tehdit-verisi altyapısına yapılan
teslimi doğrular. Sağlayıcı verisi indirmez, API kimlik bilgisi alanı açmaz, sağlayıcı
motoru veya kuralı çalıştırmaz, bir artifact'i zararlı olarak sınıflandırmaz ve istemci
yayınına yetki vermez. Gerçek collector'lar, ham sağlayıcı verileri, örnekler,
nesne-deposu kimlik bilgileri ve imzalama anahtarları bu deponun dışında kalır.

Bu depoda yalnızca ağsız doğrulayıcı, zararsız sentetik fixture'lar ve özel kurulumun
gerektirdiği PostgreSQL şema sözleşmesi bulunur.

## Güven zinciri

1. Çevrimdışı root, sürümlü collector-anahtar registry'sini imzalar.
2. Registry her collector anahtarını kesin kanonik kaynak/lisans-policy digest'ine,
   kaynağa, stream'e, adapter kimliği/sürümüne, adapter-yapılandırma digest'ine, veri
   sınıfına ve izinli dahili store namespace'ine bağlar.
3. Collector, stream sırası ve önceki zarf digest'ini taşıyan edinme zarfını imzalar.
4. Ağsız doğrulayıcı depolama çözümlemesinden önce root imzalı registry'yi, güncel anahtar
   durumunu, kesin kaynak/lisans-policy digest'ini, bağları, stream checkpoint'ini ve zarf
   imzasını denetler. Nesne referansını resolver'a yalnız private yetkili capability açar.
5. Doğrulayıcı daha sonra çözümlenen artifact'i stream ederek kesin uzunluk ile SHA-256
   değerini denetler. Gelecekteki özel ingestion transaction'ı nesneyi kaydetmeli ve
   `(collector, stream)` checkpoint'ini atomik ilerletmelidir. Veri inceleme-gerekli
   durumunda kalır.

Collector kimlik doğrulaması yalnızca hangi collector'ın bu baytları bildirdiğini
kanıtlar. Baytların veya etiketlerinin doğru ya da zararlı olduğunun kanıtı değildir.

## Kanonik imzalar

Collector registry'leri, edinme zarfları ve kanonik kaynak-policy snapshot'ları ayrı
domain'lere sahip kodlamalar kullanır. Tamsayılar big-endian'dır; string ve diziler
uzunluk öneki taşır; option ve enum'ların sabit ayraçları vardır; imzalı binary
formatlarda map ve kayan-nokta değeri yoktur. JSON boşluğu veya alan sırası kimliği
değiştiremez. Ed25519 imzaları strict doğrulanır; anahtar kimlikleri gönderici tarafından
seçilmek yerine ham public key'in SHA-256 değerinden türetilir.

Collector registry'si ayrıca monoton artan sıra, önceki-registry digest'i, geçerlilik
aralığı ve pinned-root checkpoint'i taşır. Eski, süresi dolmuş, yanlış imzalı veya geri
alınmış registry varsayılan-red ile reddedilir.

Edinim wire v1 ayrıca kesin collector-registry domain'i
`ergenekon-collector-key-registry-v1` ile edinim-zarfı domain'i
`ergenekon-acquisition-envelope-v1` değerlerini dondurur. Her ASCII domain'i kanonik
alanlardan önce tek NUL baytı (`0x00`) ile sonlanır. Bunlar güncel ürün markası değil
uyumluluk kimlikleridir; herhangi birinin değiştirilmesi yeni edinim wire sürümü ve
yeniden imzalanmış artifact'ler gerektirir.

### Kaynak-policy kanonik v1

Kesin v1 bayt sırası, dondurulmuş legacy `ergenekon-source-registry-v1` domain'ini
kullanır. Nazar yeniden adlandırması imzalanmış bu baytları bilinçli olarak korur;
domain değişikliği yeni şema sürümü gerektirir. Ardından şema `u16`, kaynak sayısı
`u32`, kanonikleştirilmiş her kaynak, lisans-kararı sayısı
`u32`, ardından kanonikleştirilmiş her lisans kararı. Bir kaynak; `source_id`,
`display_name`, durum `u8`, öncelik `u16`, adapter sayısı ve her `(tool_id, version)`,
sonra veri-sınıfı sayısı ve her sınıf `u8` alanlarından oluşur. Bir karar;
`decision_id`, `source_id`, koşullar SHA-256, durum `u8`, hak sayısı ve her hak `u8`,
`valid_from u64`, optional `valid_until`, `decided_at u64`, `approver_id`,
`evidence_reference` ve optional `supersedes` sırasını kullanır.

Bütün tamsayı ve sayaç alanları unsigned big-endian'dır. UTF-8 string'ler `u32` bayt
uzunluğu taşır. Option'lar yoksa `0`, varsa `1` ve ardından değeri kullanır. Kaynaklar
`(source_id, release_priority)`, kararlar `decision_id` ile; adapter'lar, veri sınıfları
ve haklar model sırasıyla sıralanır. Kaynak durum kodları
`active=1, disabled=2, revoked=3`; lisans durum kodları
`pending=1, approved=2, rejected=3, suspended=4, expired=5` olur. Veri-sınıfı kodları
`exact_sha256=1, file_pattern=2, network_indicator=3, metadata=4`; hak kodları modeldeki
bildirim sırasıyla `internal_storage=1` değerinden `commercial_use=6` değerine gider.

Depodaki zararsız kaynak-policy vektörünün özeti
`693e986a8bdf0677c1daa17a4534c92a0844f08e7b4306b15b0995a1a69caa18` değeridir.
Rust golden-vector testi ve bağımsız imzalanmış sentetik collector registry bu değeri
birlikte sabitler; signer/verifier codec sapması build'i başarısız kılar.

## Replay ve fork direnci

Sıra durumu imzalama anahtarına değil `(collector_id, stream_id)` ikilisine aittir; bu
yüzden anahtar rotasyonu stream'i sıfırlayamaz.

- Genesis, önceki zarf digest'i olmadan `1` sırasıdır.
- Sonraki her zarf tam olarak `current + 1` olur ve mevcut head digest'ini belirtir.
- Güncel registry veya zarfın kesin tekrarı idempotent replay olarak kabul edilir ve
  ikinci satır ekleyemez. Yeni üretilen doğrulama zamanı/makbuzu, ilk kabul edilen
  makbuzun yerine geçen değer değil ayrı bir denetim girişimidir. Kalıcı katman ilk
  kabulü kanonik zarf kimliğiyle getirmelidir. İlk veritabanı çağrısının tekrarı;
  idempotency key, registry digest'leri, doğrulama kimlikleri/zamanları ve makbuz
  nesnesinin bayt-bayt aynı kullanılmasını gerektirir. Daha düşük sıra, aynı sırada
  farklı digest, sıra atlama ve alternatif önceki digest reddedilir.
- Bellek içi checkpoint'e karşı doğrulama production replay sınırı değildir. PostgreSQL,
  acquisition'ı ekleyip checkpoint'i ilerleten aynı transaction içinde stream head'ini
  kilitleyip karşılaştırmalıdır.

## Ham-nesne sınırı

Zarflar URL, dosya yolu, bucket endpoint'i veya kimlik bilgisi yerine opaque store,
object ve değişmez version kimlikleri taşır. Bu kimlikler doğrulanmamış JSON'dan doğrudan
çözümlenmez. Metadata doğrulaması önce store'u root-imzalı stream policy'siyle
yetkilendirilmiş private capability üretir; özel orchestrator güvenilir yapılandırmayla
yalnız bu capability'yi çözer. Artifact doğrulaması daha sonra açılmış reader'ı stream
eder, sınırları uygular ve kesin SHA-256 ile uzunluk eşitliğini zorunlu tutar.

Provider'ın ham kayıt kimliği de zarfa giremez. Collector, korunan ve kaynak-kapsamlı
bir anahtarla `upstream_record_id` değerini `hmac-sha256.<64 küçük harfli hex>` biçiminde
türetmelidir; ham kimlik yalnız daha yüksek sınıflı raw store'da kalır. Bu sözdizimsel
kapı URL ve query token'larını reddeder, doğrulayıcının bunları immutable makbuza
kopyalamasını önler. HMAC anahtarının sağlanması ve rotasyonu production collector'ın
sorumluluğundadır.

PostgreSQL yalnızca metadata ve köken tutar. Ham sağlayıcı yanıtları ve örnekler ayrı
kontrollü, sürümlü, WORM yetenekli nesne deposunda bulunur. ETag içerik-bütünlüğü kanıtı
sayılmaz. Veritabanı kabulü başarılı nesne-doğrulama kaydı gerektirir.

## PostgreSQL sözleşmesi

İlk migration yalnız edinme-ledger dilimini içerir: ham blob metadata'sı, opaque nesne
kopyaları, doğrulama olayları, imzalı edinme zarfları ve stream head'leri. Kanıt tabloları
append-only'dir. Dar bir transaction fonksiyonu her stream'i sıraya koyar ve replay,
fork, sıra atlama, bozuk-zincir, doğrulanmamış-nesne ve çelişkili idempotency girişimlerini
reddeder.

Depodaki SQL bir deployment sözleşmesidir; yerel tehdit veritabanı değildir. Production
rolleri, RLS politikaları, KMS/depolama yapılandırması, yedekler, imzalı ledger
checkpoint'leri ve kalan catalog/normalization/validation/release şemaları izole sunucu
kurulumuna aittir ve ayrı güvenlik incelemesinden geçmelidir.

CLI tek bir imzasız, ağsız ön doğrulama makbuzu üretir. Makbuz kabul otoritesi değil,
kanıttır: production onu kimliği doğrulanmış process-içi verifier/gateway sınırından
geçirmeli ve kesin nesne digest'ini atomik ledger transaction'ına bağlamalıdır. İmzalı
makbuz veya bağımsız imzalı ledger checkpoint'i production kapısı olarak kalır. Canlı
ön doğrulama komutu sistem saatini kullanır ve çağıranın seçtiği zamanı kabul etmez.
Ayrı sabit-zaman komutu çıktısını yalnız tarihsel denetim olarak işaretler; bu çıktı
canlı transaction kabulüne uygun değildir.

Her makbuz makine-okunur bir kalıcılık talimatı taşır. Operatör-zamanlı her audit,
replay olsun veya olmasın, `historical_audit_only` üretir ve gateway bunu canlı girdi
olarak reddetmelidir. Sistem-saatli sonuçta `append_candidate` yine özel atomik
transaction gerektirir. `lookup_existing_acceptance`, zarfın zaten stream head'i olduğu
anlamına gelir: gateway ilk commit edilen satır ile makbuzu döndürmeli veya yeni
doğrulamayı ileride eklenecek ayrı bir attempt-audit tablosuna yazmalıdır; immutable ilk
kabulün üzerine asla yazmamalı ve onun kimliğine bürünmemelidir.

## Kalan production kapıları

- Çevrimdışı root ve collector anahtarlarını onaylı HSM destekli akışlarda sağla.
- Kayıt-kimliği surrogate'leri için ayrı kaynak-kapsamlı HMAC anahtarlarını sağla ve döndür.
- Collector registry dağıtımının kendisini doğrula ve yetkilendir.
- Production gateway saatini koru ve izle; yerel CLI sistem saati güvenilir sunucu
  zamanının yerine geçmez.
- mTLS collector gateway'leri ile tek yetkili transactional ledger'ı kur.
- Değişmez nesne sürümleri, saklama, yok etme ve zararlı-örnek izolasyonunu yapılandır.
- İmzalı ingestion receipt'leri veya dışarıda imzalanmış ledger checkpoint'leri ekle.
- Dar ve kimliği doğrulanmış mevcut-kabul lookup endpoint'i, güvenilen makbuz-nesnesi
  resolver'ı ve ayrı append-only doğrulama-girişimi denetim ilişkisi ekle; writer'a
  geniş ledger `SELECT` yetkisi verme.
- Root imzalı stream-bazlı azami acquisition/attestation yaşı policy'si tanımla; v1 zaman
  ilişkileri ile güncel anahtar/lisans durumunu denetler ancak yetkili tarihsel backlog'u
  bilinçli olarak kabul eder.
- Normalize gözlemleri yeni bir model-şema sürümünde acquisition zarfı/receipt'ine bağla;
  mevcut normalize-gösterge v1 sessizce değiştirilmez.
- Production etiket iddialarından önce validation kararlarına subject digest'i ekle.
- Normalizasyon veya yayından önce sağlayıcı sözleşmelerini ve yeniden-dağıtım kararlarını
  tamamla.
