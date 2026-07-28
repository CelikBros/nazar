# PostgreSQL edinim defteri — ilk üretim dilimi

[English](README.en.md)

> **Durum:** Bu, yalnızca metadata tutan bir kanıt temelidir. Henüz çalışan bir
> toplayıcı, kaynak/lisans kaydı, tehdit-istihbaratı veritabanı, nesne-kayıt servisi
> veya üretim depolama kurulumu değildir.

> **Uyumluluk kimliği:** `ergenekon_acquisition` şeması ve rol öneki, güncel ürün
> markası değil dondurulmuş PostgreSQL v1 kimlikleridir. Migration 0001'i yeniden
> yazmayın veya bu namespace'i yerinde değiştirmeyin: fonksiyon gövdeleri, grant'ler ve
> kullanıma alınmış append-only kanıtlar incelenmiş bir forward migration gerektirir.

## Migration 0001 ne sağlar?

`migrations/0001_acquisition_ledger.sql` şunları oluşturur:

- `raw_blob` içinde sınırlı içerik kimlikleri; PostgreSQL provider yanıtı, zararlı
  örneği, imzalı zarf veya doğrulama-makbuzu baytlarını saklamaz;
- `object_replica` içinde opak ve değişmez nesne tutamakları;
- `object_verification` içinde append-only özet, uzunluk ve dış kanıt sonuçları;
- bilinçli olarak birbirinden ayrılmış iki zincire sahip append-only edinim defteri;
- her `(collector_id, stream_id)` için kilitlenen checkpoint; ve
- transaction'lı `append_acquisition_envelope` güvenlik sınırı.

SHA-256 değerleri tam 64 küçük harfli ASCII hexadecimal karakterdir. Ed25519
imzaları tam 128 karakterdir. Opak kimlikler yalnızca sınırlı ASCII harfleri,
rakamlar, `.`, `_` ve `-` kabul eder. Bu sözdizimi URL ve yollarda kullanılan ayraçları
ve kontrol karakterlerini dışlar; anlamsal secret tespiti yapmaz. Yalnız sistem içinde
üretilmiş opak tutamaklara izin verilir. Provider bucket, key, version, credential veya
başka secret değerleri bu alanlara asla kopyalanmamalıdır. Tutamakları gerçek depolama
konumlarına ayrı ve ayrıcalıklı bir servis çevirir.

## Her edinim için üç doğrulanmış nesne

Her edinim birbirinden farklı, boş olmayan ve başarıyla doğrulanmış üç nesneye bağlanır:

1. tam `provider_payload` artifact'ı;
2. depolanan `collector_envelope`; ve
3. Rust doğrulayıcısının ürettiği `verified_acquisition_receipt`.

Her nesne; SHA-256, bayt uzunluğu, `store_id`, içerik-adresli `object_id`, değişmez
`version_id`, doğrulayıcı kimliği, mikrosaniye duyarlıklı Unix doğrulama zamanı ve dış
kanıt özetiyle bağlanır. `compute_object_replica_evidence_hash`, bu alanları
domain-ayrımlı kodlamayla taahhüt eder. Ortaya çıkan taahhüt ile tekil immutable
snapshot'lar defter-kaydı özetine girer. `raw_blob.recorded_at` ve
`object_replica.recorded_at` operasyonel kayıt zamanlarıdır; authoritative kanıt zamanı
değildir. UUID referansları ve object-store ETag'leri hiçbir zaman kriptografik kimlik
sayılmaz.

`verified` etiketli satır, gözlenen özet ve uzunluk `raw_blob` ile tam eşleşmeden
kaydedilemez. Append fonksiyonu üç kaydı da yeniden çözer ve kontrol eder. İdempotent
replay de önce bu kayıtları yeniden çözüp defter snapshot'larıyla karşılaştırır.

SQL replay yeni bir doğrulama girişimi değil, ilk transaction'ın tekrarıdır. İlk
idempotency key, registry digest'leri, doğrulama kimlikleri/zamanları ve makbuz nesnesi
birebir aynı olmalıdır. Rust doğrulayıcısı `lookup_existing_acceptance` bildirirse
gateway bu ilk satır ile makbuzu sorgulayıp döndürmelidir. Yeni üretilen doğrulama zamanı
veya makbuz ileride eklenecek ayrı append-only doğrulama-girişimi denetim ilişkisine
aittir; immutable ilk kabulün replay'i gibi sunulmamalıdır.
Gateway `historical_audit_only` değerini fail-closed reddetmelidir; operatör-zamanlı
makbuz bu canlı yolda hiçbir zaman kabul edilmez.

Nesne deposu ile PostgreSQL tek atomik transaction paylaşamaz. Amaçlanan saga:

1. baytları immutable versioning/Object Lock altında yazmak;
2. özet, uzunluk ve sürümü bağımsız read-back ile doğrulamak;
3. blob, replica ve doğrulama kanıtını ileride eklenecek sınırlı API ile kaydetmek; ve
4. append fonksiyonunu tek veritabanı transaction'ında çağırmaktır.

Yetim nesne sürümleri ayrı retention akışıyla karantinaya alınmalıdır. Migration 0001,
üretim nesne-kayıt API'sini bilinçli olarak açmaz.

## İmzalı zarf zinciri ve veritabanı zinciri

Şu değerler tasarım gereği farklıdır:

- `canonical_envelope_sha256`: toplayıcının imzaladığı tam kanonik baytların özeti;
- `envelope_blob_sha256`: depolanan zarf nesnesinin özeti; ve
- `entry_hash`: PostgreSQL'in domain-ayrımlı iç kanıt-kaydı özeti.

Toplayıcının imzalı zinciri `previous_envelope_sha256` ve
`canonical_envelope_sha256` kullanır. Genesis'in imzalı ebeveyni null'dır.
PostgreSQL'in iç zinciri, veritabanının çıkardığı `previous_entry_hash` değerini
kullanır; genesis tamamen sıfır özetle başlar. Çağıran imzalı ebeveyni iletir fakat iç
ebeveyni hiçbir zaman seçemez. Foreign key'ler, sıra-shape kontrolleri, uniqueness,
tek-çocuk index'i ve kilitli checkpoint; gap, fork, bozuk ebeveyn, zarf replay'i ve
çelişkili idempotency kullanımını reddeder.

Her kayıt ayrıca kanonik toplayıcı-kaydı özetini, kanonik kaynak-kaydı özetini,
doğrulama zamanını, artifact kimliğini, üç nesnenin kanıt taahhütlerini, edinim bitiş
zamanını, imza şema sürümünü, anahtar kimliğini, imzayı ve doğrulamayı tasdik eden DB
principal'ını bağlar. Yalnızca imza şema sürümü `1` kabul edilir. Bitiş zamanı, Rust
saat-sapması kuralına uygun olarak doğrulama zamanından en fazla 300 saniye ileride
olabilir; kontrol taşmaya açık toplama yapmaz.

`pgcrypto` yalnızca özet hesaplar; Ed25519 **doğrulamaz**. Sabitlenmiş anahtarlara sahip
Rust gateway'i, append çağrısından önce toplayıcı imzasını ve makbuz alanlarını
doğrulamalıdır. `signature_verified_by`, çağıran argümanından değil PostgreSQL
`session_user` değerinden türetilir. Writer login'i bu nedenle güvenilen tasdik sınırıdır.

Mevcut `VerifiedAcquisition` makbuzu depolanır ve özeti bağlanır; ancak makbuzun kendisi
henüz imzalı değildir. İmzalı doğrulayıcı makbuzu ile bağımsız imzalı/WORM checkpoint
yayını üretim kapıları olarak kalır; bu migration bunları sağladığını iddia etmez.

## Checkpoint ve kurcalama sınırı

Mutable checkpoint hem son imzalı-zarf özetini hem son iç kayıt özetini saklar. Fonksiyon
her yeni append veya replay öncesinde checkpoint'i kilitler, immutable baş satırını
bulur, üç domain-ayrımlı replica kanıt taahhüdünü store/object/version/doğrulayıcı/zaman
snapshot'larından yeniden kurar ve kayıt özetini tekrar hesaplar. Herhangi bir taahhüt,
head özeti veya checkpoint değeri uyuşmazsa fail-closed davranır. Runtime rollerinin
checkpoint tablosuna doğrudan yetkisi yoktur.

Append-only trigger'lar ve iptal edilen yetkiler geçmiş kanıtı kazara değişiklikten ve
writer olmayan runtime rollerinden korur. Ele geçirilmiş güvenilen writer eski satırları
yeniden yazamaz; ancak PostgreSQL bilinçli olarak Ed25519 doğrulamadığı için gelecekteki
append argümanlarını sahteleyebilir. Production bu nedenle mTLS gateway doğrulaması,
süreç ve veritabanı-rolü izolasyonu, imzalı doğrulayıcı makbuzları ve dış denetçi
gerektirir. Bu kontroller yine de tablo sahibine, migration rolüne, superuser'a, host
yöneticisine veya depolama rollback'ine karşı PostgreSQL'i immutable yapamaz. Üretim,
checkpoint'leri bağımsız WORM/transparency hedefine aktarmalı ve offline ya da HSM ile
imzalamalıdır.

## Uygulama ve test

Migration, PostgreSQL ve güvenilen `pgcrypto` extension'ını gerektirir. Yeni ve geçici
bir veritabanına uygulayın, ardından testi şema sahibi olarak çalıştırın:

```powershell
psql --set ON_ERROR_STOP=1 --dbname nazar_test --file tools/nazar-db-builder/postgres/migrations/0001_acquisition_ledger.sql
psql --set ON_ERROR_STOP=1 --dbname nazar_test --file tools/nazar-db-builder/postgres/tests/0001_acquisition_ledger_test.sql
```

Test boş olmayan şemayı reddeder ve tüm fixture'ları rollback eder. Genesis, sonraki
append, head ilerledikten sonra replay, registry bağlama, ayrı imzalı ve iç zincirler,
makbuz/nesne/sürüm kanıtı, checkpoint hasarı, +300 saniye saat-sapması sınırı, imza şema
sürümü reddi, geçersiz özet ve tutamak, sahte doğrulama, replay çelişkisi, fork, gap,
bozuk ebeveyn, doğrulanmamış nesne, üç replica taahhüdü için owner düzeyinde snapshot
kurcalama simülasyonu ve nesne-kanıt ilişkilerinin update/delete/truncate guard'larını
kapsar.

## Migration 0001'in kapsamadığı production doğrulama kapıları

- Genesis'ten head'e bütün satırları yürüyen, her entry hash'i ve üç replica taahhüdünü
  yeniden hesaplayan, temel doğrulama ilişkileriyle karşılaştıran offline/full-chain
  denetçiyi geliştir.
- Dedicated `NOLOGIN` owner'ı oluşturan ve writer'ın yalnız amaçlanan `EXECUTE` yoluna,
  sıfır doğrudan tablo-yazma yetkisine sahip olduğunu kanıtlayan deployment CI ekle.
- İleri migration'larda şema nesnesi oluşturabilen her rol altında
  `ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` ayarını kurup
  test et; tek migration rolündeki bir defalık ayar diğer creator'ları kapsamaz.
- Aynı stream için sonraki-sıra, bayt-bayt aynı idempotent retry ve çelişkili retry
  durumlarını iki gerçek PostgreSQL oturumuyla yarış testine al.

Bu kapılar geçilene kadar migration production yetkilendirme servisi değil, entegrasyon
sözleşmesidir.

## Runtime rolleri ve yetkiler

Deployment rollerini bu migration dışında oluşturun:

- `ergenekon_acquisition_owner`: şema ve fonksiyonların dar yetkili `NOLOGIN` sahibi;
- `ergenekon_acquisition_migrator`: yalnız geçici DDL yetkisi;
- `ergenekon_acquisition_writer`: güvenilen doğrulama gateway'ine özel login; ve
- `ergenekon_acquisition_auditor`: read-only kanıt erişimi.

Her `SECURITY DEFINER` fonksiyonunun sahibi superuser veya runtime login'i değil, dar
yetkili `NOLOGIN` owner olmalıdır. Fonksiyonlar `search_path` değerini
`pg_catalog, ergenekon_acquisition, pg_temp` olarak sabitler ve güvenlik-kritik nesneleri
şema adıyla çağırır. Runtime rolleri `SUPERUSER`, `BYPASSRLS`, `CREATEROLE`,
`REPLICATION`, sahiplik veya doğrudan tablo-yazma yetkisi alamaz. `PUBLIC` şema, tablo,
fonksiyon, sequence veya domain erişimi almaz.

Deployment rolleri oluşturulduktan sonraki asgari writer yetkileri:

```sql
GRANT USAGE ON SCHEMA ergenekon_acquisition
    TO ergenekon_acquisition_writer;
GRANT USAGE ON TYPE
    ergenekon_acquisition.sha256_hex,
    ergenekon_acquisition.ed25519_signature_hex,
    ergenekon_acquisition.opaque_id
    TO ergenekon_acquisition_writer;
GRANT EXECUTE ON FUNCTION ergenekon_acquisition.append_acquisition_envelope(
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.opaque_id,
    bigint,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.sha256_hex,
    ergenekon_acquisition.sha256_hex,
    bigint,
    ergenekon_acquisition.sha256_hex,
    ergenekon_acquisition.sha256_hex,
    bigint,
    ergenekon_acquisition.sha256_hex,
    bigint,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.opaque_id,
    uuid,
    uuid,
    uuid,
    bigint,
    text,
    integer,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.ed25519_signature_hex
) TO ergenekon_acquisition_writer;
```

Writer'a doğrudan `INSERT`, `UPDATE`, `DELETE` veya `TRUNCATE` vermeyin. Gateway'i
kendine özel veritabanı login'i veya sertifikasıyla doğrulayın; çağıranın değiştirebildiği
custom session setting'i hiçbir zaman yetki kimliği saymayın.

## Bilerek kapsam dışında bırakılanlar

- provider/kaynak tanımları ve lisans kararları;
- adapter yetkilendirmesi ve imzalı toplayıcı-anahtarı kaydı;
- üretim nesne kaydı ve kaynak-kapsamlı RLS;
- dar ve kimliği doğrulanmış `lookup_existing_acceptance` API'si, güvenilen makbuz-nesnesi
  resolver'ı ve ayrı append-only doğrulama-girişimi denetim ilişkisi;
- normalize göstergeler, validation, allowlist ve revocation;
- yayın snapshot'ları, build lineage, dış imzalama ve TUF metadatası;
- retention ve imha akışları; ve
- imzalı doğrulayıcı makbuzu ile dış checkpoint yayını.

Bu katmanları migration 0001 kanıtını yeniden yazmadan forward-only migration'larla ekleyin.
Replay lookup için writer'a geniş tablo `SELECT` yetkisi vermeyin.
