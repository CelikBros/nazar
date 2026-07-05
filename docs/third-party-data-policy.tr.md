# Üçüncü taraf tehdit verisi politikası

[English](third-party-data-policy.en.md)

Ergenekon, üçüncü taraf motorlarını ürün motoru olarak kullanmaz. Uygun kaynaklardan
alınan hash, kural, metadata ve sınıflandırma bilgileri kendi doğrulama ve derleme
hattımızın girdileridir.

## Kabul koşulları

Her kayıt aşağıdaki alanlar olmadan yayın veritabanına giremez:

- Kaynak adı ve kaynak kayıt kimliği.
- Alınma zamanı ve ilk/son görülme zamanı.
- Lisans veya kullanım koşulu kararı.
- Dönüştürme hattı sürümü.
- Güven düzeyi ve doğrulama kanıtı.
- Geri çekme ve kaynak kayıttan türetilmiş tüm veriyi bulma yeteneği.

## Ayrı depolama katmanları

1. `raw`: Kaynağın değiştirilmemiş cevabı; istemcilere dağıtılmaz.
2. `staged`: Şema ve lisans kontrollerinden geçen normalize kayıtlar.
3. `verified`: Otomatik ve gerektiğinde insan incelemesini geçen kayıtlar.
4. `release`: Ergenekon formatına derlenmiş ve çevrimdışı imzalanmış paket.

## Kaynak kuralları

- MalwareBazaar için API kimlik bilgileri istemciye konulmaz; ticari kullanım koşulları yayından önce doğrulanır.
- ClamAV verileri yalnızca izin verilen imza türleri ve kullanım koşulları için içe aktarılır; ClamAV motoru çalıştırılmaz.
- YARA kuralının açık olması yeniden dağıtım için yeterli sayılmaz; her kural kümesinin lisansı ayrı izlenir.
- Lisansı belirsiz veya geri çekilemeyen veri yayın paketine giremez.

## Zararlı örnekler

Gerçek zararlı dosyalar bu kaynak kod deposunda tutulmaz. Araştırma ortamı;
ağ, erişim, saklama ve yok etme politikaları ayrı olan izole bir sistemdir.
