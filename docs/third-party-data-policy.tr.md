# Üçüncü taraf tehdit verisi politikası

[English](third-party-data-policy.en.md)

**30 Aralık 2026 kararı.** ClamAV, Nazar'ın yanında ayrı ve düşük yetkili bir program olarak
çalışır; motor Nazar'ın içine bağlanmaz. Bu, [yol haritasının](roadmap.tr.md) 1. aşamasında
değerlendirildi ve proje sahibi yazılı rapordan sonra aynı gün "devam" kararı verdi. Şimdilik
geliştirme derlemelerinde ve 31 Aralık 2026'dan beri, adı belli birkaç kişiye verilen, yayımlanmamış
bir deneme kurulumunda vardır; bu kurulum değiştirilmemiş resmî programları lisanslarıyla taşır.
Hiçbir sürümde üçüncü taraf motor yoktur. Bu karar, "Nazar üçüncü taraf motorlarını ürün motoru olarak
kullanmaz" kuralının yerini alır.

- **Bağımsızlık:** Motorlar değiştirilebilecek biçimde bağlanır; ClamAV kullanılamaz hale
  gelirse ürün ayakta kalmalıdır. Nazar'ın kendi imzalı veritabanı (`.etdb`) ve veri hattı
  ikinci, bağımsız hat olarak sürer.
- **İmzalar:** Nazar, ClamAV imzalarını yeniden dağıtmaz. İmzalar kullanıcının cihazında, resmî
  program `freshclam` ile resmî kaynaktan ve ancak kişi onay verdikten sonra indirilir; bkz.
  [imza güncellemeleri](engine-integration.tr.md#imza-güncellemeleri).

`.etdb` hattı için uygun kaynaklardan alınan hash, kural, metadata ve sınıflandırma
bilgileri kendi doğrulama ve derleme hattımızın girdileridir. Aşağıdaki kabul koşulları ve
depolama katmanları bu hat için geçerlidir.

Toplayıcı, builder, harici imzalama ve yayınlama sınırının tamamı
[tehdit verisi üretim hattında](threat-data-pipeline.tr.md) tanımlanır.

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
4. `release`: Nazar formatına derlenmiş ve çevrimdışı imzalanmış paket.

## Kaynak kuralları

- MalwareBazaar ve ThreatFox kimlik bilgileri istemciye konulmaz. Örnek kaynak kayıtları;
  ticari sağlayıcı sözleşmesi dahili saklama, dönüştürme, özgün/türetilmiş veriyi yeniden
  dağıtma, saklama süresi ve imzalı endpoint güncelleme paketlerinde teslimi açıkça
  kapsayana kadar devre dışı ve beklemede kalır.
- ClamAV `review_required`/`pending` durumunda kalır: seçilen materyal ve dağıtım modeli
  için ticari kullanım, türetilmiş gösterge, özgün veriyi yeniden dağıtma ve türetilmiş
  veriyi yeniden dağıtma hakları açıkça belgelenip onaylanmadan hiçbir ClamAV veritabanı
  kaydı yayına giremez. ClamAV motoru yalnız geliştirme derlemelerinde, ayrı bir program olarak
  çalışır; Nazar, ClamAV imzalarını yeniden dağıtmaz.
- YARA kuralının açık olması yeniden dağıtım için yeterli sayılmaz; her depo lisansı,
  kural-özelindeki override ve atıf yükümlülüğü ayrı izlenir.
- Lisansı belirsiz veya geri çekilemeyen veri yayın paketine giremez.

## Güncel edinme kararları

| Kaynak | Mühendislik kapısı | Gerekli işlem |
|---|---|---|
| [ClamAV imzaları](https://docs.clamav.net/manual/Signatures.html) | `pending_legal` | Cisco/Talos'tan veritabanı çıkarma ile özgün/türetilmiş veriyi yeniden dağıtma haklarını yazılı alın; motor lisansını veritabanı lisansı saymayın. |
| [MalwareBazaar](https://bazaar.abuse.ch/api/) ve [ThreatFox](https://threatfox.abuse.ch/api/) | `pending_contract` | Uygun ticari erişimi satın alın ve [sağlayıcı koşullarına](https://abuse.ch/terms-of-use/) açık OEM/endpoint yeniden-dağıtım maddesi ekletin. |
| [ReversingLabs YARA kuralları](https://github.com/reversinglabs/reversinglabs-yara-rules) | `conditional_review` | Deponun MIT bildirimini koruyun; doğrulamada kullanılan her örnek/veri kaynağını ayrıca lisanslayın. |
| [Neo23x0 signature-base](https://github.com/Neo23x0/signature-base) | `conditional_review` | DRL atıflarını ve kural bazındaki bütün lisans override'larını zorlayın. |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `oss_review` | GPLv2 dağıtım modeli onaylanana kadar proprietary birleşik kural paketine almayın. |

Bunlar kamuya açık sağlayıcı metinlerine dayalı varsayılan-red mühendislik durumlarıdır;
hukuki görüş veya imzalı sözleşme ve kayıtlı digest'inin yerine geçmez.

## Zararlı örnekler

Gerçek zararlı dosyalar bu kaynak kod deposunda tutulmaz. Araştırma ortamı;
ağ, erişim, saklama ve yok etme politikaları ayrı olan izole bir sistemdir.
