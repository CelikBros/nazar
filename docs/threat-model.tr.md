# Ergenekon tehdit modeli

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
