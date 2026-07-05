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
| Sahte tehdit veritabanı güncellemesi | Sabitlenmiş kök açık anahtar, paket imzası ve geri alma koruması |
| Veritabanının eski sürüme döndürülmesi | Monoton sürüm ve son bilinen iyi sürüm kaydı |
| Üçüncü taraf verisinin zehirlenmesi | Kaynak kökeni, karantina alanı, çoklu kaynak doğrulama ve geri çekme listesi |
| Yanlış pozitif nedeniyle veri kaybı | İlk aşamada yalnızca raporlama; geri alınabilir karantina olmadan silme yok |
| GUI tedarik zinciri saldırısı | Kilitli bağımlılıklar, denetim, uzak içerik yasağı ve dar Tauri capability |

## Gizlilik varsayımı

Yerel tarama varsayılandır. Dosya içeriği veya hash'i, kullanıcının açıkça
etkinleştirdiği ve belgelenmiş bir bulut özelliği olmadan cihazdan ayrılmaz.

## Kapsam dışı iddialar

İlk dikey dilim tam uç nokta koruması, sıfır-gün tespiti, otomatik temizleme,
firewall veya VPN sağlamaz. Arayüz bu özellikleri etkinmiş gibi göstermez.
