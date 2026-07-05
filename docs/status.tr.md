# Ergenekon güncel geliştirme durumu

[English](status.en.md)

Son güncelleme: 6 Temmuz 2026

## Tamamlanan temel

- M0 mimari, tehdit modeli, yol haritası ve üçüncü taraf veri politikası.
- Rust workspace ve `core`, `protocol`, `agent`, `threat-db` crate sınırları.
- 64 KiB sınırlı, sürümlü ve oturum anahtarlı yerel IPC.
- Agent sağlık, dosya/dizin tarama ve etkin taramayı iptal komutları.
- Akış halinde SHA-256, dosya boyutu, dosya sayısı, dizin derinliği ve reparse point/symlink kontrolleri.
- Kesin SHA-256 eşleşmesi yapan bellek içi tehdit indeksi.

## Doğrulanan davranış

Windows yerel Agent süreci gerçek IPC üzerinden sağlık yanıtı vermiş ve depo
`README.md` dosyasını gerçekten taramıştır. Geliştirme veritabanı boş olduğu için
bu sonuç yalnızca hash hesaplandığını ve bilinen eşleşme olmadığını gösterir;
dosyanın güvenli olduğu iddia edilmez.

## Devam eden iş

- Ed25519 doğrulamalı, monoton sürümlü tehdit veritabanı paketi.
- Windows named pipe kullanıcı ACL'i ve eş süreç kimliği kontrolü.
- Agent yaşam döngüsünün Tauri tarafından yönetilmesi.
- Gerçek tarama akışının masaüstü arayüzüne bağlanması.

## Henüz koruma sağlamayan alanlar

Gerçek zamanlı koruma, otomatik karantina, firewall, VPN, bulut itibarı ve davranış
motoru henüz uygulanmamıştır.
