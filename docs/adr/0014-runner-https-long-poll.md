# Runner işleri HTTPS long-poll ile alır

Runner `GET /api/v1/runner/jobs/next` isteğini açık tutar; iş varsa hemen, yoksa yaklaşık 30 saniye sonra boş döner ve istek tekrarlanır. Tarama sırasında ilerleme heartbeat ile bildirilir, sonuç `results/v1` olarak gönderilir. Bağlantı her zaman Runner'dan dışarıya doğrudur; kurumsal proxy ve güvenlik duvarlarından geçer, sunucuda mesaj kuyruğu gibi ek bir bileşen gerekmez.

## Considered Options

- **WebSocket:** gerçek zamanlı ve iki yönlü; ama kurumsal proxy'lerde sorun çıkarabilir ve bağlantı yönetimi daha karmaşık.
- **Kısa aralıklı polling:** en basit yol; ama gereksiz istek ve iş başlangıcında gecikme.
