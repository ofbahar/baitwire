# Runner ilk günden ayrı süreç, sonuçlar tek bir sürümlü sözleşmeyle

Self-hosted MVP’de bile Tarama’ları çalıştıran Runner, API’den ayrı bir süreç olarak çalışır ve işini API’den polling ile alır. Runner’ın ve CI’daki CLI’ın (`--upload`) platforma gönderdiği sonuç aynı sürümlü JSON şemasıdır (`results/v1`); platformun tek bir sonuç giriş noktası vardır. Amaç, Faz 3’teki hibrit modda (Runner müşteri ağında, kontrol düzlemi bizde) mimariyi bölmek zorunda kalmamak ve CLI ile platformun sonuçlarını birbirinden ayırmamak.

## Considered Options

- **Worker API ile aynı süreçte:** MVP daha hızlı çıkardı, ama hibrit moda geçerken iş dağıtımı ve kimlik doğrulama sonradan eklenmek zorunda kalırdı.
- **Runner’ın veritabanına doğrudan yazması:** daha az kod, ama müşteri ağındaki bir Runner’a veritabanı erişimi vermek kabul edilemez ve CLI yüklemesi ayrı bir yol olurdu.
