# Motor ve CLI bir repoda, ticari platform ayrı bir private repoda

Tarama motoru ve CLI (`baitwire`) ileride Apache-2.0 ile açık kaynak olacak; platform ticari kalacak. Bu yüzden platform ayrı bir private repoda geliştirilir ve motoru sürümlü bir paket olarak kullanır. CLI açıldığında ticari kodun yanlışlıkla açığa çıkma riski olmaz ve ikisi arasındaki sınır, motorun herkese açık arayüzü ve `results/v1` şeması olarak açıkça tanımlanmış olur.

## Considered Options

- **Monorepo:** geliştirme ve değişikliklerin birlikte yapılması kolaylaşırdı, ama CLI’ı açık kaynak yaparken geçmiş dahil ticari kodu ayırmak gerekirdi.
