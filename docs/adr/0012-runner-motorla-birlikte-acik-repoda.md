# Runner motorla birlikte açık kaynak repoda

Müşteri ağında çalışıp platformdan iş alan Runner, motor paketinin bir komutu olarak (`baitwire runner`) bu repoda geliştirilir; ticari platform reposunda değil. Kurumlar kendi ağlarına kuracakları bileşenin kodunu inceleyebilir, bu da hibrit ve on-prem satışında güven sağlar. Runner ile platform arasındaki protokol, `results/v1` gibi açık bir sözleşme olur. Ticari değer platformun kendisinde kalır: geçmiş, regresyon, yetkilendirme, paket yönetimi, bildirimler.

## Considered Options

- **Runner platform reposunda:** protokol üzerinde tam kontrol sağlardı, ama müşteri ağına kapalı kaynak bir ajan kurdurmak olurdu.
