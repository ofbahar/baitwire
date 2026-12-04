# Hedef yapılandırması ekibin reposunda, platform sadece kimliği ve kopyasını tutar

Bir Hedef’in yapılandırması (URL, istek ve cevap biçimi, araç tanımları) ekibin kendi reposunda YAML olarak durur ve CI’daki CLI oradan okur. Platforma yükleme, Hedef’in kimliğini ve sırları çıkarılmış yapılandırmanın o anki kopyasını gönderir. Böylece yapılandırma uygulamanın koduyla birlikte sürümlenir ve incelenir, CI de platform erişilemese bile tarama yapabilir. Zamanlanmış ve platformdan elle başlatılan Taramalarda CI olmadığı için, bu Taramalar için yapılandırma ve sırlar platformda şifreli tutulur. Böylece bir Hedef’in iki yapılandırma kaynağı olabilir; her Tarama hangi kaynaktan geldiğini ve yapılandırma kopyasını saklar, repo ile platform arasındaki fark ekranda uyarı olarak gösterilir.

## Considered Options

- **Tek kaynak platform:** CLI yapılandırmayı platformdan çeker. Tutarlı olurdu, ama CI’ı platformun ayakta olmasına bağlar ve yapılandırma değişiklikleri kod incelemesinden geçmez.
