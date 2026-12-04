# Özel Saldırı paketleri platformdaki editörde, CLI onları önbellekle çeker

Hedef yapılandırması ekibin reposunda dururken (bkz. 0004), Organizasyon’a özel Saldırı paketleri platformdaki editörde yazılır ve yayımlanan her sürüm değişmezdir. CI’daki CLI yayımlanmış sürümü platformdan çeker ve yerelde saklar; platform erişilemezse son çekilen sürümle tarama yapar. Paketleri güvenlik ekibinin uygulama ekiplerine merkezden dağıtabilmesi için platform kaynak alındı; önbellek, CI’ın platform kesintisinden etkilenmemesini sağlar. Repodaki YAML paketleri (`-p`) desteklenmeye devam eder.

## Considered Options

- **Editörden repoya dışa aktarım:** CI tamamen bağımsız kalırdı, ama her ekibin reposunda aynı paketin kopyaları birbirinden kopardı.
- **Sadece repodaki paketler:** en basit yol, ama MVP’de paket editörü isteniyor.
