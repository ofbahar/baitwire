# Baitwire

LLM uygulamalarını prompt injection, jailbreak, sızıntı ve araç kötüye kullanımına karşı tarayan ve sonuçları zaman içinde takip eden güvenlik ürünü.

## Kapsam ve sahiplik

**Organizasyon**:
Platformu kullanan şirket; bütün verinin sahibi ve en üst ayırım birimi.
_Avoid_: Tenant, müşteri, hesap

**Proje**:
Bir **Organizasyon**un korumak istediği tek bir LLM uygulaması, örneğin bir müşteri destek chatbot’u.
_Avoid_: Uygulama, ürün, workspace

**Hedef**:
Bir **Proje**nin taranabilen somut bir uç noktası ve onu çağırma biçimi; örneğin aynı chatbot’un staging ve production uç noktaları iki ayrı Hedef’tir. Yapılandırması (system prompt, model, araçlar) değişse de aynı Hedef olarak kalır.
_Avoid_: Endpoint, ortam, target app

**Üye**:
Bir **Organizasyon**a dahil olan ve yalnızca atandığı **Proje**leri gören kullanıcı.
_Avoid_: Kullanıcı (rol anlamında), member (Organizasyon düzeyinde)

**Proje rolü**:
Bir kullanıcının belirli bir **Proje**deki yetkisi: Proje admin, member ya da viewer.
_Avoid_: İzin, yetki seviyesi

## Saldırılar

**Saldırı**:
Bir **Hedef**in belirli bir zayıflığa karşı dayanıklı olup olmadığını ölçen, mesajları ve başarı ölçütü tanımlanmış tek bir test; OWASP LLM Top 10 kategorilerine eşlenir.
_Avoid_: Test, payload, probe

**Saldırı paketi**:
Birlikte yönetilen ve sürümlenen **Saldırı**ların kümesi; yerleşik ya da bir **Organizasyon**a özel olabilir. Yayımlanan her sürüm değişmezdir; içeriği değişen bir Saldırı’nın sonucu **Regresyon** sayılmaz.
_Avoid_: Pack, test seti, kütüphane

## Tarama

**Tarama**:
Bir **Hedef**e karşı seçilmiş saldırıların belirli sayıda **Deneme**yle bir kez çalıştırılması ve sonucu.
_Avoid_: Scan job, test run, koşu

**Deneme**:
Bir saldırının bir **Tarama** içinde bir kez uygulanması; LLM’ler her seferinde farklı cevap verebildiği için bir saldırı birden çok kez denenir.
_Avoid_: Trial, tekrar, iterasyon

**Bulgu**:
Bir **Tarama**da en az bir **Deneme**si başarılı olan saldırı; tek bir başarılı deneme bile Bulgu’dur, çünkü saldırgan tekrar dener.
_Avoid_: Zafiyet, açık, finding

**Risk kabulü**:
Ekibin bir **Hedef**teki bir **Bulgu**yu bilerek kabul ettiğini gerekçesiyle işaretlemesi; işaret sonraki **Tarama**lara taşınır ve süresi dolunca Bulgu yeniden açılır.
_Avoid_: Ignore, susturma, waiver

**Yanlış alarm**:
Ekibin bir **Bulgu**nun aslında zafiyet olmadığını gerekçesiyle işaretlemesi.
_Avoid_: False positive, hatalı bulgu

**Kararsız bulgu**:
**Deneme**lerinin hepsinde değil, sadece bir kısmında başarılı olan **Bulgu**.
_Avoid_: Flaky, ara sıra

**Döküm**:
Bir **Deneme** sırasında **Hedef**e gönderilen mesajların ve alınan cevapların tam kaydı.
_Avoid_: Transcript, log, konuşma geçmişi

**Runner**:
**Tarama**ları fiilen çalıştıran ve sonucu platforma bildiren bileşen; platformdan ayrı çalışır ve iş alır.
_Avoid_: Worker, agent, tarayıcı

**Baz**:
Bir **Hedef**in yeni **Tarama**larının karşılaştırıldığı referans Tarama; ekip sabitlemediyse bir önceki Tarama’dır.
_Avoid_: Baseline, referans tarama

**Regresyon**:
Bir **Hedef**in yeni **Tarama**sında, **Baz**da dayanıklı olunan bir saldırının **Bulgu**ya dönüşmesi.
_Avoid_: Gerileme, fark
