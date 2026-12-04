# Runner kayıt token'ıyla kaydolur, kendi dönen kimliğini alır

Admin, tek kullanımlık ve kısa süreli bir kayıt token'ı üretir. Runner bu token'la kaydolur ve kendine ait uzun ömürlü bir token alır; bu token sunucuda sadece hash olarak tutulur ve düzenli olarak döndürülür. Her Runner tek bir Organizasyon'a bağlıdır ve sadece o Organizasyon'un işlerini alabilir. Hedef secret'ları Runner'a kalıcı olarak verilmez, iş başına teslim edilir ve diske yazılmaz. Runner ile API arasındaki bağlantı her kurulumda TLS'tir.

Hibrit ve on-prem kurulumlarda Runner müşterinin ağındadır ve sadece dışarıya bağlantı açar; kurulumun bir komut ve bir token'la yapılabilmesi benimsenmesi için önemlidir. Kayıt token'ının tek kullanımlık olması, sızan bir kurulum komutunun sonradan kullanılamamasını sağlar.

## Considered Options

- **Baştan mTLS:** her Runner'a istemci sertifikası. Daha güçlü, ama sertifika üretme, yenileme ve iptal altyapısı gerektirir ve kurulumu zorlaştırır. On-prem için ileride seçenek olarak eklenebilir.
