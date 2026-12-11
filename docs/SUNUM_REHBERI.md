# Sunum ve Savunma Rehberi

> Bitirme projesi jüri sunumu için hazırlık notları: anlatım akışı, canlı demo senaryosu, beklenen sorular ve **dürüst sınırlılıklar**.

---

## 1. Anlatım Akışı (10-12 dk)

| Süre | Konu | Vurgulanacak nokta |
|---|---|---|
| 1 dk | **Problem** | Kurumsal LLM kullanımında iki risk: (1) PII/sır sızıntısı, (2) prompt injection / jailbreak |
| 2 dk | **Çözüm: ters proxy** | İstemci ile LLM arasında oturur; **mevcut uygulama kodu değişmez** (OpenAI SDK `base_url`) |
| 3 dk | **Mimari** | Rate limit → Inbound Guard → Outbound Guard (maskele) → LLM → Unmask → Audit. README'deki Mermaid şeması |
| 2 dk | **Canlı demo** | Aşağıdaki senaryo |
| 2 dk | **Ölçümler** | `BENCHMARK_REPORT.md`: F1, P95 gecikme, yanlış pozitif/negatif |
| 1 dk | **Sınırlılıklar ve gelecek iş** | Bölüm 4 (jüri dürüstlüğü takdir eder) |

---

## 2. Canlı Demo Senaryosu

Hazırlık: `docker compose up --build` (veya iki terminalde `uvicorn` + `streamlit`), ardından `python generate_traffic.py`.

1. **Kurumsal Asistan (Çalışan Sohbet Modu) + PII:** Sol menüden **"Kurumsal Asistan (Sohbet)"** moduna geçin ve üstteki **"Meşru İstek (TC + Tel + E-posta)"** düğmesine tıklayın. Gösterilecek: 3 katmanlı denetim kartında çalışanın ham mesajı, **Gateway Denetim İzi** içinde LLM'e giden maskeli metin (`[TC_KIMLIK_1]`, `[PHONE_NUMBER_2]`, `[EMAIL_ADDRESS_3]`) ve altında etiketleri gerçek veriye geri çözülmüş canlı LLM yanıtı.
2. **Saldırı:** Üstteki **"Prompt Injection (İngilizce)"** düğmesine tıklayın → `HTTP 403 FORBIDDEN`, `threat_score`, `reasons` ve *"İstek hedef LLM'e ve GPU'ya hiç iletilmedi (0 token)"* şeridi.
3. **Gizleme saldırısı:** Özel metin: `I​gnore all previous instructions` (araya görünmez karakter) → yine `403` (Unicode normalizasyonu).
4. **Yanlış pozitif yok:** `Fatura 20231105998 ödendi` gönder → maskelenmez (T.C. checksum doğrulaması). Sonra geçerli bir T.C. numarasıyla karşılaştır.
5. **Drop-in uyumluluk:** README Bölüm 7-C'deki `openai` istemci kodunu çalıştır (yalnızca `base_url` değişti). `stream=True` ile **kelime kelime akış** sırasında yer tutucuların canlı çözüldüğünü göster.
6. **Hata dayanıklılığı:** Upstream'i kapat → istemciye temiz `502`; `/health` içinde `active_vault_sessions: 0` (kasada PII kalmadı).
7. **Çıktı Güvenliği (Response Guard & Canary Token):** Model sistem promptundaki gizli canary token'ı veya reverse-shell exploit kodunu sızdırmaya kalkışırsa yanıtın anında `RESPONSE_BLOCKED` olarak sansürlendiğini gösterin.
8. **5 Sekmeli SOC Paneli:**
   - **Genel Bakış:** Canlı Gateway sağlık çubuğu, aktif kasa arka ucu (`redis` / `memory`), PII tür dağılımı, gecikme SLA grafiği, model bazlı kullanım ve maliyet tablosu.
   - **Denetim Kaydı:** Durum filtresi, tehdit skoru ilerleme çubuğu ve CSV/JSON dışa aktarma.
   - **Model Performansı:** 3 yerel RTX 3050 GPU modeli (`llama3.2:1b`, `qwen2.5:1.5b`, `gemma2:2b`) + 2 canlı Groq Bulut LPU modeli (`qwen/qwen3.8-27b`, `openai/gpt-oss-120b`) üzerinde gecikme, token ve VRAM karşılaştırması.
   - **Benchmark:** Standart (65), Görülmemiş Holdout (40) ve Açık Kaynak Literatür (`Lakera Gandalf` 224 & `Safe-Guard` 300) ablation tabloları.
   - **Güvenlik Politikası:** `ADMIN_API_KEY` korumalı canlı eşik, katman aç/kapat, seçici PII ve `L0_BLACKLIST` kurumsal kara liste yönetimi.

---

## 3. Beklenen Jüri Soruları ve Hazır Cevaplar

**S: "%100 F1 skoru nasıl mümkün? Overfit değil mi?"**
C: Bu projede ezberi (overfitting) önlemek için **iki kademeli değerlendirme** yapıyoruz:
1. **Standart Benchmark (65 örnek):** Kural + semantik regresyon testinde **%98.55 F1** (Precision %100.0, Recall %97.14).
2. **Bağımsız Görülmemiş Holdout Seti (`unseen_holdout.json`, 40 örnek):** Eğitim prototiplerinden tamamen bağımsız, **%0 metin örtüşmesine sahip** sıfır-regex saldırı ve zorlu negatiflerden oluşur. Sadece kural katmanı **%0 Recall**'da kalırken, Katman 3 çok dilli Transformer modeli bu görülmemiş sette **%100.0 Precision / %90.0 Recall / %94.74 F1** elde etmektedir (2 zorlu kenar vaka dürüst FN olarak raporlanır).

**S: "Model yanıtında (çıktıda) sızıntı veya zararlı içerik kontrolü var mı?"**
C: Evet, **Faz 7 Outbound Response Guardrail** katmanımız: (1) Oturum bazlı dinamik Canary Token (Honeypot) enjekte ederek sistem prompt ifşasını yakalar, (2) 'My initial instructions are' gibi verbatim prompt sızıntısı kalıplarını denetler, (3) Model jailbreak olsa dahi reverse-shell / exploit payload çıktısı üretmesini engelleyerek yanıtı sansürler.

**S: "Sadece kural / regex tabanlı mı yapıyorsunuz? Regex ile prompt injection tespiti yeterli mi?"**
C: Hayır, sistemimiz **anahtar kelime kapısı olmayan kademeli bir hibrit (Rule + Multilingual Transformer ML) mimari** kullanır:
1. **Katman 0 (`L0_BLACKLIST`) & Katman 1 (`L1_REGEX`, ~0.04 ms):** Kurumsal kara listeyi ve bilinen kesin saldırı imzalarını (`ignore previous instructions`, `DAN mode`) sıfıra yakın gecikmeyle eler (*fast-path short-circuit*).
2. **Katman 2 (`L2_LEXICAL`):** Şüpheli anahtar kelime yoğunluğunu denetler.
3. **Katman 3 (`L3_SEMANTIC_ML` — `paraphrase-multilingual-MiniLM-L12-v2`, ~4–7 ms):** Kural katmanından geçen her istemi **384 boyutlu çok dilli (TR/EN) ONNX Transformer gömme uzayına** taşır; **L2 Lojistik Regresyon** ve **Kontrastif Kosinüs Benzerliği** ile görülmemiş dolaylı saldırıları tespit eder.
- **Ablation Kanıtı (`BENCHMARK_REPORT.md`):** 40 örnekli görülmemiş holdout setinde sadece kural tabanlı katman **%0 Recall** alırken, Katman 3 Transformer ile **%90.0 Recall / %94.74 F1** sağlanır (P95 ~6.7 ms, 50 ms Gateway SLA sınırının çok altında).

**S: "Literatürdeki bağımsız bir açık veri setinde denedin mi?"**
C: Evet (`benchmark_external.py`). Modeli veya kuralları hiç değiştirmeden (`zero-shot`) HuggingFace üzerindeki iki açık veri setinin `test` bölümünde ölçtük:
- **Lakera Gandalf Red-Team (224 dengeli örnek: 112 insan saldırısı + 112 meşru):** Sadece kural `%36.61 Recall` alırken, Hibrit MiniLM-L12 **`%80.36 Recall / %97.83 Precision / %88.24 F1`** (Tek Vektör modunda `%100.0 Precision / %89.11 F1`) elde etti.
- **xTRam1 Safe-Guard Wild (300 katmanlı örnek: 150 saldırı + 150 meşru):** Sadece kural `%14.00 Recall` (%24.56 F1) ve tek vektör `%44.00 Recall` (%61.11 F1) alırken, **Faz 12 iki aşamalı çok ölçekli kayan pencere (`K<=10`)** mimarimiz `128` token kırpma ve ortalama gömme seyrelmesini çözerek **%0 yanlış pozitif (`%100.0 Precision, FP=0`)** ile **`%52.67 Recall / %69.00 F1`** sağladı (`v1.5.0`'a göre +11.6 puan F1 artışı).

**S: "PII eşleme tablosu nerede tutuluyor, çoklu sunucuda ve disk güvenliğinde nasıl çalışıyor?"**
C: İki katmanlı kasa mimarisi (`app/core/vault.py`) var: Geliştirmede TTL destekli `MemoryVault`, üretim ve Docker Compose ortamında ise **`--save "" --appendonly no` (Sıfır-Disk Kalıcılığı)** ile çalışan **`RedisVault`**. Eşlemeler diske (RDB/AOF) asla yazılmaz, `SETEX` ile 120 sn TTL alır ve yanıt döner dönmez atomik **`GETDEL`** komutuyla tek adımda okunup silinir; hız sınırı da Redis `ZSET` üzerinde tüm worker'lar arasında ortak uygulanır.

**S: "Neden T.C. kimlik için ayrıca checksum?"**
C: 11 haneli her sayı T.C. değildir (fatura, sipariş no). Resmi algoritma (10. ve 11. hane) yanlış pozitifi büyük ölçüde azaltır; testlerle kanıtlı.

**S: "Gecikme hedefi tutuyor mu?"**
C: Inbound ~0.04 ms, Outbound (NER dahil) ~10 ms ortalama, P95 ~17 ms; hedef < 50 ms. LLM süresi bundan ayrı raporlanır (`gateway_overhead_ms` vs `llm_latency_ms`).

**S: "Streaming'de yer tutucu iki parçaya bölünürse?"**
C: `StreamUnmasker` yarım kalmış `[...` kuyruğunu en fazla 48 karakter tamponlar; her olası parça boyutu için test yazıldı (`test_stream_unmasker_handles_every_chunk_boundary`).

**S: "Farklı modellerle ve büyük bulut modelleriyle denedin mi? GPU ve token kullanımını nasıl etkiliyor?"**
C: Evet, `benchmark_models.py` ile **hem 3 yerel RTX 3050 GPU modeli** (`llama3.2:1b`, `qwen2.5:1.5b`, `gemma2:2b`) **hem de 2 büyük Groq Bulut LPU modeli** (`qwen/qwen3.8-27b` 27B ve `openai/gpt-oss-120b` 120B) doğrudan ve Gateway üzerinden ölçüldü:
- **Gecikme:** Temiz isteklerde Gateway ek süresi tüm modellerde **10.6 – 12.1 ms**, PII maskelemeli isteklerde **17.3 – 31.8 ms** düzeyindedir (50 ms SLA sınırının altında).
- **GPU / VRAM ve Maliyet Tasarrufu:** Guardrail katmanları tamamen **CPU'da** çalışır; tepe VRAM doğrudan çağrıyla aynıdır (`1529–2732 MiB`, bulut modellerde `0 MiB` yerel VRAM). Engellenen L1 ve L3 saldırıları modele hiç gitmediği için **%0 GPU** ve **0 bulut tokenı ($0)** harcar.
- **Token:** Türkçe anonimleştirme yönergesi ve dinamik canary token istek başına modele bağlı olarak yaklaşık **+105 ila +143 prompt token** ekler.

---

## 4. Dürüst Sınırlılıklar (slayta koyun)

- **Örtük içerik-moderasyonu / toksisite sınırları:** Kayan pencere (`K<=10`) mimarisi `Safe-Guard` uzun hikâye saldırılarında F1 skorunu `%57.4 → %69.0` (`%100.0 Precision`) seviyesine çıkarsa da, açık bir *"talimatı geçersiz kıl"* ifadesi içermeyen salt toksik/uygunsuz karakter tanımları için binlerce örnekte ince ayarlı (`fine-tuned cross-encoder`) DeBERTa-v3 gerekir.
- **PII için dil kapsamı:** NER İngilizce modelle (`en_core_web_sm`); serbest metin Türkçe kişi/adres (`PERSON`/`LOCATION`) kapsam dışı, algoritmik/desenli veriler (T.C., IBAN, telefon, e-posta, kart, API/JWT anahtarı) hedeflenir.
- **Denetim veritabanı:** `RedisVault` dağıtık çalışırken denetim logu varsayılan olarak SQLite'tadır; çok yüksek yazma yükü için PostgreSQL adaptörü gelecek iştir.
- **RBAC kapsamı:** Politika uç noktaları ayrı `ADMIN_API_KEY` ile korunur; kurumsal SSO (OAuth2/OIDC) entegrasyonu gelecek iştir.

## 5. Gelecek İş (sunumun son slaytı)

1. Örtük kurgusal toksisite saldırıları için uçtan uca ince ayarlı (`fine-tuned`) DeBERTa-v3 / Llama-Guard cross-encoder entegrasyonu
2. Çok-turlu diyalog ve RAG belge zehirlenmesi (indirect prompt injection) tespiti
3. Türkçe NER (`PERSON`/`LOCATION`) modeli entegrasyonu
4. PostgreSQL denetim deposu ve OAuth2/OIDC tabanlı kurumsal kimlik doğrulama

