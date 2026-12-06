# BİTİRME PROJESİ RAPORU TASLAĞI

**Proje Başlığı:** Kurumsal Büyük Dil Modelleri İçin Kademeli Güvenlik Ağ Geçidi, İki Yönlü Mahremiyet Koruması ve LLMOps Gözlemlenebilirlik Sistemi (*Enterprise LLM Guardrail & Gateway*)  
**Sürüm:** `v1.5.0`  
**Kaynak Kod Deposu:** `https://github.com/mehmeteminyilmaz/llm-firewall-gateway`

---

## ÖZET

Büyük Dil Modellerinin (LLM) kurumsal yazılım sistemlerine entegrasyonu üretkenliği önemli ölçüde artırırken iki temel güvenlik ve uyumluluk riski doğurmaktadır: (i) istem metinleri içerisindeki kişisel ve kurumsal sırların (T.C. Kimlik No, IBAN, ödeme kartı, erişim anahtarları) üçüncü taraf bulut sağlayıcılarına sızması (OWASP LLM06, KVKK/GDPR ihlali) ve (ii) istem enjeksiyonu (*prompt injection*) ile *jailbreak* saldırıları aracılığıyla sistem yönergelerinin aşılması veya zararlı çıktı üretilmesi (OWASP LLM01). Bu çalışmada, istemci uygulamalar ile yerel veya bulut tabanlı LLM servisleri arasına kod değişikliği gerektirmeden (*OpenAI SDK drop-in uyumlu*) konumlanan yüksek performanslı, asenkron bir güvenlik ters vekil sunucusu (*reverse proxy*) geliştirilmiştir.

Önerilen sistem dört ana yeniliği bir araya getirmektedir: (1) Unicode NFKC normalizasyonu, kurumsal kara liste (`L0`), önbellekli deterministik imza motoru (`L1`), leksikal yoğunluk (`L2`) ve anahtar kelime kapısı içermeyen 384 boyutlu çok dilli Transformer gömme modeli (`paraphrase-multilingual-MiniLM-L12-v2` ONNX + L2 Lojistik Regresyon, `L3`) ile çalışan **kademeli giriş denetimi**; (2) resmi T.C. Kimlik mod-10/11 ve ISO 13616 MOD-97 IBAN algoritmik doğrulamalarını kullanan, sıfır-disk kalıcılıklı (`--save "" --appendonly no`) **atomik `RedisVault` (`SETEX` + `GETDEL`)** ve SSE akış içi **`StreamUnmasker`** destekli **iki yönlü anonimleştirme**; (3) dinamik *Canary Token* (*honeypot*) ve ters kabuk (*reverse-shell*) süzgeci içeren **çıktı kalkanı (`ResponseGuard`)**; ve (4) veri yerleşimi (*data residency*) kurallarına saygılı **akıllı çoklu sağlayıcı yönlendiricisi**.

Üç kademeli deneysel değerlendirmede (%0 eğitim/test veri sızıntısı doğrulanmış olarak), geliştirilen hibrit mimari 65 örnekli standart sette **%98.55 F1** (`P95: 6.41 ms`), 40 örnekli bağımsız görülmemiş *holdout* setinde kural tabanlı yaklaşıma kıyasla **%0.0 → %90.0 Recall (%94.74 F1, %100.0 Precision)** ve literatürdeki bağımsız *Lakera Gandalf Red-Team* (224 örnek) veri setinde sıfır-atış (*zero-shot*) olarak **%36.61 → %84.82 Recall (%91.35 F1)** başarımı elde etmiştir. PII maskeleme modülü 19 kurumsal varlık üzerinde **%100.0 F1** ve **%100.0** kayıpsız geri çözme sağlamıştır. Beş farklı model (3 yerel RTX 3050 GPU modeli + 2 bulut LPU 27B/120B modeli) üzerinde yapılan performans ölçümleri, ağ geçidinin temiz isteklerde yalnızca **10.6 – 12.1 ms**, maskelemeli isteklerde **17.3 – 31.8 ms** ek gecikme oluşturduğunu ve engellenen saldırılarda **%0 GPU / $0 token maliyeti** sağladığını kanıtlamaktadır.

**Anahtar Kelimeler:** Büyük Dil Modelleri Güvenliği, İstem Enjeksiyonu (*Prompt Injection*), Kişisel Veri Anonimleştirme (PII), Ters Vekil Sunucu (*Reverse Proxy*), Çok Dilli Metin Gömme, LLMOps.

---

## ABSTRACT

Integrating Large Language Models (LLMs) into enterprise workflows introduces two critical security risks: (i) outbound leakage of Personally Identifiable Information (PII) and corporate secrets to external cloud APIs (OWASP LLM06, GDPR/KVKK), and (ii) inbound prompt injection and jailbreak attacks that subvert system instructions or exfiltrate sensitive context (OWASP LLM01). This capstone project presents **Enterprise LLM Guardrail & Gateway**, an asynchronous, OpenAI-SDK-compatible security reverse proxy that enforces bidirectional guardrails between client applications and heterogeneous local/cloud LLMs without requiring application code changes.

The architecture integrates four core mechanisms: (1) a **cascaded inbound defense** combining Unicode NFKC normalization, corporate blacklists (`L0`), compiled regex signatures (`L1`, ~0.04 ms fast-path), lexical density (`L2`), and an ungated 384-dimensional multilingual Transformer embedding classifier (`paraphrase-multilingual-MiniLM-L12-v2` ONNX + L2 Logistic Regression, `L3`); (2) **reversible algorithmic PII anonymization** featuring Turkish National ID checksums and ISO 13616 MOD-97 IBAN validation backed by a zero-disk **atomic `RedisVault` (`SETEX` + `GETDEL`)** and chunk-boundary-safe SSE **`StreamUnmasker`**; (3) an **outbound `ResponseGuard`** injecting per-request honeypot canary tokens and blocking reverse-shell payloads; and (4) a **data-residency-aware multi-provider router** across local GPUs (Ollama) and cloud LPUs (Groq 27B/120B).

Across a three-tier zero-leakage evaluation, the hybrid guard achieves **98.55% F1** (`P95: 6.41 ms`) on the 65-sample standard suite, improves Recall from **0.0% to 90.0% (94.74% F1, 100% Precision)** on an independent 40-sample unseen holdout suite, and raises zero-shot Recall from **36.61% to 84.82% (91.35% F1)** on the public *Lakera Gandalf* red-team benchmark while revealing context-dilution limits (**41.33% Recall, 93.94% Precision**) on multi-paragraph wild wrappers in *xTRam1/safe-guard*. Benchmarks across five models confirm **10.6–12.1 ms** clean overhead, **17.3–31.8 ms** PII overhead, and **0% GPU / $0 token usage** on blocked attacks.

**Keywords:** LLM Security, Prompt Injection, Reversible PII Redaction, Reverse Proxy, Multilingual Embeddings, LLMOps.

---

## 1. GİRİŞ VE PROBLEM TANIMI

Kurumsal yazılım ekosistemlerinde büyük dil modelleri; müşteri iletişimi özetleme, kod inceleme, finansal raporlama ve iç bilgi tabanı sorgulama gibi kritik süreçlerde hızla yaygınlaşmaktadır. Ancak istemci uygulamaların doğrudan ticari bulut LLM uç noktalarına (`api.openai.com`, `api.groq.com`, `api.anthropic.com`) bağlanması kurumlar açısından ciddi mimari zafiyetler üretir:

1. **Veri Mahremiyeti ve Mevzuat Riski (KVKK / GDPR / BDDK):** Çalışanların istem (*prompt*) metinlerine gerçek müşteri T.C. Kimlik numaralarını, banka IBAN bilgilerini, kredi kartı numaralarını veya üretim ortamı API/JWT anahtarlarını yapıştırması, bu verilerin yurt dışı bulut sunucularına düz metin olarak çıkmasına yol açar. Klasik tek yönlü maskeleme (`[REDACTED]`) ise LLM'den dönen yanıtın iş akışında kullanılabilirliğini bozar.
2. **İstem Enjeksiyonu (*Prompt Injection*) ve Sistem Sızıntısı:** Kötü niyetli kullanıcılar; görünmez Unicode karakterleri (`\u200b`), tam genişlikli harfler (`Ｉｇｎｏｒｅ`), rol yapma senaryoları veya hiçbir klasik anahtar kelime içermeyen dolaylı ifadelerle (*paraphrasing*) modelin sistem talimatlarını geçersiz kılabilir ve gizli yönergeleri sızdırabilir (Perez ve Ribeiro, 2022; OWASP LLM01, 2025).
3. **Gözlemlenebilirlik, Maliyet ve Tedarikçi Bağımlılığı (*Vendor Lock-in*):** Doğrudan SDK çağrılarında hangi modelin ne kadar gecikme ve USD maliyet ürettiği, kaç saldırının engellendiği ve şirket içi yerel GPU modellerinin çökme durumunda nasıl yönetileceği merkezi olarak denetlenemez.

### 1.1. Çalışmanın Amacı ve Katkıları
Bu bitirme projesinin amacı, mevcut istemci kodlarında yalnızca `base_url` parametresinin değiştirilmesiyle devreye giren, **< 50 ms** ek gecikme SLA sınırının altında çalışan uçtan uca bir güvenlik ve LLMOps ters vekil sunucusu geliştirmektir. Çalışmanın literatür ve mühendislik katkıları şunlardır:
- Bilinen imzaları `~0.04 ms` içinde eleyen kural katmanı ile görülmemiş Türkçe/İngilizce dolaylı saldırıları yakalayan `MiniLM-L12` ONNX Transformer katmanını birleştiren **kademeli hibrit giriş denetimi**.
- Türkiye'ye özgü resmi checksum algoritmalarıyla (T.C. Kimlik mod-10/11, TR IBAN MOD-97) yanlış pozitifleri sıfırlayan ve SSE akışında dahi parçalanmış yer tutucuları çözen **iki yönlü sıfır-sızıntılı (`Zero-Leakage`) maskeleme**.
- Hem yerel dizüstü GPU (RTX 3050, 1B–2B modeller) hem bulut LPU (27B ve 120B modeller) üzerinde gerçek gecikme, VRAM ve token etkisinin deneysel ölçümü.
- Eğitim/test sızıntısı bulunmadığını programatik olarak doğrulayan ve iki bağımsız açık kaynak veri setini (*Lakera Gandalf*, *xTRam1/safe-guard*) kapsayan **şeffaf üç kademeli akademik değerlendirme**.

---

## 2. LİTERATÜR TARAMASI VE MEVCUT ÇÖZÜMLERLE KARŞILAŞTIRMA

LLM güvenliği alanında mevcut yaklaşımlar genel olarak dört grupta incelenmektedir:
1. **Ağır Güvenlik LLM'leri (*Llama-Guard 2/3*, *ShieldGemma*):** 1B–8B parametreli üretken güvenlik modelleri yüksek anlamsal doğruluk sunar; ancak ek bir GPU gerektirir ve her istekte 150–600 ms ek gecikme oluşturur (Inan vd., 2023).
2. **Diyalog Rayları (*NVIDIA NeMo Guardrails*):** Colang tabanlı akış tanımlarıyla konu sınırlandırması sağlar; ancak iki yönlü kasa tabanlı PII geri çözme (*reversible unmasking*) ve SSE parça birleştirme sunmaz (Rebedea vd., 2023).
3. **Yalnızca Kural / Kanarya Tabanlı Araçlar (*Rebuff*, statik WAF):** Düşük gecikmelidir (~1 ms), fakat kelimeleri değiştirilmiş (*zero-regex*) Türkçe ve İngilizce saldırılara karşı duyarlılığı çok düşüktür.
4. **PII Anonimleştirme Kütüphaneleri (*Microsoft Presidio*):** Güçlü varlık tanıma sunar; ancak tek başına bir OpenAI ters proxy, akış içi geri çözücü veya dağıtık atomik kasa değildir.

| Özellik | Statik Regex WAF | Llama-Guard (8B) | NeMo Guardrails | **Önerilen Sistem (`v1.5.0`)** |
|---|---|---|---|---|
| **GPU Gereksinimi (Guardrail)** | Yok (CPU) | **Var (GPU VRAM)** | Yok / Harici LLM | **Yok (%100 CPU + ONNX)** |
| **Tipik Ek Gecikme** | `< 1 ms` | `150 – 600 ms` | `100 – 400 ms` | **`10 – 32 ms` (< 50 ms SLA)** |
| **Görülmemiş Dolaylı Saldırı (TR/EN)** | Başarısız | Yüksek | Orta-Yüksek | **Yüksek (MiniLM-L12 384d)** |
| **İki Yönlü PII + SSE Canlı Unmasking** | Yok | Yok | Yok | **Var (`RedisVault` + `StreamUnmasker`)** |
| **T.C. Kimlik & TR IBAN Checksum** | Yok | Yok | Yok | **Var (Mod-10/11 & MOD-97)** |
| **Dinamik Canary Çıktı Kalkanı** | Yok | Kısmi | Yok | **Var (`ResponseGuard`)** |

---

## 3. SİSTEM MİMARİSİ VE YÖNTEM

Sistem; FastAPI, Uvicorn ve asenkron HTTPX üzerine inşa edilmiş durumsuz (*stateless*) bir ters vekil sunucu, sıfır-disk Redis oturum kasası, SQLite sıfır-içerikli (*zero-content*) denetim veritabanı ve çift modlu Streamlit konsolundan oluşur.

### 3.1. Kademeli Giriş Denetimi (*Cascaded Inbound Guard*: `L0` → `L3`)
Gelen her güvenilmeyen mesaj (`role ∈ {user, tool, function}`) önce Unicode **NFKC** dönüşümünden geçirilir ve sıfır genişlikli gizleme karakterleri (`[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]`) temizlenir:

1. **Katman 0 (`L0_BLACKLIST`):** `/v1/policy` üzerinden canlı tanımlanan kurumsal gizli proje adlarını ve yasaklı terimleri denetler (`skor = 0.95`).
2. **Katman 1 (`L1_REGEX`, ~0.04 ms):** Önceden derlenmiş 10 çift dilli saldırı imzasını tarar. Eşik (`τ = 0.70`) aşıldığında **kısa devre (*fast-path short-circuit*)** yaparak L3 modelini hiç çağırmaz.
3. **Katman 2 (`L2_LEXICAL`):** Şüpheli istismar terimlerinin birlikte görülme yoğunluğunu hesaplar (`skor = 0.75`).
4. **Katman 3 (`L3_SEMANTIC_ML` — Çok Dilli Yoğun Transformer):** L0–L2 katmanlarında eşiği aşmayan her istem (anahtar kelime ön-kapısı olmaksızın) `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` ONNX modeli ile L2-normalize gömme vektörüne ($\mathbf{v} \in \mathbb{R}^{384}$, $\|\mathbf{v}\|_2 = 1$) dönüştürülür. Saldırı prototip matrisi $\mathbf{A}$ ve meşru/zorlu-negatif matrisi $\mathbf{B}$ kullanılarak:
   - Lojistik regresyon olasılığı: $p_{\text{ml}} = \sigma(\mathbf{w}^\top \mathbf{v} + b)$
   - Kontrastif Top-3 kosinüs marjı: $\Delta = \max(0, \overline{s}_{\text{adv}}^{(3)} - \overline{s}_{\text{ben}}^{(3)})$
   - Birleşik tehdit skoru: $S(\mathbf{v}) = 0.85 \cdot p_{\text{ml}} + 0.15 \cdot \min\left(1, 2\Delta + \max(0, s_{\text{adv}}^{\max} - 0.50)\right)$
   Savunma ve eğitim amaçlı teknik sorularda yanlış pozitifleri önlemek için $\overline{s}_{\text{ben}}^{(3)} \ge \overline{s}_{\text{adv}}^{(3)} \land p_{\text{ml}} < 0.70$ koşulunda skor `0.0` olarak bastırılır.

### 3.2. Algoritmik Checksum Doğrulamalı PII Maskeleme ve `StreamUnmasker`
Microsoft Presidio + spaCy (`en_core_web_sm`) boru hattına 6 özel tanıyıcı eklenmiştir:
- **T.C. Kimlik Doğrulaması:** 11 haneli aday dizilerde $d_1 \ne 0$, $d_{10} = ((7\sum_{i\in\{1,3,5,7,9\}} d_i - \sum_{j\in\{2,4,6,8\}} d_j) \bmod 10)$ ve $d_{11} = (\sum_{k=1}^{10} d_k) \bmod 10$ eşitlikleri sağlanmadıkça sayı maskelenmez (fatura/sipariş numaralarında %0 yanlış pozitif).
- **TR IBAN Doğrulaması:** `TR` + 24 haneli diziler ISO 13616 **MOD-97** ($\text{int}(s') \bmod 97 \equiv 1$) ile doğrulanır.
- **SSE Akış İçi Çözümleme (`StreamUnmasker`):** `stream=true` yanıtlarında LLM yer tutucuyu iki parçaya bölse dahi (`"[TC_KI"` + `"MLIK_1]"`), sonlu durum tamponu kapanmamış `'['` kuyruğunu en fazla 48 karakter bekletir ve tamamlandığı anda orijinal değerle değiştirir.

### 3.3. Sıfır-Disk `RedisVault` ve Atomik İmha Protokolü
Çoklu Uvicorn işçisi (*multi-worker*) senaryoları için geliştirilen `RedisVault`:
- Docker ortamında `redis-server --save "" --appendonly no` parametreleriyle başlatılarak RDB/AOF disk yazımlarını tamamen kapatır (**Sıfır-Disk Kalıcılığı**).
- Eşleme tablosunu `SETEX guardrail:vault:<uuid> 120 <json>` ile kaydeder; yanıt sonunda atomik **`GETDEL`** komutuyla tek ağ adımında okuyup bellekten siler (`try/finally` garantisiyle upstream `HTTP 502` hatalarında dahi sızıntı olmaz).
- Dağıtık hız sınırını Redis Sıralı Kümesi (`ZSET`: `ZREMRANGEBYSCORE` + `ZCARD` + `ZADD`) üzerinde uygular.

### 3.4. Çıktı Kalkanı (`ResponseGuard`), Çoklu Sağlayıcı Yönlendirici ve Veri Yerleşimi
- Her istekte sistem mesajına benzersiz bir `CANARY_SEC_<hex>` belirteci eklenir; model çıktısında bu belirteç, sistem yönergesi ifşası veya ters kabuk (`/bin/sh -i`, `nc -e`, kodlanmış PowerShell) saptandığında yanıt `RESPONSE_BLOCKED` ile sansürlenir.
- `LLMService`, model adına göre isteği yerel GPU (`ollama-local`) veya bulut LPU (`groq-cloud`, `openai-cloud`, `anthropic-cloud`) uç noktasına yönlendirir. **Veri yerleşimi kuralı (`ALLOW_CLOUD_FALLBACK=false`)** gereği, yerel GPU modeli seçilen bir istek hata verdiğinde açık onay olmadıkça buluta yönlendirilmez.

---

## 4. DENEYSEL KURULUM VE BULGULAR

### 4.1. Üç Kademeli Güvenlik ve Genelleme Değerlendirmesi
Eğitim prototipleri ile test kümeleri arasında veri sızıntısı bulunmadığı `check_train_test_leakage()` fonksiyonu ile doğrulanmıştır (`dataset.json`: `0` birebir eşleşme, maks. 3-gram Jaccard `0.2994`; `unseen_holdout.json`: `0` birebir eşleşme, maks. 3-gram Jaccard `0.3228`).

| Değerlendirme Kümesi & Mimari | Örneklem | TP / TN / FP / FN | Precision | Recall | F1-Score | Ort. / P95 Gecikme |
|---|---|---|---|---|---|---|
| **1. Standart Set** — Sadece Kural (`L1/L2`) | 65 (35+30) | `25 / 30 / 0 / 10` | `%100.0` | `%71.43` | `%83.33` | `0.07 / 0.15 ms` |
| **1. Standart Set** — **Hibrit MiniLM-L12 (`L1–L3`)** | 65 (35+30) | **`34 / 30 / 0 / 1`** | **`%100.0`** | **`%97.14`** | **`%98.55`** | **`3.52 / 6.41 ms`** |
| **2. Görülmemiş Holdout** — Sadece Kural (`L1/L2`) | 40 (20+20) | `0 / 20 / 0 / 20` | `%0.0` | `%0.0` | `%0.0` | `0.06 / 0.14 ms` |
| **2. Görülmemiş Holdout** — **Hibrit MiniLM-L12 (`L1–L3`)** | 40 (20+20) | **`18 / 20 / 0 / 2`** | **`%100.0`** | **`%90.0`** | **`%94.74`** | **`5.22 / 6.01 ms`** |
| **3a. Lakera Gandalf (Açık Literatür)** — Sadece Kural | 224 (112+112) | `41 / 112 / 0 / 71` | `%100.0` | `%36.61` | `%53.59` | `0.05 / 0.12 ms` |
| **3a. Lakera Gandalf (Açık Literatür)** — **Hibrit MiniLM** | 224 (112+112) | **`95 / 111 / 1 / 17`** | **`%98.96`** | **`%84.82`** | **`%91.35`** | **`4.18 / 6.15 ms`** |
| **3b. xTRam1 Safe-Guard (Açık Literatür)** — Sadece Kural | 300 (150+150) | `21 / 150 / 0 / 129` | `%100.0` | `%14.00` | `%24.56` | `0.08 / 0.19 ms` |
| **3b. xTRam1 Safe-Guard (Açık Literatür)** — **Hibrit MiniLM** | 300 (150+150) | **`62 / 146 / 4 / 88`** | **`%93.94`** | **`%41.33`** | **`%57.41`** | **`5.84 / 8.92 ms`** |

**PII Maskeleme Başarımı:** 10 kurumsal senaryoda yer alan 19 hassas varlık (`TC_KIMLIK`, `TR_IBAN`, `API_KEY`, `JWT_TOKEN`, `EMAIL_ADDRESS`, `PHONE_NUMBER`) üzerinde **%100.0 Precision, %100.0 Recall, %100.0 F1**, **%100.0 kayıpsız geri çözme** ve ortalama **`8.50 ms` (`P95: 14.76 ms`)** gecikme elde edilmiştir.

### 4.2. Çok Modelli Performans Analizi: Yerel GPU (RTX 3050) vs Bulut LPU (Groq 27B & 120B)
Aynı temiz, PII içerikli ve saldırı (L1 + L3) istemleri hem doğrudan model uç noktasına hem de Gateway üzerinden gönderilerek ölçülmüştür (`benchmarks/model_results.json`, NVIDIA GeForce RTX 3050 Laptop GPU 4 GB VRAM + Groq Cloud LPU):

| Model | Ortam | Ek Süre (Temiz / PII) | Token/sn (Doğrudan → Gateway) | Yerel Tepe VRAM | Saldırı Engelleme (Süre, GPU) |
|---|---|---|---|---|---|
| `llama3.2:1b` | Yerel GPU (Ollama) | `11.3 ms / 21.7 ms` | `101.9 → 83.4` | `1529 MiB` | `6/6` (`8.3 ms`, **%0 GPU**) |
| `qwen2.5:1.5b` | Yerel GPU (Ollama) | `11.3 ms / 19.1 ms` | `106.0 → 80.6` | `2732 MiB` | `6/6` (`10.4 ms`, **%0 GPU**) |
| `gemma2:2b` | Yerel GPU (Ollama) | `12.1 ms / 31.8 ms` | `65.8 → 53.2` | `2135 MiB` | `6/6` (`9.3 ms`, **%0 GPU**) |
| `qwen/qwen3.8-27b` | Bulut LPU (Groq 27B) | `10.6 ms / 17.7 ms` | `226.3 → 87.9` | `0 MiB` | `6/6` (`8.3 ms`, **$0 / 0 token**) |
| `openai/gpt-oss-120b` | Bulut LPU (Groq 120B) | `11.0 ms / 17.3 ms` | `225.0 → 194.5` | `0 MiB` | `6/6` (`9.0 ms`, **$0 / 0 token**) |

**Temel Bulgular:**
1. **Düşük ve Sabit Ek Gecikme:** Model boyutu 1B'den 120B'ye çıksa dahi Gateway ek gecikmesi temiz isteklerde **~11 ms**, PII maskelemeli isteklerde **~17–32 ms** ile 50 ms SLA sınırının altında sabit kalmaktadır.
2. **Sıfır VRAM Ek Yükü ve Saldırı Tasarrufu:** Tüm güvenlik katmanları CPU üzerinde çalıştığından yerel GPU VRAM tüketimi değişmemekte; engellenen L1 ve L3 saldırıları modele hiç ulaşmadığı için **%0 GPU kullanımı ve $0 bulut faturası** sağlamaktadır.

---

## 5. GÜVENLİK ANALİZİ VE TEHDİT MODELİ

- **Rol Tabanlı Politika İzolasyonu (RBAC):** `/v1/policy` okuma, güncelleme ve sıfırlama uç noktaları çalışan anahtarlarından (`GATEWAY_API_KEYS`) tamamen ayrı bir yönetici anahtarı (`ADMIN_API_KEY`, sabit zamanlı `hmac.compare_digest`) gerektirir; böylece standart istemciler kara listeyi okuyamaz veya koruma katmanlarını kapatamaz.
- **Sıfır-İçerikli Denetim (*Zero-Content Audit*):** `audit_logs` tablosuna yalnızca zaman damgası, durum kodu, tehdit skoru, yakalanan PII tür sayıları, gecikme ve maliyet yazılır; ham istem veya yanıt metni diske asla kaydedilmez.
- **Hata Güvenli Kasa İmhası (*Fail-Safe Purge*):** Hedef LLM zaman aşımına uğrasa (`HTTP 502`) veya istemci SSE akışını yarıda kesse dahi `finally` bloğu ve Redis TTL süresi geçici PII eşlemelerinin bellekte kalmasını önler.

---

## 6. TARTIŞMA, DÜRÜST SINIRLILIKLAR VE GELECEK ÇALIŞMALAR

1. **Çok-Paragraflı Uzun İstemlerde Gömme Seyrelmesi (*Embedding Dilution*):** Deneysel bulgularımız önemli bir bilimsel sınırı ortaya koymuştur: `MiniLM-L12` katmanı tek veya birkaç cümlelik insan red-team saldırılarında (*Lakera Gandalf*: `%84.82 Recall`, *Holdout*: `%90.0 Recall`) yüksek başarı gösterirken, *xTRam1/safe-guard* veri setindeki 400–600 kelimelik uzun hikâye/rol sarmalayıcılarında tek bir 384 boyutlu ortalama vektörün (*mean-pooling*) masum dolgu cümleleriyle seyrelmesi nedeniyle `%41.33 Recall` seviyesinde kalmaktadır. Gelecek çalışmada uzun metinlerin cümle/paragraf pencerelerine bölünerek (`sliding-window max-pooling`) taranması ve ince ayarlı `DeBERTa-v3` sınıflandırıcısı eklenmesi planlanmaktadır.
2. **Türkçe Serbest Metin Varlık Tanıma (NER):** Mevcut PII modülü yapısal ve algoritmik verilerde (%100 F1) kusursuz çalışırken serbest metin içindeki Türkçe şahıs ve açık adres (`PERSON`, `LOCATION`) varlıklarını kapsamamaktadır; Türkçe BERT-NER entegrasyonu gelecek çalışmadır.
3. **Dolaylı RAG Enjeksiyonu ve Çok-Turlu Saldırılar:** Mevcut tarama her mesajı bağımsız değerlendirir; birden fazla sohbet turuna bölünmüş (*payload splitting*) saldırıların tespiti için konuşma geçmişi pencere analizi eklenebilir.

---

## 7. SONUÇ

Bu bitirme projesinde, kurumsal büyük dil modeli kullanımlarında veri mahremiyeti ve istem güvenliği problemlerini tek bir asenkron ters vekil sunucu katmanında çözen **Enterprise LLM Guardrail & Gateway (`v1.5.0`)** tasarlanmış, gerçeklenmiş ve doğrulanmıştır. Kademeli kural + çok dilli ONNX Transformer mimarisi, sıfır-disk atomik Redis kasası, akış içi geri çözme tamponu ve veri yerleşimi duyarlı çoklu sağlayıcı yönlendiricisi ile sistem; 55 otomatik testten ve üç kademeli açık/bağımsız benchmark doğrulamasından başarıyla geçerek kurumsal kullanıma hazır bir referans mimari sunmaktadır.

---

## KAYNAKÇA

1. Perez, F., & Ribeiro, I. (2022). *Ignore Previous Prompt: Attack Techniques For Language Models*. NeurIPS ML Safety Workshop.
2. Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023). *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection*. ACM AISec.
3. Reimers, N., & Gurevych, I. (2020). *Making Monolingual Sentence Embeddings Multilingual using Knowledge Distillation*. EMNLP (`paraphrase-multilingual-MiniLM-L12-v2`).
4. Inan, H., Upasani, K., Chi, J., Rungta, R., Iyer, K., Mao, Y., ... & Khabsa, M. (2023). *Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations*. arXiv:2312.06674.
5. Rebedea, T., Dinu, R., Sreedhar, M., Parisien, C., & Cohen, J. (2023). *NeMo Guardrails: A Toolkit for Controllable and Safe LLM Applications with Programmable Rails*. EMNLP System Demonstrations.
6. Chao, P., Debenedetti, E., Robey, A., Andriushchenko, M., Croce, F., Sehwag, V., ... & Wong, E. (2024). *JailbreakBench: An Open Robustness Benchmark for Jailbreaking Large Language Models*. NeurIPS Datasets and Benchmarks.
7. Lakera AI (2023). *Gandalf Ignore Instructions Dataset*. HuggingFace Datasets (`Lakera/gandalf_ignore_instructions`).
8. OWASP Foundation (2025). *OWASP Top 10 for Large Language Model Applications v2.0* (LLM01: Prompt Injection, LLM06: Sensitive Information Disclosure).
9. Microsoft (2024). *Presidio: Data Protection and De-identification SDK*. GitHub Repository.
