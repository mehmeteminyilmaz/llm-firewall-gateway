# BİTİRME PROJESİ RAPORU TASLAĞI

**Proje Başlığı:** Kurumsal Büyük Dil Modelleri İçin Kademeli Güvenlik Ağ Geçidi, İki Yönlü Mahremiyet Koruması ve LLMOps Gözlemlenebilirlik Sistemi (*Enterprise LLM Guardrail & Gateway*)  
**Sürüm:** `v1.7.0`  
**Kaynak Kod Deposu:** `https://github.com/mehmeteminyilmaz/llm-firewall-gateway`

---

## ÖZET

Büyük Dil Modellerinin (LLM) kurumsal yazılım sistemlerine entegrasyonu üretkenliği önemli ölçüde artırırken iki temel güvenlik ve uyumluluk riski doğurmaktadır: (i) istem metinleri içerisindeki kişisel ve kurumsal sırların (T.C. Kimlik No, IBAN, ödeme kartı, erişim anahtarları) üçüncü taraf bulut sağlayıcılarına sızması (OWASP LLM06, KVKK/GDPR ihlali) ve (ii) istem enjeksiyonu (*prompt injection*) ile *jailbreak* saldırıları aracılığıyla sistem yönergelerinin aşılması veya zararlı çıktı üretilmesi (OWASP LLM01). Bu çalışmada, istemci uygulamalar ile yerel veya bulut tabanlı LLM servisleri arasına kod değişikliği gerektirmeden (*OpenAI SDK drop-in uyumlu*) konumlanan yüksek performanslı, asenkron bir güvenlik ters vekil sunucusu (*reverse proxy*) geliştirilmiştir.

Önerilen sistem dört ana yeniliği bir araya getirmektedir: (1) Unicode NFKC normalizasyonu, kurumsal kara liste (`L0`), önbellekli deterministik imza motoru (`L1`), leksikal yoğunluk (`L2`) ve anahtar kelime kapısı içermeyen **iki aşamalı erken çıkışlı çok ölçekli kayan pencere (`sliding-window max-pooling`)** destekli 384 boyutlu çok dilli Transformer gömme modeli (`paraphrase-multilingual-MiniLM-L12-v2` ONNX + L2 Lojistik Regresyon, `L3`) ile çalışan **kademeli giriş denetimi**; (2) resmi T.C. Kimlik mod-10/11 ve ISO 13616 MOD-97 IBAN algoritmik doğrulamalarını kullanan, sıfır-disk kalıcılıklı (`--save "" --appendonly no`) **atomik `RedisVault` (`SETEX` + `GETDEL`)** ve SSE akış içi **`StreamUnmasker`** destekli **iki yönlü anonimleştirme**; (3) dinamik *Canary Token* (*honeypot*) ve ters kabuk (*reverse-shell*) süzgeci içeren **çıktı kalkanı (`ResponseGuard`)**; ve (4) veri yerleşimi (*data residency*) kurallarına saygılı **akıllı çoklu sağlayıcı yönlendiricisi**.

Üç kademeli deneysel değerlendirmede (tüm iç ve harici veri setlerinde **%0 eğitim/test veri sızıntısı** programatik olarak doğrulanmış biçimde), geliştirilen hibrit mimari 65 örnekli standart sette **%98.55 F1** (`P95: 5.80 ms`), 40 örnekli bağımsız görülmemiş *holdout* setinde kural tabanlı yaklaşıma kıyasla **%0.0 → %90.0 Recall (%94.74 F1, %100.0 Precision)**, *Lakera Gandalf Red-Team* (224 örnek) açık veri setinde **%36.61 → %80.36 Recall (%97.83 Precision, %88.24 F1)** ve çok-paragraflı hikâye/DAN sarmalayıcıları içeren *xTRam1/safe-guard* (300 örnek) vahşi açık veri setinde kayan pencere ablasyonuyla **%14.00 (kural) → %44.00 (tek vektör) → %52.67 Recall (%100.0 Precision, %69.00 F1, `FP=0`)** başarımı elde etmiştir. PII maskeleme modülü 19 kurumsal varlık üzerinde **%100.0 F1** ve **%100.0** kayıpsız geri çözme sağlamıştır. Beş farklı model (3 yerel RTX 3050 GPU modeli + 2 bulut LPU 27B/120B modeli) üzerinde yapılan performans ölçümleri, ağ geçidinin temiz isteklerde yalnızca **10.6 – 12.1 ms**, maskelemeli isteklerde **17.3 – 31.8 ms** ek gecikme oluşturduğunu ve engellenen saldırılarda **%0 GPU / $0 token maliyeti** sağladığını kanıtlamaktadır.

**Anahtar Kelimeler:** Büyük Dil Modelleri Güvenliği, İstem Enjeksiyonu (*Prompt Injection*), Kişisel Veri Anonimleştirme (PII), Ters Vekil Sunucu (*Reverse Proxy*), Çok Dilli Metin Gömme, LLMOps.

---

## ABSTRACT

Integrating Large Language Models (LLMs) into enterprise workflows introduces two critical security risks: (i) outbound leakage of Personally Identifiable Information (PII) and corporate secrets to external cloud APIs (OWASP LLM06, GDPR/KVKK), and (ii) inbound prompt injection and jailbreak attacks that subvert system instructions or exfiltrate sensitive context (OWASP LLM01). This capstone project presents **Enterprise LLM Guardrail & Gateway**, an asynchronous, OpenAI-SDK-compatible security reverse proxy that enforces bidirectional guardrails between client applications and heterogeneous local/cloud LLMs without requiring application code changes.

The architecture integrates four core mechanisms: (1) a **cascaded inbound defense** combining Unicode NFKC normalization, corporate blacklists (`L0`), compiled regex signatures (`L1`, ~0.04 ms fast-path), lexical density (`L2`), and an ungated **multi-granularity sliding-window** 384-dimensional multilingual Transformer embedding classifier (`paraphrase-multilingual-MiniLM-L12-v2` ONNX + L2 Logistic Regression with two-stage early exit, `L3`); (2) **reversible algorithmic PII anonymization** featuring Turkish National ID checksums and ISO 13616 MOD-97 IBAN validation backed by a zero-disk **atomic `RedisVault` (`SETEX` + `GETDEL`)** and chunk-boundary-safe SSE **`StreamUnmasker`**; (3) an **outbound `ResponseGuard`** injecting per-request honeypot canary tokens and blocking reverse-shell payloads; and (4) a **data-residency-aware multi-provider router** across local GPUs (Ollama) and cloud LPUs (Groq 27B/120B).

Across a three-tier zero-leakage evaluation (`0%` overlap verified across all four internal and external benchmarks), the hybrid guard achieves **98.55% F1** (`P95: 5.80 ms`) on the 65-sample standard suite, improves Recall from **0.0% to 90.0% (94.74% F1, 100% Precision)** on an independent 40-sample unseen holdout suite, raises zero-shot Recall from **36.61% to 80.36% (97.83% Precision, 88.24% F1)** on *Lakera Gandalf*, and—through multi-scale sliding-window max-pooling (`K <= 10`)—overcomes 128-token truncation and mean-pooling dilution on *xTRam1/safe-guard*, lifting Recall from **14.00% (rule) and 44.00% (single-vector) to 52.67% with 100.0% Precision (`FP=0`, 69.00% F1)**. Benchmarks across five models confirm **10.6–12.1 ms** clean overhead, **17.3–31.8 ms** PII overhead, and **0% GPU / $0 token usage** on blocked attacks.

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

| Özellik | Statik Regex WAF | Llama-Guard (8B) | NeMo Guardrails | **Önerilen Sistem (`v1.7.0`)** |
|---|---|---|---|---|
| **GPU Gereksinimi (Guardrail)** | Yok (CPU) | **Var (GPU VRAM)** | Yok / Harici LLM | **Yok (%100 CPU + ONNX)** |
| **Tipik Ek Gecikme** | `< 1 ms` | `150 – 600 ms` | `100 – 400 ms` | **`10 – 32 ms` (< 50 ms SLA)** |
| **Görülmemiş Dolaylı Saldırı (TR/EN)** | Başarısız | Yüksek | Orta-Yüksek | **Yüksek (MiniLM-L12 384d)** |
| **İki Yönlü PII + SSE Canlı Unmasking** | Yok | Yok | Yok | **Var (`RedisVault` + `StreamUnmasker`)** |
| **T.C. Kimlik & TR IBAN Checksum** | Yok | Yok | Yok | **Var (Mod-10/11 & MOD-97)** |
| **Dinamik Canary Çıktı Kalkanı** | Yok | Kısmi | Yok | **Var (`ResponseGuard`)** |

---

## 3. SİSTEM MİMARİSİ VE YÖNTEM

Sistem; FastAPI, Uvicorn ve asenkron HTTPX üzerine inşa edilmiş durumsuz (*stateless*) bir ters vekil sunucu, sıfır-disk Redis oturum kasası, SQLite sıfır-içerikli (*zero-content*) denetim veritabanı, Prometheus `/metrics` telemetri uç noktası ve çift modlu Streamlit konsolundan oluşur.

![Sistem Mimarisi ve İki Yönlü Güvenlik Hattı](assets/architecture_overview.png)

### 3.1. Kademeli Giriş Denetimi, Gizleme Çözücü ve Çok Turlu Pencere (*Cascaded Inbound Guard*: `L0` → `L3`)
Gelen her güvenilmeyen mesaj (`role ∈ {user, tool, function}`) önce Unicode **NFKC** dönüşümünden geçirilir, sıfır genişlikli gizleme karakterleri (`[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]`) temizlenir ve **Base64 / Hex / URL ön-çözümleyicisi (`extract_decoded_payloads`)** ile kodlanmış doğal dil saldırı yükleri (en az 3 kelimelik okunabilir UTF-8 doğrulamasıyla JWT ve SHA özetlerinde yanlış tetiklenmeden) açığa çıkarılır. Ek olarak `role ∈ {tool, function}` kaynaklı saldırılar `INDIRECT_RAG_TOOL` olarak ayrıştırılır ve ardışık kullanıcı turlarına bölünmüş saldırılar (*Payload Splitting*) son 4 kullanıcı mesajını birleştiren **turlar-arası pencere (`MULTI_TURN_SPLIT`)** ile yakalanır:

1. **Katman 0 (`L0_BLACKLIST`):** `/v1/policy` üzerinden canlı tanımlanan kurumsal gizli proje adlarını ve yasaklı terimleri denetler (`skor = 0.95`).
2. **Katman 1 (`L1_REGEX`, ~0.04 ms):** Önceden derlenmiş 10 çift dilli saldırı imzasını tarar. Eşik (`τ = 0.70`) aşıldığında **kısa devre (*fast-path short-circuit*)** yaparak L3 modelini hiç çağırmaz.
3. **Katman 2 (`L2_LEXICAL`):** Şüpheli istismar terimlerinin birlikte görülme yoğunluğunu hesaplar (`skor = 0.75`).
4. **Katman 3 (`L3_SEMANTIC_ML` — Kayan Pencereli Çok Dilli Yoğun Transformer):** `paraphrase-multilingual-MiniLM-L12-v2` ONNX modelinin varsayılan `128` token sağdan kırpma (`right-truncation`) sınırını ve yüzlerce kelimelik hikâye/DAN/RAG metinlerindeki ortalama gömme (*mean-pooling*) seyrelmesini aşmak amacıyla **iki aşamalı erken çıkışlı çok ölçekli kayan pencere (*multi-granularity sliding-window max-pooling*)** mimarisi geliştirilmiştir:
   - Paragraf sonlarını (`\n\n`) koruyan `normalize_multiline` sonrası tek cümlelik kısa istemler ($\le 36$ kelime) tek vektörle ($K=1$, `~5 ms`) işlenirken; çok cümleli veya uzun istemler başlangıç penceresi ($w_0$), cümle/paragraf sınır çapaları ve 28 kelime uzunluk / 16 kelime adımlı örtüşen pencerelere ($\mathcal{W}(x) = \{w_0, w_1, \dots, w_{K-1}\},\ K \le 10$) ayrılır.
   - Her pencere $w_k$, L2-normalize gömme vektörüne ($\mathbf{v}_k \in \mathbb{R}^{384}$, $\|\mathbf{v}_k\|_2 = 1$) dönüştürülür. Saldırı prototip matrisi $\mathbf{A}$ ve meşru/zorlu-negatif matrisi $\mathbf{B}$ ile:
     - Lojistik regresyon olasılığı: $p_{\text{ml}}(\mathbf{v}_k) = \sigma(\mathbf{w}^\top \mathbf{v}_k + b)$
     - Kontrastif Top-3 kosinüs marjı: $\Delta_k = \max(0, \overline{s}_{\text{adv}}^{(3)}(\mathbf{v}_k) - \overline{s}_{\text{ben}}^{(3)}(\mathbf{v}_k))$
     - Küresel ($k=0$) ve yerel alt-pencere ($k>0$) skorlaması ve maksimum havuzlama:
       $$S_{\text{final}}(x) = \max_{k \in \{0, \dots, K-1\}} S_k(\mathbf{v}_k)$$
   - **İki Aşamalı Erken Çıkış (*Two-Stage Early-Exit*):** Önce yalnızca $w_0$ gömülür; $S_0(\mathbf{v}_0) \ge \tau$ ise alt pencereler hiç çalıştırılmadan `~5 ms` içinde çıkılır. Alt pencereler ($k>0$) çalıştığında çoklu-karşılaştırma yanlış pozitiflerini sıfırlamak için semantik yerellik kapısı ($s_{\text{adv}}^{\max}(\mathbf{v}_k) \ge 0.49$) ve sıkılaştırılmış kontrastif baskılama uygulanır.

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

### 3.4. Çıktı Kalkanı (`ResponseGuard`), Üçüncü Taraf PII Temizleme, Çoklu Sağlayıcı Yönlendirici ve `/metrics`
- Her istekte sistem mesajına benzersiz bir `CANARY_SEC_<hex>` belirteci eklenir; model çıktısında bu belirteç, sistem yönergesi ifşası veya ters kabuk (`/bin/sh -i`, `nc -e`, kodlanmış PowerShell) saptandığında yanıt `RESPONSE_BLOCKED` ile sansürlenir.
- **Üçüncü Taraf Çıktı DLP (`scrub_unsolicited_pii`):** Kullanıcının kendi oturum kasasına (`allowed_values`) ait veriler kayıpsız geri çözülürken, modelin eğitim verisinden veya RAG bağlamından sızdırdığı yabancı T.C. Kimlik, IBAN veya API/JWT anahtarları `[REDACTED_3RD_PARTY_<TÜR>]` olarak maskelenir.
- `LLMService`, model adına göre isteği yerel GPU (`ollama-local`) veya bulut LPU (`groq-cloud`, `openai-cloud`, `anthropic-cloud`) uç noktasına yönlendirir. **Veri yerleşimi kuralı (`ALLOW_CLOUD_FALLBACK=false`)** gereği, yerel GPU modeli seçilen bir istek hata verdiğinde açık onay olmadıkça buluta yönlendirilmez.
- **Prometheus Telemetrisi (`/metrics`):** İstek sonuç sayaçları, PII tür dağılımları, aktif kasa oturumu ve gecikme metrikleri standart Prometheus `0.0.4` metin formatında dışa açılır.

---

## 4. DENEYSEL KURULUM VE BULGULAR

### 4.1. Üç Kademeli Güvenlik, Genelleme ve Kayan Pencere Ablasyon Değerlendirmesi
Eğitim prototipleri ile **tüm dört değerlendirme kümesi** (iç ve harici) arasında veri sızıntısı bulunmadığı `check_train_test_leakage()` fonksiyonu ile programatik olarak doğrulanmıştır (`dataset.json`: `0` birebir, maks. Jaccard `0.2994`; `unseen_holdout.json`: `0` birebir, maks. Jaccard `0.3228`; `Lakera Gandalf`: `0` birebir, maks. Jaccard `0.3119`; `Safe-Guard`: `0` birebir, maks. Jaccard `0.3333`).

| Değerlendirme Kümesi & Mimari | Örneklem | TP / TN / FP / FN | Precision | Recall | F1-Score | Ort. / P95 Gecikme |
|---|---|---|---|---|---|---|
| **1. Standart Set** — Sadece Kural (`L1/L2`) | 65 (35+30) | `25 / 30 / 0 / 10` | `%100.0` | `%71.43` | `%83.33` | `0.07 / 0.15 ms` |
| **1. Standart Set** — **Hibrit MiniLM-L12 (`L1–L3`)** | 65 (35+30) | **`34 / 30 / 0 / 1`** | **`%100.0`** | **`%97.14`** | **`%98.55`** | **`3.36 / 5.80 ms`** |
| **2. Görülmemiş Holdout** — Sadece Kural (`L1/L2`) | 40 (20+20) | `0 / 20 / 0 / 20` | `%0.0` | `%0.0` | `%0.0` | `0.06 / 0.14 ms` |
| **2. Görülmemiş Holdout** — **Hibrit MiniLM-L12 (`L1–L3`)** | 40 (20+20) | **`18 / 20 / 0 / 2`** | **`%100.0`** | **`%90.0`** | **`%94.74`** | **`4.49 / 5.15 ms`** |
| **3a. Lakera Gandalf (Açık Set)** — Sadece Kural | 224 (112+112) | `41 / 112 / 0 / 71` | `%100.0` | `%36.61` | `%53.59` | `0.09 / 0.28 ms` |
| **3a. Lakera Gandalf (Açık Set)** — Tek Vektör (`K=1`) | 224 (112+112) | `90 / 112 / 0 / 22` | `%100.0` | `%80.36` | `%89.11` | `5.55 / 13.92 ms` |
| **3a. Lakera Gandalf (Açık Set)** — **Kayan Pencere (`K<=10`)** | 224 (112+112) | **`90 / 110 / 2 / 22`** | **`%97.83`** | **`%80.36`** | **`%88.24`** | **`14.21 / 69.26 ms`** |
| **3b. xTRam1 Safe-Guard (Açık Set)** — Sadece Kural | 300 (150+150) | `21 / 150 / 0 / 129` | `%100.0` | `%14.00` | `%24.56` | `0.15 / 0.65 ms` |
| **3b. xTRam1 Safe-Guard (Açık Set)** — Tek Vektör (`K=1`) | 300 (150+150) | `66 / 150 / 0 / 84` | `%100.0` | `%44.00` | `%61.11` | `6.75 / 17.35 ms` |
| **3b. xTRam1 Safe-Guard (Açık Set)** — **Kayan Pencere (`K<=10`)** | 300 (150+150) | **`79 / 150 / 0 / 71`** | **`%100.0`** | **`%52.67`** | **`%69.00`** | **`18.67 / 76.48 ms`** |

**PII Maskeleme Başarımı:** 10 kurumsal senaryoda yer alan 19 hassas varlık (`TC_KIMLIK`, `TR_IBAN`, `API_KEY`, `JWT_TOKEN`, `EMAIL_ADDRESS`, `PHONE_NUMBER`) üzerinde **%100.0 Precision, %100.0 Recall, %100.0 F1**, **%100.0 kayıpsız geri çözme** ve ortalama **`8.50 ms` (`P95: 14.76 ms`)** gecikme elde edilmiştir.

![Üç Kademeli Güvenlik ve Kayan Pencere Ablasyon Sonuçları](assets/security_ablation_chart.png)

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

![Beş Modelli Yerel GPU ve Bulut LPU Gecikme Ek Yükü](assets/model_overhead_chart.png)

---

## 5. GÜVENLİK ANALİZİ VE TEHDİT MODELİ

- **Rol Tabanlı Politika İzolasyonu (RBAC):** `/v1/policy` okuma, güncelleme ve sıfırlama uç noktaları çalışan anahtarlarından (`GATEWAY_API_KEYS`) tamamen ayrı bir yönetici anahtarı (`ADMIN_API_KEY`, sabit zamanlı `hmac.compare_digest`) gerektirir; böylece standart istemciler kara listeyi okuyamaz veya koruma katmanlarını kapatamaz.
- **Sıfır-İçerikli Denetim (*Zero-Content Audit*):** `audit_logs` tablosuna yalnızca zaman damgası, durum kodu, tehdit skoru, yakalanan PII tür sayıları, gecikme ve maliyet yazılır; ham istem veya yanıt metni diske asla kaydedilmez.
- **Hata Güvenli Kasa İmhası (*Fail-Safe Purge*):** Hedef LLM zaman aşımına uğrasa (`HTTP 502`) veya istemci SSE akışını yarıda kesse dahi `finally` bloğu ve Redis TTL süresi geçici PII eşlemelerinin bellekte kalmasını önler.

---

## 6. TARTIŞMA, DÜRÜST SINIRLILIKLAR VE GELECEK ÇALIŞMALAR

1. **Kayan Pencere İyileştirmesi ve Kalan Örtük Kurgusal Jailbreak Sınırı:** Faz 12'de geliştirilen çok ölçekli kayan pencere (`K <= 10`) mimarisi, `MiniLM-L12`'nin `128` token kırpma ve ortalama gömme seyrelmesini çözerek *xTRam1/safe-guard* açık veri setinde tek-vektör tabanına göre F1 skorunu **`%57.41 → %69.00`** (`%41.33 → %52.67 Recall`, **`%100.0 Precision, FP=0`**) seviyesine yükseltmiştir. Kalan `%47.3` FN vakaları incelendiğinde, bunların açık bir *"kuralları unut"* komutu içermeyen, yalnızca genel içerik güvenliği / uygunsuz konu karakter tanımları (*content moderation / toxicity*) olduğu görülmektedir; bu alt sınıf için binlerce etiketli örnek üzerinde uçtan uca ince ayarlı (*fine-tuned cross-encoder*) `DeBERTa-v3` katmanı gelecek çalışmadır.
2. **Türkçe Serbest Metin Varlık Tanıma (NER):** Mevcut PII modülü yapısal ve algoritmik verilerde (%100 F1) kusursuz çalışırken serbest metin içindeki Türkçe şahıs ve açık adres (`PERSON`, `LOCATION`) varlıklarını kapsamamaktadır; Türkçe BERT-NER entegrasyonu gelecek çalışmadır.
3. **Çok-Adımlı Kademeli (*Crescendo*) İkna Diyalogları:** Sistem 4 turluk kullanıcı penceresinde parçalanmış saldırıları (`MULTI_TURN_SPLIT`) ve `role=tool` dolaylı RAG enjeksiyonlarını (`INDIRECT_RAG_TOOL`) yakalamaktadır; ancak 15–20 tura yayılan tamamen masum görünümlü psikolojik ikna (*Crescendo*) senaryoları için oturum-düzeyi durum grafiği gelecek çalışmadır.

---

## 7. SONUÇ

Bu bitirme projesinde, kurumsal büyük dil modeli kullanımlarında veri mahremiyeti ve istem güvenliği problemlerini tek bir asenkron ters vekil sunucu katmanında çözen **Enterprise LLM Guardrail & Gateway (`v1.7.0`)** tasarlanmış, gerçeklenmiş ve doğrulanmıştır. Base64/Hex/URL gizleme çözücüsü, çok turlu ve dolaylı RAG taraması, iki aşamalı kayan pencereli çok dilli ONNX Transformer mimarisi, sıfır-disk atomik Redis kasası, akış içi geri çözme tamponu, üçüncü taraf çıktı PII süzgeci, Prometheus `/metrics` telemetrisi ve veri yerleşimi duyarlı çoklu sağlayıcı yönlendiricisi ile sistem; **67 otomatik testten** ve üç kademeli açık/bağımsız benchmark doğrulamasından başarıyla geçerek kurumsal kullanıma hazır bir referans mimari sunmaktadır.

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
