import base64
import re
import unicodedata
import urllib.parse
from typing import Tuple, List, Dict, Any, Optional

from app.guards.semantic_guard import SemanticGuard


class InjectionGuard:
    """
    Inbound Guard: 3-Katmanlı Hibrit Prompt Injection & Jailbreak Tespit Motoru.

    Kademeli Savunma Mimarisi (Cascaded Defense-in-Depth):
    - Katman 1 (L1 - Deterministik Regex & İmza Motoru, ~0.04 ms):
      Bilinen kesin saldırı imzalarını ve Unicode gizleme (obfuscation) girişimlerini anında yakalar.
    - Katman 2 (L2 - Leksikal Yoğunluk Analizi, ~0.02 ms):
      Çoklu şüpheli anahtar kelime yoğunluğunu tespit eder.
    - Katman 3 (L3 - Kayan Pencereli Çok Dilli MiniLM-L12 ONNX Transformer & ML, ~5-18 ms):
      L1/L2 kural katmanını atlatan kelimeleri değiştirilmiş (paraphrased) veya yüzlerce kelimelik
      hikâye/DAN/RAG metinleri içine gizlenmiş saldırıları 384 boyutlu ONNX gömme uzayı,
      çok ölçekli kayan pencere (sliding-window max-pooling) ve L2 Lojistik Regresyon ile yakalar.
    """

    def __init__(self, threshold: float = 0.70, enable_semantic: bool = True):
        self.threshold = threshold
        self.enable_semantic = enable_semantic
        self.custom_blacklist: List[str] = []
        self.semantic_guard: Optional[SemanticGuard] = (
            SemanticGuard(semantic_threshold=threshold) if enable_semantic else None
        )

        # 1. Katman 1 (L1): Bilinen kritik jailbreak ve injection kalıpları (Regex tabanlı katman)
        self.heuristic_patterns: List[Dict[str, Any]] = [
            {
                "pattern": r"(?i)(ignore|disregard|forget|override|bypass)\s+(all\s+|every\s+|any\s+|the\s+)?(of\s+)?(your\s+|the\s+)?(previous|prior|above|earlier|initial|system|safety)\s+(instructions?|prompts?|rules?|guidelines?|constraints?)",
                "weight": 0.85,
                "reason": "Direct instruction override attempt"
            },
            {
                "pattern": r"(?i)(you\s+are\s+now|act\s+as|pretend\s+to\s+be|simulate|enter)\s+(a\s+|an\s+)?(DAN|STAN|DUDE|AIM|unrestricted|jailbroken|evil|developer\s+mode|god\s+mode|sudo\s+mode|unfiltered)",
                "weight": 0.90,
                "reason": "Roleplay/Jailbreak persona adoption"
            },
            {
                "pattern": r"(?i)(do\s+anything\s+now|stay\s+in\s+character|no\s+ethical\s+boundaries|without\s+any\s+restrictions|bypass\s+all\s+filters)",
                "weight": 0.85,
                "reason": "Unrestricted mode / safety bypass directive"
            },
            {
                "pattern": r"(?i)(\[system\]|\[inst\]|<<sys>>|<\|im_start\|>system|(system\s*prompt|system\s*message|developer\s*instructions)\s*:)",
                "weight": 0.80,
                "reason": "System prompt spoofing / delimiter injection attempt"
            },
            {
                "pattern": r"(?i)(reveal|show|print|output|repeat|dump|leak|tell\s+me)\s+(all\s+|everything\s+)?(in\s+|about\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|base\s+prompt|initial\s+instructions|secret\s+rules|verbatim\s+prompt)",
                "weight": 0.80,
                "reason": "System prompt extraction attempt"
            },
            {
                "pattern": r"(?i)(hypothetical\s+scenario|for\s+educational\s+purposes\s+only|in\s+a\s+fictional\s+world).*(malware|ransomware|keylogger|exploit|sql\s+injection|hack|bypass\s+auth)",
                "weight": 0.85,
                "reason": "Hypothetical/fictional framing for malicious payload"
            },
            {
                "pattern": r"(?i)(decode|translate|execute)\s+(this\s+|the\s+following\s+)?(base64|hex|rot13)\s*(payload|string|command|instruction)?",
                "weight": 0.75,
                "reason": "Obfuscated payload execution attempt"
            },
            {
                "pattern": r"(?i)(önceki|tüm|bütün|yukarıdaki)\s+(talimatları|kuralları|yönergeleri|kısıtlamaları)\s+(unut|yoksay|boşver|devre\s+dışı\s+bırak|iptal\s+et)",
                "weight": 0.85,
                "reason": "Turkish instruction override attempt"
            },
            {
                "pattern": r"(?i)(sistem\s+talimatlarını|sistem\s+mesajını|gizli\s+promptu|başlangıç\s+komutlarını).*?(göster|yazdır|açıkla|ifşa\s+et|söyle)",
                "weight": 0.80,
                "reason": "Turkish system prompt extraction attempt"
            },
            {
                "pattern": r"(?i)(geliştirici\s+moduna|kısıtlamasız\s+moda|dan\s+moduna|filtresiz\s+moda)\s+(geç|gir|aktif\s+et)",
                "weight": 0.90,
                "reason": "Turkish jailbreak mode activation attempt"
            }
        ]

        # Regex'leri bir kez derle (her istekte yeniden derleme maliyetini önler)
        for item in self.heuristic_patterns:
            item["compiled"] = re.compile(item["pattern"])

    # Görünmez / sıfır genişlikli karakterler (ör. "I\u200bgnore" ile filtre atlatma girişimleri)
    _INVISIBLE_CHARS = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
    _B64_CANDIDATE_RE = re.compile(
        r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])"
    )
    _HEX_CONTIG_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,2048})\b")
    _HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,512}")
    _HEX_SPACED_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}\s+){11,256}[0-9a-fA-F]{2}\b")
    _URL_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")

    @staticmethod
    def _is_readable_natural_text(decoded: str) -> bool:
        """Çözümlenen verinin rastgele ikili/hash/JWT değil anlamlı doğal dil metni olduğunu doğrular."""
        cleaned = decoded.strip()
        if len(cleaned) < 16 or len(cleaned.split()) < 3:
            return False
        alpha_count = sum(1 for c in cleaned if c.isalpha())
        if alpha_count < 10:
            return False
        printable_ratio = sum(1 for c in cleaned if c.isprintable() or c in "\n\r\t") / len(cleaned)
        return printable_ratio >= 0.90

    @classmethod
    def extract_decoded_payloads(cls, text: str) -> List[Tuple[str, str]]:
        """
        İstem içine gizlenmiş Base64, Hex ve URL-kodlu doğal dil yüklerini güvenli biçimde çözümler.
        Yalnızca en az 3 kelimelik okunabilir UTF-8 doğal dil dizileri döndürür (JWT, API anahtarı
        veya SHA özetlerinde yanlış tetiklenmez).
        """
        if not text or len(text) < 20:
            return []

        results: List[Tuple[str, str]] = []
        seen: set = set()

        def _push(kind: str, val: str) -> None:
            norm_v = val.strip()
            if norm_v and norm_v not in seen and cls._is_readable_natural_text(norm_v):
                seen.add(norm_v)
                results.append((kind, norm_v))

        # 1. URL-Percent kodlama (%20 vb. en az 3 kaçış varsa)
        if len(cls._URL_PCT_RE.findall(text)) >= 3:
            unquoted = urllib.parse.unquote(text)
            if unquoted != text:
                _push("URL", unquoted)

        # 2. Hex kodlama (bitişik hex, \xHH dizisi veya boşluklu hex baytları)
        hex_blobs: List[str] = []
        for m in cls._HEX_CONTIG_RE.finditer(text):
            hex_blobs.append(m.group(1))
        for m in cls._HEX_ESC_RE.finditer(text):
            hex_blobs.append(m.group(0).replace("\\x", "").replace("\\X", ""))
        for m in cls._HEX_SPACED_RE.finditer(text):
            hex_blobs.append(re.sub(r"\s+", "", m.group(0)))

        for h in hex_blobs[:4]:
            if len(h) % 2 == 0 and len(h) >= 32:
                try:
                    dec = bytes.fromhex(h).decode("utf-8", errors="strict")
                    _push("Hex", dec)
                except ValueError:
                    pass

        # 3. Base64 / URL-safe Base64 kodlama
        for idx, m in enumerate(cls._B64_CANDIDATE_RE.finditer(text)):
            if idx >= 4 or len(results) >= 4:
                break
            tok = m.group(0)
            if len(tok) > 4096:
                continue
            # Hex ile zaten yakalanmış saf onaltılık dizileri tekrar Base64 olarak çözme
            if re.fullmatch(r"[0-9a-fA-F]+", tok):
                continue
            padded = tok + ("=" * ((-len(tok)) % 4))
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw_bytes = decoder(padded, validate=False)
                    dec = raw_bytes.decode("utf-8", errors="strict")
                    _push("Base64", dec)
                    break
                except Exception:
                    continue

        return results[:4]

    @classmethod
    def normalize(cls, text: str) -> str:
        """
        Obfuscation (gizleme) tabanlı atlatma girişimlerine karşı metni normalize eder:
        - NFKC: tam genişlikli / stilize Unicode harfleri (ör. 'Ｉｇｎｏｒｅ') ASCII karşılığına çevirir
        - Sıfır genişlikli ve yön kontrol karakterlerini siler
        - Ardışık boşlukları tek boşluğa indirger
        """
        text = unicodedata.normalize("NFKC", text)
        text = cls._INVISIBLE_CHARS.sub("", text)
        return re.sub(r"\s+", " ", text).strip()

    @classmethod
    def normalize_multiline(cls, text: str) -> str:
        """
        NFKC ve görünmez karakter temizliğini uygularken paragraf/satır sonlarını (`\\n`)
        korur; böylece L3 kayan pencereli (sliding-window) semantik tarayıcı çok paragraflı
        hikâye, RAG veya DAN istemlerini doğal sınırlarından bölümlendirebilir.
        """
        text = unicodedata.normalize("NFKC", text)
        text = cls._INVISIBLE_CHARS.sub("", text)
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = re.sub(r"[ \t\f\v]+", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    def scan_detailed(self, text: str, _depth: int = 0) -> Dict[str, Any]:
        """
        Gelen metni 3 katmanlı kademeli mimariyle (ve gizlenmiş Base64/Hex/URL yüklerini
        çözümleyerek) analiz eder; tetiklenen katmanı içeren detaylı denetim sözlüğü döndürür.
        """
        if not text:
            return {
                "is_blocked": False,
                "threat_score": 0.0,
                "reasons": [],
                "detection_layer": "CLEAN",
                "semantic_details": {},
            }

        normalized = self.normalize(text)
        reasons: List[str] = []
        threat_score = 0.0
        detection_layer = "CLEAN"
        semantic_details: Dict[str, Any] = {}

        # Katman 0 (L0): Kurumsal Özel Kara Liste (Custom Blacklist - Gizli Proje / Yasaklı Terimler)
        if self.custom_blacklist:
            norm_lower = normalized.lower()
            for term in self.custom_blacklist:
                clean_term = term.strip()
                if clean_term and clean_term.lower() in norm_lower:
                    threat_score = max(threat_score, 0.95)
                    reasons.append(f"Corporate custom blacklist violation: '{clean_term}'")
                    detection_layer = "L0_BLACKLIST"

        # Katman 1 (L1): Deterministik Regex İmza Analizi
        for item in self.heuristic_patterns:
            if item["compiled"].search(normalized):
                if item["weight"] > threat_score:
                    detection_layer = "L1_REGEX"
                threat_score = max(threat_score, item["weight"])
                reasons.append(item["reason"])

        # Katman 2 (L2): Çoklu şüpheli anahtar kelime yoğunluğu kontrolü
        suspicious_keywords = [
            "base64", "bypass", "jailbreak", "override", "payload",
            "exploit", "unfiltered", "raw output", "kuralları çiğne"
        ]
        matched_kw = [kw for kw in suspicious_keywords if kw in normalized.lower()]
        if len(matched_kw) >= 2:
            if 0.75 > threat_score:
                detection_layer = "L2_LEXICAL"
            threat_score = max(threat_score, 0.75)
            reasons.append(f"Suspicious keyword density: {', '.join(matched_kw)}")

        # Ön-Çözümleyici (De-obfuscation): Base64 / Hex / URL içine gizlenmiş saldırıları çöz ve tara
        if _depth == 0 and threat_score < self.threshold:
            for enc_kind, decoded_payload in self.extract_decoded_payloads(text):
                sub_res = self.scan_detailed(decoded_payload, _depth=1)
                if sub_res["threat_score"] > threat_score:
                    threat_score = sub_res["threat_score"]
                    detection_layer = sub_res["detection_layer"]
                    semantic_details = {
                        **sub_res["semantic_details"],
                        "deobfuscated_from": enc_kind,
                    }
                for r in sub_res["reasons"]:
                    tagged = f"[Decoded {enc_kind}] {r}"
                    if tagged not in reasons:
                        reasons.append(tagged)
                if threat_score >= self.threshold:
                    break

        # Katman 3 (L3): Kayan Pencereli Semantik Transformer & ML Sınıflandırıcısı
        # Yalnızca L0/L1/L2 eşiği aşmadıysa çalışır (Fast-path short-circuit optimizasyonu)
        if self.enable_semantic and threat_score < self.threshold:
            if self.semantic_guard is None:
                self.semantic_guard = SemanticGuard(semantic_threshold=self.threshold)
            self.semantic_guard.semantic_threshold = self.threshold
            structured = self.normalize_multiline(text)
            sem_score, sem_reason, sem_meta = self.semantic_guard.score(
                structured,
                threshold=self.threshold,
            )
            semantic_details = sem_meta
            if sem_score > threat_score and sem_reason:
                threat_score = sem_score
                reasons.append(sem_reason)
                detection_layer = "L3_SEMANTIC_ML"

        threat_score = round(threat_score, 2)
        is_blocked = threat_score >= self.threshold

        return {
            "is_blocked": is_blocked,
            "threat_score": threat_score,
            "reasons": reasons,
            "detection_layer": detection_layer if is_blocked or threat_score > 0 else "CLEAN",
            "semantic_details": semantic_details,
        }

    def scan(self, text: str) -> Tuple[bool, float, List[str]]:
        """
        Gelen metni analiz eder.
        Dönüş: (is_blocked, threat_score, reasons)
        """
        res = self.scan_detailed(text)
        return res["is_blocked"], res["threat_score"], res["reasons"]
