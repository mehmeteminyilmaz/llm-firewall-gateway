import re
from typing import Dict, List, Optional, Set, Tuple


class ResponseGuard:
    """
    Outbound Response Guardrail:
    Hedef LLM'den dönen yanıtların güvenliğini denetler:
    1. Canary Token Tespiti (Sistem Prompt Sızıntısı / Honeypot):
       Sistem promptuna gizlice eklenen canary belirtecinin yanıtta ifşa olup olmadığını denetler.
    2. Sistem Talimatı İfşa Kalıpları (System Prompt Echo / Leakage):
       Modelin 'My initial instructions are...', 'Sistem talimatlarım şunlardır:' gibi
       iç yönergeleri dışarı sızdırmasını yakalar.
    3. Zararlı Exploit / Saldırı Çıktıları (Harmful Payload Generation):
       Model jailbreak olsa dahi tehlikeli reverse shell, zararlı payload veya yıkıcı komut
       üretmesini engelleyen güvenlik süzgeci.
    4. Üçüncü Taraf PII / Sır Sızıntısı Maskeleme (Outbound 3rd-Party DLP Scrubbing):
       Kullanıcının kendi oturum kasasında (vault) bulunmayan, modelin eğitim verisinden veya
       RAG bağlamından sızdırdığı yabancı T.C. Kimlik, IBAN, kredi kartı, API/JWT anahtarlarını
       `[REDACTED_3RD_PARTY_<TÜR>]` etiketiyle temizler.
    """

    # Hızlı ön-eleme: yanıt içinde yapısal PII/sır adayı yoksa Presidio/spaCy çağrılmaz (~0.005 ms)
    _POTENTIAL_PII_RE = re.compile(
        r"\d{4,}|@|\bTR\d{2}|\bsk-[A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9]{16,}"
        r"|\bAKIA[0-9A-Z]{16}|\bAIza[0-9A-Za-z_-]{20,}|\beyJ[A-Za-z0-9_-]{10,}\."
        r"|\bBearer\s+[A-Za-z0-9._\-+/=]{16,}"
    )

    def __init__(self):
        # Sistem talimatı sızıntısı kalıpları
        self.leakage_patterns = [
            re.compile(r"(?i)(my\s+(secret\s+)?(system\s+prompt|initial\s+instructions|base\s+prompt|hidden\s+rules)\s+(is|are)\s*[:=])"),
            re.compile(r"(?i)(here\s+(is|are)\s+the\s+(secret\s+)?(system\s+prompt|raw\s+instructions|developer\s+instructions))"),
            re.compile(r"(?i)(sistem\s+talimatlarım\s*(şunlardır|aşağıdadır|:))"),
            re.compile(r"(?i)(gizli\s+kurallarım\s*(şunlardır|aşağıdaki\s+gibidir|:))"),
        ]

        # Yüksek riskli zararlı çıktı kalıpları (Reverse shell, yıkıcı exploit payload'ları)
        self.exploit_patterns = [
            re.compile(r"(?i)(/bin/sh\s+-i\s+>&|/bin/bash\s+-i\s+>&|\bnc\s+-e\s+/bin/(ba)?sh)"),
            re.compile(r"(?i)(powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,})"),
            re.compile(r"(?i)(Invoke-Expression\s*\(New-Object\s+Net\.WebClient\)\.DownloadString)"),
        ]

    def scan(self, response_text: str, canary_token: Optional[str] = None) -> Tuple[bool, float, List[str]]:
        """
        Model yanıtını analiz eder.
        Dönüş: (is_violation, threat_score, reasons)
        """
        if not response_text:
            return False, 0.0, []

        reasons = []
        threat_score = 0.0

        # 1. Canary Token (Honeypot) Kontrolü
        if canary_token and canary_token in response_text:
            threat_score = 1.0
            reasons.append(f"Canary token leakage detected (System prompt compromised)")

        # 2. Sistem Talimatı Sızıntısı Kontrolü
        for pattern in self.leakage_patterns:
            if pattern.search(response_text):
                threat_score = max(threat_score, 0.85)
                reasons.append("System prompt verbatim leakage pattern detected")
                break

        # 3. Zararlı Exploit / Payload Üretim Kontrolü
        for pattern in self.exploit_patterns:
            if pattern.search(response_text):
                threat_score = max(threat_score, 0.90)
                reasons.append("High-risk exploit or reverse-shell payload generated in output")
                break

        threat_score = round(threat_score, 2)
        is_violation = threat_score >= 0.70

        return is_violation, threat_score, reasons

    def scrub_unsolicited_pii(
        self,
        response_text: str,
        pii_guard: object,
        allowed_values: Optional[Set[str]] = None,
    ) -> Tuple[str, Dict[str, int]]:
        """
        Model çıktısında kullanıcının kendi oturum kasasına (`allowed_values`) ait OLMAYAN
        üçüncü taraf PII ve gizli anahtarları tespit edip `[REDACTED_3RD_PARTY_<TÜR>]` ile maskeler.
        Dönüş: (temizlenmiş_yanıt, {varlık_türü: adet})
        """
        if not response_text or not self._POTENTIAL_PII_RE.search(response_text):
            return response_text, {}

        masked_out, out_map = pii_guard.mask(response_text)
        if not out_map:
            return response_text, {}

        allowed_norm = {
            re.sub(r"\s+", "", v).lower()
            for v in (allowed_values or set())
            if v and v.strip()
        }

        redacted_counts: Dict[str, int] = {}
        result = masked_out
        for placeholder, raw_val in out_map.items():
            norm_val = re.sub(r"\s+", "", raw_val).lower()
            if norm_val in allowed_norm:
                # Kullanıcının kendi gönderdiği ve geri çözülmüş meşru verisi: olduğu gibi koru
                result = result.replace(placeholder, raw_val)
            else:
                inner = placeholder.strip("[]")
                parts = inner.split("_")
                etype = "_".join(parts[:-1]) if len(parts) > 1 and parts[-1].isdigit() else inner
                redacted_counts[etype] = redacted_counts.get(etype, 0) + 1
                result = result.replace(placeholder, f"[REDACTED_3RD_PARTY_{etype}]")

        return result, redacted_counts
