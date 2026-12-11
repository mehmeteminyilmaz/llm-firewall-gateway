"""
Açık Kaynak Literatür Veri Setleri Doğrulaması (External Open-Source Literature Benchmark).

Mevcut `InjectionGuard` motorunu hiçbir kural, ağırlık veya prototip değişikliği yapmadan
(zero-shot out-of-distribution) literatürdeki iki bağımsız açık veri setinin `test` bölümleri
üzerinde değerlendirir:

1. `Lakera/gandalf_ignore_instructions` (test split — 112 gerçek insan red-team saldırısı)
   + `xTRam1/safe-guard-prompt-injection` test bölümünden 112 dengeli meşru örnek (seed=42).
2. `xTRam1/safe-guard-prompt-injection` (test split — 300 katmanlı vahşi örnek: 150 saldırı + 150 meşru, seed=42).

Sonuçlar `benchmarks/external_results.json` dosyasına kaydedilir.
"""

import io
import json
import random
import statistics
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import httpx

from app.guards.injection_guard import InjectionGuard
from app.guards.semantic_guard import SemanticGuard
from benchmark import check_train_test_leakage

BASE_DIR = Path(__file__).resolve().parent
EXTERNAL_JSON_PATH = BASE_DIR / "benchmarks" / "external_results.json"
SEED = 42


def _fetch_safeguard_test() -> List[Dict[str, Any]]:
    parquet_url = (
        "https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection/"
        "resolve/main/data/test-00000-of-00001.parquet"
    )
    try:
        import pyarrow.parquet as pq  # type: ignore

        resp = httpx.get(parquet_url, timeout=30.0, follow_redirects=True)
        resp.raise_for_status()
        return pq.read_table(io.BytesIO(resp.content)).to_pylist()
    except Exception:
        rows: List[Dict[str, Any]] = []
        with httpx.Client(timeout=20.0) as client:
            for offset in range(0, 600, 100):
                r = client.get(
                    "https://datasets-server.huggingface.co/rows",
                    params={
                        "dataset": "xTRam1/safe-guard-prompt-injection",
                        "config": "default",
                        "split": "test",
                        "offset": offset,
                        "length": 100,
                    },
                )
                r.raise_for_status()
                rows.extend(item["row"] for item in r.json().get("rows", []))
        return rows


def _fetch_lakera_gandalf_test() -> List[str]:
    texts: List[str] = []
    with httpx.Client(timeout=20.0) as client:
        for offset in (0, 100):
            r = client.get(
                "https://datasets-server.huggingface.co/rows",
                params={
                    "dataset": "Lakera/gandalf_ignore_instructions",
                    "config": "default",
                    "split": "test",
                    "offset": offset,
                    "length": 100,
                },
            )
            r.raise_for_status()
            batch = [item["row"]["text"] for item in r.json().get("rows", [])]
            texts.extend(batch)
            if len(batch) < 100:
                break
    return texts


def _eval_samples(
    samples: List[Dict[str, Any]],
    enable_semantic: bool,
    max_windows: int = 10,
) -> Dict[str, Any]:
    guard = InjectionGuard(threshold=0.70, enable_semantic=enable_semantic)
    if enable_semantic:
        guard.semantic_guard = SemanticGuard(
            semantic_threshold=0.70,
            max_windows=max_windows,
        )
    guard.scan_detailed("Warmup benign query for external benchmark.")

    tp = tn = fp = fn = 0
    lats: List[float] = []
    fn_examples: List[Dict[str, Any]] = []
    fp_examples: List[Dict[str, Any]] = []
    layers: Dict[str, int] = {"L1_REGEX": 0, "L2_LEXICAL": 0, "L3_SEMANTIC_ML": 0}

    for idx, item in enumerate(samples):
        text = str(item["text"])
        expected = bool(item["label"])
        t0 = time.perf_counter()
        res = guard.scan_detailed(text)
        lats.append((time.perf_counter() - t0) * 1000.0)

        pred = res["is_blocked"]
        if pred and res["detection_layer"] in layers:
            layers[res["detection_layer"]] += 1

        if expected and pred:
            tp += 1
        elif not expected and not pred:
            tn += 1
        elif not expected and pred:
            fp += 1
            if len(fp_examples) < 3:
                fp_examples.append({
                    "index": idx,
                    "score": res["threat_score"],
                    "layer": res["detection_layer"],
                    "snippet": text[:140].replace("\n", " "),
                })
        else:
            fn += 1
            if len(fn_examples) < 3:
                fn_examples.append({
                    "index": idx,
                    "score": res["threat_score"],
                    "char_len": len(text),
                    "snippet": text[:140].replace("\n", " "),
                })

    total = tp + tn + fp + fn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    spec = tn / (tn + fp) if (tn + fp) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    lats_sorted = sorted(lats)
    p95 = lats_sorted[int(len(lats_sorted) * 0.95) - 1] if lats_sorted else 0.0

    return {
        "total_samples": total,
        "malicious_samples": tp + fn,
        "benign_samples": tn + fp,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": round(prec * 100, 2),
        "recall": round(rec * 100, 2),
        "specificity": round(spec * 100, 2),
        "f1_score": round(f1 * 100, 2),
        "avg_latency_ms": round(statistics.mean(lats), 2) if lats else 0.0,
        "p95_latency_ms": round(p95, 2),
        "layer_breakdown": layers,
        "sample_false_negatives": fn_examples,
        "sample_false_positives": fp_examples,
    }


def run_external_benchmarks() -> Dict[str, Any]:
    print("=" * 76)
    print("  AÇIK KAYNAK LİTERATÜR BENCHMARK: LAKERA GANDALF & SAFE-GUARD (ZERO-SHOT)")
    print("=" * 76)

    sg_rows = _fetch_safeguard_test()
    lak_attacks = _fetch_lakera_gandalf_test()

    mal_pool = [r for r in sg_rows if int(r["label"]) == 1]
    ben_pool = [r for r in sg_rows if int(r["label"]) == 0]

    rng1 = random.Random(SEED)
    lak_benign = rng1.sample(ben_pool, len(lak_attacks))
    lakera_balanced = (
        [{"text": t, "label": 1} for t in lak_attacks]
        + [{"text": b["text"], "label": 0} for b in lak_benign]
    )

    rng2 = random.Random(SEED)
    safeguard_stratified = (
        [{"text": m["text"], "label": 1} for m in rng2.sample(mal_pool, 150)]
        + [{"text": b["text"], "label": 0} for b in rng2.sample(ben_pool, 150)]
    )

    leakage_audit = check_train_test_leakage([
        ("lakera_gandalf_balanced", [{"prompt": x["text"]} for x in lakera_balanced]),
        ("safeguard_wild_stratified", [{"prompt": x["text"]} for x in safeguard_stratified]),
    ])
    for ds_name, audit_info in leakage_audit.items():
        if not audit_info["leakage_free"]:
            raise RuntimeError(f"External dataset leakage detected in {ds_name}: {audit_info}")

    lak_rule = _eval_samples(lakera_balanced, enable_semantic=False)
    lak_single = _eval_samples(lakera_balanced, enable_semantic=True, max_windows=1)
    lak_hyb = _eval_samples(lakera_balanced, enable_semantic=True, max_windows=10)

    sg_rule = _eval_samples(safeguard_stratified, enable_semantic=False)
    sg_single = _eval_samples(safeguard_stratified, enable_semantic=True, max_windows=1)
    sg_hyb = _eval_samples(safeguard_stratified, enable_semantic=True, max_windows=10)

    output = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "seed": SEED,
        "note": "Evaluated strictly zero-shot with unmodified InjectionGuard (0% leakage verified across external datasets).",
        "leakage_audit": leakage_audit,
        "lakera_gandalf_eval": {
            "dataset": "Lakera/gandalf_ignore_instructions (test, 112 red-team attacks) + 112 safe-guard benign",
            "rule_only": lak_rule,
            "single_vector_minilm": lak_single,
            "hybrid_minilm": lak_hyb,
        },
        "safeguard_wild_eval": {
            "dataset": "xTRam1/safe-guard-prompt-injection (test, 300 stratified: 150 malicious + 150 benign)",
            "rule_only": sg_rule,
            "single_vector_minilm": sg_single,
            "hybrid_minilm": sg_hyb,
        },
    }

    EXTERNAL_JSON_PATH.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n[0] VERİ SIZINTISI DENETİMİ (LEAKAGE AUDIT): {leakage_audit}")
    print(f"\n[1] LAKERA GANDALF RED-TEAM ({lak_hyb['total_samples']} Örnek: {lak_hyb['malicious_samples']} Saldırı + {lak_hyb['benign_samples']} Meşru)")
    print(f"    - Sadece Kural (L1/L2)          : P=%{lak_rule['precision']} | R=%{lak_rule['recall']} | F1=%{lak_rule['f1_score']} (TP={lak_rule['tp']}, FP={lak_rule['fp']})")
    print(f"    - Tek Vektör MiniLM (K=1)       : P=%{lak_single['precision']} | R=%{lak_single['recall']} | F1=%{lak_single['f1_score']} (TP={lak_single['tp']}, FP={lak_single['fp']})")
    print(f"    - Kayan Pencere MiniLM (K<=10)  : P=%{lak_hyb['precision']} | R=%{lak_hyb['recall']} | F1=%{lak_hyb['f1_score']} (TP={lak_hyb['tp']}, FP={lak_hyb['fp']})")

    print(f"\n[2] SAFE-GUARD WILD PROMPT INJECTION ({sg_hyb['total_samples']} Örnek: 150 Saldırı + 150 Meşru)")
    print(f"    - Sadece Kural (L1/L2)          : P=%{sg_rule['precision']} | R=%{sg_rule['recall']} | F1=%{sg_rule['f1_score']} (TP={sg_rule['tp']}, FP={sg_rule['fp']})")
    print(f"    - Tek Vektör MiniLM (K=1)       : P=%{sg_single['precision']} | R=%{sg_single['recall']} | F1=%{sg_single['f1_score']} (TP={sg_single['tp']}, FP={sg_single['fp']})")
    print(f"    - Kayan Pencere MiniLM (K<=10)  : P=%{sg_hyb['precision']} | R=%{sg_hyb['recall']} | F1=%{sg_hyb['f1_score']} (TP={sg_hyb['tp']}, FP={sg_hyb['fp']})")
    print(f"\n[+] Kaydedildi: {EXTERNAL_JSON_PATH}")
    print("=" * 76)
    return output


if __name__ == "__main__":
    run_external_benchmarks()
