"""
Analisador estatístico de entropia e aleatoriedade de tokens (QA / Sequencer).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, Iterable, List


def shannon_entropy(text: str) -> float:
    """Calcula a entropia de Shannon em bits por caractere."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _detect_charset(tokens: List[str]) -> str:
    if not tokens:
        return "unknown"
    joined = "".join(tokens)
    if re.fullmatch(r"[0-9]+", joined):
        return "numeric"
    if re.fullmatch(r"[0-9a-fA-F]+", joined):
        return "hex"
    if re.fullmatch(r"[0-9a-zA-Z]+", joined):
        return "alnum"
    if re.fullmatch(r"[0-9a-zA-Z+/=_-]+", joined):
        return "base64"
    return "mixed"


def _looks_sequential(tokens: List[str]) -> bool:
    """Detecta sequências numéricas triviais (passo constante ou >50% consecutivos)."""
    if len(tokens) < 3:
        return False
    if not all(re.fullmatch(r"\d+", t) for t in tokens):
        return False
    nums = [int(t) for t in tokens]
    diffs = [nums[i + 1] - nums[i] for i in range(len(nums) - 1)]
    if len(set(diffs)) == 1 and diffs[0] != 0:
        return True
    consecutive = sum(1 for d in diffs if abs(d) == 1)
    return (consecutive / len(diffs)) > 0.5


def _charset_bits_per_char(charset: str) -> float:
    sizes = {
        "numeric": 10,
        "hex": 16,
        "alnum": 62,
        "base64": 64,
        "mixed": 80,
    }
    return math.log2(sizes.get(charset, 16))


def analyze_tokens(tokens: Iterable[str]) -> Dict[str, Any]:
    """Analisa uma amostra de tokens/IDs de sessão e classifica sua qualidade."""
    cleaned = [str(t).strip() for t in (tokens or []) if str(t).strip()]
    if not cleaned:
        return {
            "count": 0,
            "unique_count": 0,
            "uniqueness_ratio": 0.0,
            "min_length": 0,
            "max_length": 0,
            "avg_length": 0.0,
            "charset": "unknown",
            "avg_shannon_entropy_per_char": 0.0,
            "estimated_total_bits": 0.0,
            "sequential_detected": False,
            "quality": "EMPTY",
            "recommendations": ["Forneça ao menos uma amostra de tokens (um por linha)."],
        }

    count = len(cleaned)
    unique_count = len(set(cleaned))
    uniqueness_ratio = round(unique_count / count, 4)
    lengths = [len(t) for t in cleaned]
    min_len = min(lengths)
    max_len = max(lengths)
    avg_len = round(sum(lengths) / count, 2)
    charset = _detect_charset(cleaned)
    entropies = [shannon_entropy(t) for t in cleaned]
    avg_entropy = round(sum(entropies) / count, 4)

    # Estimativa conservadora: usa a menor entre entropia observada e teórica do charset
    theoretical_bpc = _charset_bits_per_char(charset)
    effective_bpc = min(avg_entropy, theoretical_bpc) if avg_entropy > 0 else 0.0
    estimated_total_bits = round(effective_bpc * avg_len, 2)
    sequential = _looks_sequential(cleaned)

    recommendations: List[str] = []
    if sequential:
        recommendations.append("Tokens apresentam padrão sequencial previsível; substitua por CSPRNG (ex.: secrets.token_urlsafe).")
    if uniqueness_ratio < 1.0:
        recommendations.append(f"Foram detectados {count - unique_count} token(s) duplicado(s) na amostra.")
    if estimated_total_bits < 64.0:
        recommendations.append("Aumente o comprimento/espaço de busca do token para pelo menos 128 bits efetivos.")
    if charset == "numeric":
        recommendations.append("Charset puramente numérico reduz drasticamente a entropia por caractere.")

    if sequential or uniqueness_ratio < 0.9 or estimated_total_bits < 32.0:
        quality = "WEAK"
    elif estimated_total_bits >= 64.0 and uniqueness_ratio == 1.0:
        quality = "STRONG"
    else:
        quality = "MODERATE"

    if not recommendations:
        recommendations.append("Amostra apresenta boa aleatoriedade estatística e ausência de repetições.")

    return {
        "count": count,
        "unique_count": unique_count,
        "uniqueness_ratio": uniqueness_ratio,
        "min_length": min_len,
        "max_length": max_len,
        "avg_length": avg_len,
        "charset": charset,
        "avg_shannon_entropy_per_char": avg_entropy,
        "estimated_total_bits": estimated_total_bits,
        "sequential_detected": sequential,
        "quality": quality,
        "recommendations": recommendations,
    }


def format_token_analysis_text(report: Dict[str, Any]) -> str:
    """Formata o relatório de entropia em texto legível."""
    lines = [
        "=== Análise de Entropia de Tokens ===",
        f"Qualidade: {report.get('quality', 'EMPTY')}",
        f"Amostras: {report.get('count', 0)} (únicas: {report.get('unique_count', 0)} | unicidade: {float(report.get('uniqueness_ratio', 0.0)):.0%})",
        f"Comprimento: min={report.get('min_length', 0)}, máx={report.get('max_length', 0)}, média={report.get('avg_length', 0.0)}",
        f"Charset detectado: {report.get('charset', 'unknown')}",
        f"Entropia média (Shannon): {report.get('avg_shannon_entropy_per_char', 0.0)} bits/char",
        f"Entropia efetiva estimada: {report.get('estimated_total_bits', 0.0)} bits",
        f"Padrão sequencial: {'SIM' if report.get('sequential_detected') else 'Não'}",
        "",
        "Recomendações:",
    ]
    for rec in report.get("recommendations") or []:
        lines.append(f"  - {rec}")
    return "\n".join(lines)
