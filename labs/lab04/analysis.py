"""Перевірка відповіді NVD, вибір оцінки CVSS v3.1 і правило варіанта.

Функції модуля працюють лише з переданими аргументами: не читають файлів і
змінних середовища, не виконують HTTP-запитів, нічого не друкують і не
змінюють отриманий ``payload``. Порушення контракту даних -> ``NvdDataError``
(підклас ``ValueError``).
"""

import math
from typing import Any

REJECTED_STATUS = "Rejected"


class NvdDataError(ValueError):
    """Дані NVD або аргументи аналізу порушують контракт (підклас ValueError)."""


# Правило кожного варіанта: score >= threshold і cvssData[field] == expected.
VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

# Допустимі значення полів cvssData за JSON-схемою CVSS v3.1.
_IMPACT = frozenset({"NONE", "LOW", "HIGH"})
ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": _IMPACT,
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": _IMPACT,
    "integrityImpact": _IMPACT,
    "availabilityImpact": _IMPACT,
}


def _optional_text(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повертає None для відсутнього поля; наявне поле має бути непорожнім рядком."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise NvdDataError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _is_valid_score(value: object) -> bool:
    """Скінченне число 0–10; bool (підклас int) та рядки не приймаються."""
    # bool перевіряємо першим: isinstance(True, int) == True
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    # isfinite відсікає NaN та inf (json.loads їх приймає)
    return math.isfinite(value) and 0 <= value <= 10


def _extract_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise NvdDataError("cve.descriptions має бути списком")
    found: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise NvdDataError("елементи cve.descriptions мають бути об'єктами")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise NvdDataError("lang і value в cve.descriptions мають бути рядками")
        if found is None and lang == "en" and value.strip():
            found = value
    return found


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає оцінку v3.1: перша Primary, інакше перша в списку; None — оцінки немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise NvdDataError("cve.metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    entries = metrics["cvssMetricV31"]
    if not isinstance(entries, list):
        raise NvdDataError("metrics.cvssMetricV31 має бути списком")
    if not entries:
        return None
    if not all(isinstance(entry, dict) for entry in entries):
        raise NvdDataError("елементи cvssMetricV31 мають бути об'єктами")
    # Primary має пріоритет навіть якщо Secondary стоїть раніше
    for entry in entries:
        if entry.get("type") == "Primary":
            return entry
    return entries[0]


def _extract_cvss(metric: dict[str, Any]) -> dict[str, Any]:
    """Перевіряє вибрану оцінку й повертає її дані для внутрішнього запису."""
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise NvdDataError("cvssData вибраної оцінки має бути об'єктом")
    # оцінка вже є, тож відсутній baseScore - помилка структури, а не брак даних
    score = cvss_data.get("baseScore")
    if not _is_valid_score(score):
        raise NvdDataError("baseScore має бути скінченним числом від 0 до 10")
    version = _optional_text(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise NvdDataError('cvssData.version має дорівнювати "3.1"')
    return {
        "version": version,
        "score": score,
        "source": _optional_text(metric, "source", "cvssMetricV31"),
        "vector": _optional_text(cvss_data, "vectorString", "cvssData"),
        # Поверхнева копія: подальша обробка не змінює payload.
        "data": dict(cvss_data),
    }


def extract_record(payload: object, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None (не знайдено).

    Формат запису::

        {
            "cve_id": str,               # cve.id, збігається з запитаним
            "vuln_status": str | None,   # None — статус відсутній
            "description": str | None,   # перший непорожній опис "en"
            "cvss": None | {             # None — оцінки немає або не аналізується
                "version": str | None,   # "3.1" або None
                "score": int | float,    # baseScore, 0–10
                "source": str | None,    # source вибраної оцінки
                "vector": str | None,    # cvssData.vectorString
                "data": dict,            # копія cvssData для правила варіанта
            },
        }

    Для статусу ``Rejected`` і відсутнього статусу оцінки не перевіряються,
    ``cvss`` дорівнює None.
    """
    if not isinstance(payload, dict):
        raise NvdDataError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise NvdDataError("vulnerabilities має бути списком")
    if not vulnerabilities:
        return None  # успішний пошук без результату != HTTP-помилка
    if len(vulnerabilities) > 1:
        raise NvdDataError("для одного cveId очікується не більше одного запису")

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise NvdDataError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise NvdDataError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_text(cve, "vulnStatus", "cve")
    record: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": status,
        "description": _extract_description(cve),
        "cvss": None,
    }
    # для Rejected / без статусу оцінки не аналізуються взагалі
    if status is None or status == REJECTED_STATUS:
        return record

    metric = _select_metric(cve)
    if metric is not None:
        record["cvss"] = _extract_cvss(metric)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису й повертає словник звіту.

    Стани за порядком: not_found, rejected, insufficient_data, review, other.
    Наявне, але некоректне поле варіанта (null, інший тип, недопустиме
    значення) піднімає ValueError.
    """
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise NvdDataError("номер варіанта має бути цілим числом від 1 до 15")
    rule = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": dict(rule),
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report
    if record.get("cve_id") != cve_id:
        raise NvdDataError("запис належить іншому ідентифікатору CVE")

    status = record["vuln_status"]
    report["description"] = record["description"]
    report["vuln_status"] = status
    if status == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report

    cvss = record["cvss"]
    if status is None or cvss is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]

    # відсутнє поле -> брак даних; наявне, але некоректне -> помилка
    field = rule["field"]
    if field not in cvss["data"]:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss["data"][field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise NvdDataError(f"cvssData.{field} має недопустиме значення")

    report["observed"] = observed
    # >= а не >: оцінка рівно на порозі (9.0) теж дає review
    matches = cvss["score"] >= rule["threshold"] and observed == rule["expected"]
    report["decision"] = "review" if matches else "other"
    return report
