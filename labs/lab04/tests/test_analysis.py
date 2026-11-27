"""Модульні тести перевірки даних і правила варіанта 8 (score >= 9.0 і scope == CHANGED)."""

import copy
import math
from typing import Any

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 8


def cve_of(payload: dict[str, Any]) -> dict[str, Any]:
    return payload["vulnerabilities"][0]["cve"]


def metrics_of(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return cve_of(payload)["metrics"]["cvssMetricV31"]


def cvss_of(payload: dict[str, Any]) -> dict[str, Any]:
    return metrics_of(payload)[0]["cvssData"]


def analyze(payload: object, variant: int = VARIANT) -> dict[str, Any]:
    return build_report(extract_record(payload, CVE_ID), CVE_ID, variant)


def make_metric(
    source: str, metric_type: str, score: float, scope: str
) -> dict[str, Any]:
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": "3.1",
            "vectorString": f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:{scope[0]}/C:H/I:H/A:H",
            "scope": scope,
            "baseScore": score,
        },
    }


# --- Межа порога та ознака варіанта -------------------------------------------------


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (8.9, "other"),  # нижче порога
        (9.0, "review"),  # рівно на порозі: >= а не >
        (9.6, "review"),  # вище порога
        (10, "review"),  # ціле число теж допустиме
    ],
)
def test_threshold_boundary_with_changed_scope(sample_payload, score, expected):
    cvss_of(sample_payload)["scope"] = "CHANGED"
    cvss_of(sample_payload)["baseScore"] = score

    report = analyze(sample_payload)

    assert report["decision"] == expected
    assert report["score"] == score
    assert report["observed"] == "CHANGED"


def test_unchanged_scope_with_max_score_is_other(sample_payload):
    cvss_of(sample_payload)["baseScore"] = 10.0  # scope у зразку UNCHANGED

    assert analyze(sample_payload)["decision"] == "other"


def test_sample_file_gives_full_report_for_variant_8(sample_payload):
    assert analyze(sample_payload) == {
        "cve_id": CVE_ID,
        "variant": 8,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
        "observed": "UNCHANGED",
        "decision": "other",
    }


def test_sample_file_gives_review_for_variant_1(sample_payload):
    report = analyze(sample_payload, variant=1)

    assert report["decision"] == "review"
    assert report["observed"] == "NETWORK"


# --- Стани not_found / rejected / insufficient_data ---------------------------------


def test_empty_result_is_not_found():
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}

    assert extract_record(payload, CVE_ID) is None
    assert analyze(payload) == {
        "cve_id": CVE_ID,
        "variant": 8,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_even_matching_score(sample_payload):
    cve_of(sample_payload)["vulnStatus"] = "Rejected"
    cvss_of(sample_payload)["scope"] = "CHANGED"

    report = analyze(sample_payload)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_broken_metrics(sample_payload):
    cve_of(sample_payload)["vulnStatus"] = "Rejected"
    cve_of(sample_payload)["metrics"] = None

    assert analyze(sample_payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data(sample_payload):
    del cve_of(sample_payload)["vulnStatus"]

    report = analyze(sample_payload)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["vector"] is None


@pytest.mark.parametrize(
    "remove",
    [
        lambda cve: cve.pop("metrics"),
        lambda cve: cve["metrics"].pop("cvssMetricV31"),
        lambda cve: cve["metrics"]["cvssMetricV31"].clear(),
    ],
    ids=["no-metrics", "no-cvssMetricV31", "empty-list"],
)
def test_missing_score_is_insufficient_data(sample_payload, remove):
    remove(cve_of(sample_payload))

    report = analyze(sample_payload)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient_data(sample_payload):
    del cvss_of(sample_payload)["scope"]

    report = analyze(sample_payload)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- Некоректні дані -> ValueError --------------------------------------------------


@pytest.mark.parametrize("value", [None, "changed", "PARTIAL", 1, True, ["CHANGED"]])
def test_invalid_variant_field_raises(sample_payload, value):
    cvss_of(sample_payload)["scope"] = value
    record = extract_record(sample_payload, CVE_ID)

    with pytest.raises(ValueError):
        build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "score", ["9.8", True, False, None, -0.1, 10.1, math.nan, math.inf, -math.inf]
)
def test_invalid_base_score_raises(sample_payload, score):
    cvss_of(sample_payload)["baseScore"] = score

    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


def test_missing_base_score_in_present_metric_raises(sample_payload):
    del cvss_of(sample_payload)["baseScore"]

    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda cve: cve.__setitem__("metrics", None),
        lambda cve: cve.__setitem__("metrics", []),
        lambda cve: cve["metrics"].__setitem__("cvssMetricV31", None),
        lambda cve: cve["metrics"].__setitem__("cvssMetricV31", {}),
        lambda cve: cve["metrics"]["cvssMetricV31"].append("oops"),
        lambda cve: cve["metrics"]["cvssMetricV31"][0].__setitem__("cvssData", None),
        lambda cve: cve["metrics"]["cvssMetricV31"][0]["cvssData"].__setitem__(
            "version", "3.0"
        ),
        lambda cve: cve["metrics"]["cvssMetricV31"][0]["cvssData"].__setitem__(
            "version", 3.1
        ),
        lambda cve: cve["metrics"]["cvssMetricV31"][0]["cvssData"].__setitem__(
            "vectorString", ""
        ),
        lambda cve: cve["metrics"]["cvssMetricV31"][0].__setitem__("source", None),
        lambda cve: cve.__setitem__("vulnStatus", ""),
        lambda cve: cve.__setitem__("vulnStatus", None),
        lambda cve: cve.__setitem__("descriptions", "text"),
        lambda cve: cve.__setitem__("descriptions", [{"lang": "en"}]),
        lambda cve: cve.__setitem__("id", "CVE-2099-99999"),
    ],
    ids=[
        "metrics-null",
        "metrics-list",
        "v31-null",
        "v31-dict",
        "v31-item-not-dict",
        "cvssData-null",
        "version-3.0",
        "version-number",
        "vector-empty",
        "source-null",
        "status-empty",
        "status-null",
        "descriptions-str",
        "description-no-value",
        "other-cve-id",
    ],
)
def test_invalid_structure_raises(sample_payload, mutate):
    mutate(cve_of(sample_payload))

    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": "x"}]},
        {"vulnerabilities": [{"cve": {"id": CVE_ID}}, {"cve": {"id": CVE_ID}}]},
    ],
    ids=["null", "list", "no-key", "null-list", "no-cve", "cve-str", "two-items"],
)
def test_invalid_wrapper_raises(payload):
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


@pytest.mark.parametrize("variant", [0, 16, True, 8.0, "8", None])
def test_invalid_variant_number_raises(sample_payload, variant):
    record = extract_record(sample_payload, CVE_ID)

    with pytest.raises(ValueError):
        build_report(record, CVE_ID, variant)


# --- Вибір оцінки -------------------------------------------------------------------


def test_primary_has_priority_over_earlier_secondary(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        make_metric("vendor@example.invalid", "Secondary", 9.9, "CHANGED"),
        make_metric("nvd@nist.gov", "Primary", 7.5, "UNCHANGED"),
    ]

    report = analyze(sample_payload)

    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 7.5
    assert report["observed"] == "UNCHANGED"
    assert report["decision"] == "other"


def test_first_metric_is_used_without_primary(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        make_metric("first@example.invalid", "Secondary", 9.1, "CHANGED"),
        make_metric("second@example.invalid", "Secondary", 5.0, "UNCHANGED"),
    ]

    report = analyze(sample_payload)

    assert report["score_source"] == "first@example.invalid"
    assert report["score"] == 9.1
    assert report["decision"] == "review"


def test_score_and_field_come_from_same_metric(sample_payload):
    # Висока оцінка Primary з UNCHANGED + CHANGED у Secondary не дають review.
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        make_metric("nvd@nist.gov", "Primary", 9.8, "UNCHANGED"),
        make_metric("vendor@example.invalid", "Secondary", 6.0, "CHANGED"),
    ]

    assert analyze(sample_payload)["decision"] == "other"


# --- Опис, необов'язкові поля, незмінність payload ----------------------------------


def test_first_non_empty_english_description(sample_payload):
    cve_of(sample_payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "English text"},
        {"lang": "en", "value": "Second English text"},
    ]

    assert extract_record(sample_payload, CVE_ID)["description"] == "English text"


def test_missing_optional_fields_become_none(sample_payload):
    del cve_of(sample_payload)["descriptions"]
    metric = metrics_of(sample_payload)[0]
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]

    report = analyze(sample_payload)

    assert report["description"] is None
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["score"] == 9.8


def test_payload_is_not_modified(sample_payload):
    before = copy.deepcopy(sample_payload)

    analyze(sample_payload)

    assert sample_payload == before
