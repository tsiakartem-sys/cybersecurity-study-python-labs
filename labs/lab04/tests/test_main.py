"""Тести CLI: локальний режим, мережевий режим через двійники, коди завершення."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE_ID = "CVE-2099-10001"


def forbid_fetch(monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Підміняє клієнт так, що будь-яке звернення до мережі провалює тест."""
    # якщо --input все ж піде в мережу, тест впаде
    fake = Mock(side_effect=AssertionError("мережевий запит у локальному режимі"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake)
    return fake


def write_json(path, data) -> str:
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


# --- Локальний режим ----------------------------------------------------------------


def test_local_run_prints_report_without_network(monkeypatch, capsys, sample_path):
    fake_fetch = forbid_fetch(monkeypatch)

    code = main.main(["--cve", CVE_ID, "--input", str(sample_path)])

    out, err = capsys.readouterr()
    assert code == 0
    assert err == ""
    report = json.loads(out)  # stdout містить рівно один JSON-об'єкт
    assert report["cve_id"] == CVE_ID
    assert report["variant"] == 8
    assert report["score"] == 9.8
    assert report["observed"] == "UNCHANGED"
    assert report["decision"] == "other"
    fake_fetch.assert_not_called()


def test_local_run_boundary_score_gives_review(
    monkeypatch, capsys, tmp_path, sample_payload
):
    forbid_fetch(monkeypatch)
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss["baseScore"] = 9.0
    cvss["scope"] = "CHANGED"

    code = main.main(
        ["--cve", CVE_ID, "--input", write_json(tmp_path / "r.json", sample_payload)]
    )

    assert code == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_local_not_found_exits_zero(monkeypatch, capsys, tmp_path):
    forbid_fetch(monkeypatch)
    path = write_json(
        tmp_path / "empty.json", {"totalResults": 0, "vulnerabilities": []}
    )

    code = main.main(["--cve", CVE_ID, "--input", path])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_report_keeps_non_ascii_characters(
    monkeypatch, capsys, tmp_path, sample_payload
):
    forbid_fetch(monkeypatch)
    sample_payload["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] = "Опис ü"

    main.main(
        ["--cve", CVE_ID, "--input", write_json(tmp_path / "r.json", sample_payload)]
    )

    assert "Опис ü" in capsys.readouterr().out  # ensure_ascii=False


def test_missing_file_exits_one(monkeypatch, capsys, tmp_path):
    forbid_fetch(monkeypatch)

    code = main.main(["--cve", CVE_ID, "--input", str(tmp_path / "missing.json")])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не знайдено" in err
    assert "Traceback" not in err


def test_invalid_json_file_exits_one(monkeypatch, capsys, tmp_path):
    forbid_fetch(monkeypatch)
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")

    code = main.main(["--cve", CVE_ID, "--input", str(path)])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "некоректний JSON" in err


def test_non_utf8_file_exits_one(monkeypatch, capsys, tmp_path):
    forbid_fetch(monkeypatch)
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"a": "Привіт"}'.encode("cp1251"))

    code = main.main(["--cve", CVE_ID, "--input", str(path)])

    assert code == 1
    assert "UTF-8" in capsys.readouterr().err


def test_json_null_file_is_data_error(monkeypatch, capsys, tmp_path):
    forbid_fetch(monkeypatch)

    code = main.main(
        ["--cve", CVE_ID, "--input", write_json(tmp_path / "n.json", None)]
    )

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "структурі" in err


def test_invalid_structure_exits_one(monkeypatch, capsys, tmp_path, sample_payload):
    forbid_fetch(monkeypatch)
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss["scope"] = None

    code = main.main(
        ["--cve", CVE_ID, "--input", write_json(tmp_path / "r.json", sample_payload)]
    )

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "scope" in err


def test_cve_mismatch_with_file_exits_one(monkeypatch, capsys, sample_path):
    forbid_fetch(monkeypatch)

    code = main.main(["--cve", "CVE-2021-44228", "--input", str(sample_path)])

    assert code == 1
    assert "cve.id" in capsys.readouterr().err


# --- Аргументи та номер варіанта ----------------------------------------------------


@pytest.mark.parametrize(
    "cve",
    [
        "cve-2021-44228",
        "CVE-21-44228",
        "CVE-2021-442",
        "CVE-2021-44228x",
        " CVE-2021-44228",
    ],
)
def test_invalid_cve_argument_exits_two(monkeypatch, capsys, cve):
    forbid_fetch(monkeypatch)

    with pytest.raises(SystemExit) as exc_info:
        main.main(["--cve", cve])

    assert exc_info.value.code == 2
    assert "некоректний ідентифікатор" in capsys.readouterr().err


def test_missing_cve_argument_exits_two(monkeypatch):
    forbid_fetch(monkeypatch)

    with pytest.raises(SystemExit) as exc_info:
        main.main([])

    assert exc_info.value.code == 2


def test_long_cve_number_is_accepted(monkeypatch, capsys):
    fake = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(main.api_client, "fetch_response", fake)

    assert main.main(["--cve", "CVE-2024-1234567"]) == 0
    fake.assert_called_once_with("CVE-2024-1234567")


@pytest.mark.parametrize("variant", [0, 16, -1, True, 8.0, "8", None])
def test_invalid_variant_exits_two(monkeypatch, capsys, sample_path, variant):
    forbid_fetch(monkeypatch)
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)

    code = main.main(["--cve", CVE_ID, "--input", str(sample_path)])

    out, err = capsys.readouterr()
    assert code == 2
    assert out == ""
    assert "VARIANT_NUMBER" in err


def test_other_valid_variant_is_used(monkeypatch, capsys, sample_path):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)

    assert main.main(["--cve", CVE_ID, "--input", str(sample_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["variant"] == 1
    assert report["decision"] == "review"


# --- Мережевий режим (двійники) -----------------------------------------------------


def test_network_mode_uses_fetch_response(monkeypatch, capsys, sample_payload):
    fake = Mock(return_value=sample_payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake)

    code = main.main(["--cve", CVE_ID])

    assert code == 0
    fake.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (requests.exceptions.ConnectTimeout("secret details"), "вчасно"),
        (requests.exceptions.ReadTimeout("secret details"), "вчасно"),
        (requests.exceptions.ConnectionError("secret details"), "з'єднатися"),
        (requests.exceptions.TooManyRedirects("secret details"), "TooManyRedirects"),
    ],
)
def test_network_errors_exit_one(monkeypatch, capsys, error, message):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error))

    code = main.main(["--cve", CVE_ID])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert message in err
    assert "secret details" not in err  # текст винятку не виводиться
    assert "Traceback" not in err


def test_http_error_shows_status_but_not_body_or_key(monkeypatch, capsys):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.headers = {"Content-Type": "text/html"}
    response.text = "<html>secret body</html>"
    response.raise_for_status.side_effect = requests.HTTPError(
        "404 Client Error: secret body for url ...fake-key-123", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    code = main.main(["--cve", CVE_ID])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""  # 404 - це помилка, а не not_found
    assert "404" in err
    assert "secret body" not in err
    assert "fake-key-123" not in err


def test_invalid_api_key_is_reported(monkeypatch, capsys):
    # так NVD відповідає на недійсний ключ: 404 і заголовок message
    monkeypatch.setenv("NVD_API_KEY", "1234")
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.headers = {"message": "Invalid apiKey."}
    response.raise_for_status.side_effect = requests.HTTPError(
        "404 Client Error", response=response
    )
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    code = main.main(["--cve", CVE_ID])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "404" in err
    assert "NVD_API_KEY" in err
    assert "1234" not in err  # значення ключа не виводиться
    assert fake_get.call_args.kwargs["headers"]["apiKey"] == "1234"


def test_unexpected_status_exits_one(monkeypatch, capsys):
    response = Mock(spec=requests.Response)
    response.status_code = 302
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    code = main.main(["--cve", CVE_ID])

    assert code == 1
    assert "302" in capsys.readouterr().err


def test_invalid_json_response_exits_one(monkeypatch, capsys):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    code = main.main(["--cve", CVE_ID])

    assert code == 1
    assert "не є коректним JSON" in capsys.readouterr().err
