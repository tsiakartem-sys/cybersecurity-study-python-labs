"""Тести HTTP-клієнта: підміняється лише requests.get, клієнт справжній."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE_ID = "CVE-2099-10001"
EMPTY_PAYLOAD = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}


def make_response(status_code: int = 200, payload: object = None) -> Mock:
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = EMPTY_PAYLOAD if payload is None else payload
    return response


def install_get(monkeypatch: pytest.MonkeyPatch, **kwargs: object) -> Mock:
    fake_get = Mock(**kwargs)
    # підміняємо там, де шукає код (api_client.requests), клієнт лишається справжнім
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


# --- Заголовки ----------------------------------------------------------------------


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key_are_stripped(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key-123  ")

    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
def test_blank_key_means_no_key(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)

    assert api_client.build_headers() == {"Accept": "application/json"}


def test_key_is_read_at_call_time(monkeypatch):
    assert "apiKey" not in api_client.build_headers()
    monkeypatch.setenv("NVD_API_KEY", "late-key")

    assert api_client.build_headers()["apiKey"] == "late-key"


# --- Успішний запит -----------------------------------------------------------------


def test_fetch_uses_expected_request(monkeypatch):
    response = make_response()
    fake_get = install_get(monkeypatch, return_value=response)

    assert api_client.fetch_response(CVE_ID) == EMPTY_PAYLOAD
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_in_header_not_in_url(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    fake_get = install_get(monkeypatch, return_value=make_response())

    api_client.fetch_response(CVE_ID)

    args, kwargs = fake_get.call_args
    assert kwargs["headers"]["apiKey"] == "fake-key-123"
    assert kwargs["params"] == {"cveId": CVE_ID}
    assert "fake-key-123" not in args[0]


# --- Помилки ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectTimeout("connect timeout"),
        requests.exceptions.ReadTimeout("read timeout"),
        requests.exceptions.ConnectionError("connection refused"),
    ],
)
def test_network_errors_propagate(monkeypatch, error):
    install_get(monkeypatch, side_effect=error)

    with pytest.raises(type(error)):
        api_client.fetch_response(CVE_ID)


@pytest.mark.parametrize("status", [404, 429, 500, 503])
def test_http_error_from_raise_for_status(monkeypatch, status):
    response = make_response(status_code=status)
    # сам status_code у Mock нічого не піднімає - задаємо side_effect вручну
    response.raise_for_status.side_effect = requests.HTTPError(
        f"{status} Error", response=response
    )
    install_get(monkeypatch, return_value=response)

    with pytest.raises(requests.HTTPError) as exc_info:
        api_client.fetch_response(CVE_ID)

    assert exc_info.value.response.status_code == status
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [204, 301, 302])
def test_non_200_success_status_is_rejected(monkeypatch, status):
    response = make_response(status_code=status)
    install_get(monkeypatch, return_value=response)

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response(CVE_ID)

    assert exc_info.value.status_code == status
    response.json.assert_not_called()


def test_invalid_json_propagates(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    install_get(monkeypatch, return_value=response)

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)


def test_real_network_is_blocked_by_fixture():
    # Захист із conftest: справжній запит через Requests неможливий.
    with pytest.raises(AttributeError):
        requests.Session().request("GET", "https://example.invalid")
