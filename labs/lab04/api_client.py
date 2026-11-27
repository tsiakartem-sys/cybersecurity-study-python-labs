"""HTTP-клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# (час встановлення з'єднання, час очікування між порціями даних під час читання)
REQUEST_TIMEOUT = (3.05, 10)
API_KEY_ENV = "NVD_API_KEY"


class UnexpectedStatusError(Exception):
    """Сервер відповів без HTTP-помилки, але статус не дорівнює 200 (наприклад, 3xx)."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"неочікуваний HTTP-статус {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту до NVD.

    Ключ читається з ``NVD_API_KEY`` під час кожного виклику. Відсутнє, порожнє
    або заповнене лише пробілами значення означає запит без ключа.
    """
    headers = {"Accept": "application/json"}
    # читаємо під час виклику, а не при імпорті - так тести можуть підмінити змінну
    api_key = (os.getenv(API_KEY_ENV) or "").strip()
    if api_key:
        headers["apiKey"] = api_key  # у заголовку, не в URL - не потрапить у логи
    return headers


def fetch_response(cve_id: str) -> object:
    """Виконує один GET-запит до NVD і повертає декодований JSON.

    Піднімає винятки Requests (``Timeout``, ``ConnectionError``, ``HTTPError``,
    ``JSONDecodeError``) або ``UnexpectedStatusError`` для статусу, відмінного
    від 200. Структуру даних не перевіряє: це робить ``analysis.extract_record``.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,  # verify=True за замовчуванням, TLS не вимикаємо
    )
    response.raise_for_status()  # 4xx/5xx -> HTTPError
    # 3xx/204 raise_for_status пропускає, тому перевіряємо 200 явно
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
