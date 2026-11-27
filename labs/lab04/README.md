# Лабораторна робота №4: інтеграція з Web API та автоматизоване тестування

**Студент:** Цяк Артем Андрійович, група КБ-205
**Варіант 8:** зміна меж впливу (`scope`)

Консольна утиліта шукає запис про вразливість у NVD CVE API 2.0 за ідентифікатором CVE
або читає збережену відповідь із файла, вибирає оцінку CVSS v3.1, застосовує правило
варіанта й друкує JSON-звіт.

## Правило варіанта 8

```
baseScore >= 9.0  і  cvssData.scope == "CHANGED"   (обидва з однієї вибраної оцінки)
```

`scope` (метрика CVSS v3.1 «Scope») показує, чи може успішна атака вплинути на ресурси
за межами повноважень вразливого компонента. `CHANGED` означає саме такий вихід за межі,
наприклад втечу з пісочниці, віртуальної машини чи контейнера. `UNCHANGED` означає, що вплив
обмежений самим компонентом. Поріг 9.0 є навчальним параметром, а не категорією CVSS.

Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER = 8`). Правила всіх
15 варіантів описані в `analysis.VARIANT_RULES`.

## Структура

```
labs/lab04/
├── main.py             # argparse, load_response(), вибір джерела, коди завершення, вивід
├── api_client.py       # build_headers(), fetch_response(): один GET до NVD
├── analysis.py         # extract_record(), build_report(): перевірка даних і правило
├── data/
│   └── nvd_sample.json # синтетичний запис CVE-2099-10001 для роботи без мережі
└── tests/
    ├── conftest.py         # заборона мережі Requests, видалення NVD_API_KEY, фікстури
    ├── test_analysis.py    # межа порога, стани, вибір оцінки, помилки даних
    ├── test_api_client.py  # заголовки, параметри запиту, HTTP/мережеві/JSON-помилки
    └── test_main.py        # CLI: локальний режим, аргументи, варіант, коди завершення
```

## Встановлення

З кореня репозиторію, у віртуальному середовищі з Python 3.12+:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Запуск

**Локальний режим** (мережа не використовується):

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Очікуваний результат для варіанта 8: `"observed": "UNCHANGED"`, `"decision": "other"`.

**Запит до NVD** (поодинокий ручний запуск):

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ API необов'язковий. Якщо змінна `NVD_API_KEY` непорожня, ключ передається в
заголовку `apiKey`, а не в URL:

```powershell
$env:NVD_API_KEY = "<ваш ключ>"
```

Параметри запиту: `timeout=(3.05, 10)` (з'єднання та читання), `allow_redirects=False`,
перевірка TLS увімкнена. Адресу API змінити через аргументи не можна.

### Коди завершення

| Код | Значення |
|---|---|
| `0` | звіт сформовано, зокрема зі станом `not_found` чи `insufficient_data` |
| `1` | помилка мережі, HTTP, JSON, читання файла або структури даних (повідомлення у stderr) |
| `2` | неправильні аргументи (`--cve` не відповідає `CVE-[0-9]{4}-[0-9]{4,}`) або `VARIANT_NUMBER` |

## Формат звіту

```json
{
  "cve_id": "CVE-2099-10001",
  "variant": 8,
  "description": "Synthetic vulnerability for offline API testing.",
  "vuln_status": "Analyzed",
  "cvss_version": "3.1",
  "score": 9.8,
  "score_source": "nvd@nist.gov",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "rule": {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
  "observed": "UNCHANGED",
  "decision": "other"
}
```

Стани `decision` перевіряються в такому порядку:

| Умова | `decision` |
|---|---|
| `vulnerabilities` порожній | `not_found` |
| `vulnStatus == "Rejected"` | `rejected` |
| немає статусу, немає оцінки v3.1 або немає поля `scope` | `insufficient_data` |
| `score >= 9.0` і `scope == "CHANGED"` | `review` |
| інакше | `other` |

Оцінка вибирається так: перший елемент `cvssMetricV31` з `type == "Primary"`, а якщо такого
немає, то перший елемент списку. `other` та `insufficient_data` не означають, що вразливість
безпечна. `review` означає лише відповідність навчальному правилу.

## Перевірка

```powershell
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `conftest.py` видаляє `requests.sessions.Session.request`,
а клієнт перевіряється через підміну `requests.get` двійником `Mock`.
