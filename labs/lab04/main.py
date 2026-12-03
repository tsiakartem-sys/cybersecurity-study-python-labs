"""CLI: отримання запису NVD (мережа або локальний файл), аналіз і JSON-звіт.

Запуск з кореня репозиторію::

    python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228

Коди завершення: 0 — звіт сформовано; 1 — помилка отримання, читання чи
перевірки даних; 2 — неправильні аргументи або номер варіанта.
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_id(value: str) -> str:
    """Тип аргументу --cve: повний збіг з CVE-YYYY-NNNN..., з урахуванням регістру."""
    # fullmatch, а не match: "CVE-2021-44228abc" не пройде
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            f"некоректний ідентифікатор {value!r}; очікується формат CVE-2021-44228"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису NVD про вразливість і JSON-звіт за правилом варіанта.",
    )
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument(
        "--input",
        type=Path,
        help="локальний JSON-файл із відповіддю NVD (запит до мережі не виконується)",
    )
    return parser


def load_response(path: Path) -> object:
    """Читає UTF-8 JSON-файл із відповіддю NVD і повертає декодований об'єкт."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _is_valid_variant(value: object) -> bool:
    # True теж int, тому bool виключаємо окремо
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


class SourceError(Exception):
    """Помилка отримання чи читання даних; текст безпечний для виведення."""


def _read_local(path: Path) -> object:
    """Викликає load_response і перетворює винятки читання на SourceError."""
    try:
        return load_response(path)
    # UnicodeDecodeError і JSONDecodeError - підкласи ValueError, тому ловимо їх першими
    except UnicodeDecodeError:
        raise SourceError(f"файл {path} не є текстом у кодуванні UTF-8") from None
    except json.JSONDecodeError as exc:
        raise SourceError(
            f"файл {path} містить некоректний JSON (рядок {exc.lineno}, стовпець {exc.colno})"
        ) from None
    except FileNotFoundError:
        raise SourceError(f"файл {path} не знайдено") from None
    except OSError as exc:
        raise SourceError(
            f"не вдалося прочитати файл {path} ({type(exc).__name__})"
        ) from None


def _fetch_remote(cve_id: str) -> object:
    """Викликає fetch_response і перетворює мережеві винятки на SourceError.

    Текст мережевих винятків, заголовки й тіло відповіді не виводяться.
    """
    try:
        return api_client.fetch_response(cve_id)
    # from None: не показуємо оригінальний виняток (там може бути URL/деталі)
    except requests.exceptions.Timeout:
        raise SourceError(
            "NVD не відповів вчасно (таймаут з'єднання або читання)"
        ) from None
    except requests.exceptions.ConnectionError:
        raise SourceError(
            "не вдалося з'єднатися з NVD; перевірте мережу або запустіть з --input"
        ) from None
    except requests.exceptions.HTTPError as exc:
        # лише код статусу, без тіла відповіді
        response = exc.response
        status = response.status_code if response is not None else "невідомий"
        hint = ""
        # NVD на недійсний ключ відповідає 404 із заголовком message: Invalid apiKey.
        nvd_message = response.headers.get("message") if response is not None else None
        if isinstance(nvd_message, str) and "apikey" in nvd_message.lower():
            hint = "; NVD відхилив ключ API - перевірте змінну NVD_API_KEY"
        raise SourceError(f"NVD повернув HTTP-помилку, статус {status}{hint}") from None
    except api_client.UnexpectedStatusError as exc:
        raise SourceError(
            f"NVD повернув неочікуваний HTTP-статус {exc.status_code} (очікувався 200)"
        ) from None
    except requests.exceptions.JSONDecodeError:
        raise SourceError("відповідь NVD не є коректним JSON") from None
    # базовий клас Requests - останнім, щоб не перехопити конкретніші винятки
    except requests.exceptions.RequestException as exc:
        raise SourceError(f"помилка HTTP-запиту ({type(exc).__name__})") from None


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI; повертає код завершення."""
    if not _is_valid_variant(VARIANT_NUMBER):
        _error("VARIANT_NUMBER у shared/student.py має бути цілим числом від 1 до 15")
        return EXIT_USAGE_ERROR

    # при помилці аргументів argparse сам робить SystemExit(2)
    args = build_parser().parse_args(argv)

    try:
        if args.input is not None:
            payload = _read_local(args.input)
        else:
            payload = _fetch_remote(args.cve)
    except SourceError as exc:
        _error(str(exc))
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        _error(f"дані не відповідають очікуваній структурі: {exc}")
        return EXIT_DATA_ERROR

    # ensure_ascii=False - не екранує кирилицю та інший юнікод
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
