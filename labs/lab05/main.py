"""CLI: дві HTML-сторінки -> чисті таблиці, групове зведення та summary.json.

Запуск з кореня репозиторію::

    python -m labs.lab05.main --input-dir labs/lab05/data/variant_08 \\
        --output-dir labs/lab05/results/run_08

Коди завершення: 0 - усі чотири файли записано; 1 - помилка вхідних даних,
обчислення або запису; 2 - неправильні аргументи чи налаштування варіанта.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from labs.lab05 import analysis
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2

PAGE_FILES = ("page_1.html", "page_2.html")
OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")


class LabError(Exception):
    """Очікувана помилка запуску; текст безпечно показати користувачу."""


@dataclass
class Report:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    summary: pd.DataFrame
    summary_json: str
    data: dict[str, object]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Парсинг двох HTML-сторінок варіанта та аналітичний звіт.",
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="каталог із page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="новий або порожній каталог для результатів",
    )
    return parser


def read_page(path: Path) -> str:
    """Читає UTF-8-файл сторінки; помилки перетворює на LabError."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise LabError(f"файл {path} не знайдено") from None
    except UnicodeDecodeError:
        raise LabError(f"файл {path} не є текстом у кодуванні UTF-8") from None
    except OSError as exc:
        raise LabError(f"не вдалося прочитати {path} ({type(exc).__name__})") from None


def load_raw(input_dir: Path) -> pd.DataFrame:
    """Первинна таблиця з обох сторінок: спершу page_1.html, потім page_2.html."""
    if not input_dir.is_dir():
        raise LabError(f"каталог вхідних даних {input_dir} не знайдено")
    records: list[dict[str, object]] = []
    for name in PAGE_FILES:
        path = input_dir / name
        try:
            records.extend(parse_page(read_page(path), name))
        except PageStructureError as exc:
            raise LabError(f"неправильна структура сторінки {path}: {exc}") from None
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def check_output_dir(output_dir: Path) -> None:
    """Дозволяє лише новий або порожній каталог, щоб не перезаписати результати."""
    if not output_dir.exists():
        return
    if not output_dir.is_dir():
        raise LabError(f"{output_dir} існує і не є каталогом")
    if any(output_dir.iterdir()):
        raise LabError(
            f"каталог результатів {output_dir} не порожній; "
            "вкажіть новий або порожній каталог"
        )


def analyse(raw: pd.DataFrame, settings: analysis.VariantSettings) -> Report:
    """Уся обробка в пам'яті; нічого не записує."""
    cleaned = analysis.clean_records(raw)
    if cleaned.clean.empty:
        raise LabError("після очищення не залишилось жодного придатного рядка")
    summary = analysis.group_summary(cleaned.clean, settings.threshold)
    numbers = analysis.numpy_summary(cleaned.clean)
    correlations = analysis.correlation_report(cleaned.clean)
    data = analysis.build_summary(
        settings.number, settings.threshold, cleaned.quality, numbers, correlations
    )
    # allow_nan=False: NaN/inf у звіті - помилка ще до запису файлів
    summary_json = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False)
    return Report(cleaned.clean, cleaned.rejected, summary, summary_json, data)


def write_outputs(report: Report, output_dir: Path) -> None:
    """Записує чотири файли; у разі збою повідомляє про неповний результат."""
    csv_options = {"index": False, "encoding": "utf-8", "lineterminator": "\n"}
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        # date_format - дати як YYYY-MM-DD; пропущений y лишається порожньою коміркою
        report.clean.to_csv(
            output_dir / "clean.csv", date_format="%Y-%m-%d", **csv_options
        )
        report.rejected.to_csv(output_dir / "rejected.csv", **csv_options)
        report.summary.to_csv(output_dir / "group_summary.csv", **csv_options)
        (output_dir / "summary.json").write_text(
            report.summary_json + "\n", encoding="utf-8"
        )
    except OSError as exc:
        raise LabError(
            f"не вдалося записати результати в {output_dir} ({type(exc).__name__}); "
            "результат неповний"
        ) from None


def conclusion(report: Report, settings: analysis.VariantSettings) -> str:
    """Короткий предметний висновок за завданням 4."""
    threshold = f"{settings.threshold:g}"
    names, best = analysis.top_groups(report.summary)
    lines = [
        f"Відбір: {settings.unit} з витратами енергії y >= {threshold} ккал.",
        f"Найбільше таких записів ({best}): {', '.join(names) or 'немає'}.",
    ]
    correlations = report.data["correlation"]
    assert isinstance(correlations, dict)
    overall = correlations["overall"]
    if overall["status"] == analysis.STATUS_OK:
        lines.append(
            f"Загальний r = {overall['r']:.3f} за {overall['pairs']} парами: "
            f"{analysis.describe_r(overall['r'])} лінійний зв'язок x та y."
        )
    else:
        lines.append(f"Загальна кореляція: {overall['status']}.")
    for name, result in correlations["by_group"].items():
        if result["status"] == analysis.STATUS_OK:
            text = f"r = {result['r']:.3f}"
        else:
            text = result["status"]
        lines.append(f"  {name}: {text} ({result['pairs']} пар)")
    return "\n".join(lines)


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI; повертає код завершення."""
    settings = analysis.VARIANT_SETTINGS.get(VARIANT_NUMBER)
    if settings is None:
        _error(f"немає налаштувань для варіанта {VARIANT_NUMBER} (shared/student.py)")
        return EXIT_USAGE_ERROR

    args = build_parser().parse_args(argv)

    try:
        check_output_dir(args.output_dir)
        raw = load_raw(args.input_dir)
        report = analyse(raw, settings)
    except LabError as exc:
        _error(str(exc))
        return EXIT_DATA_ERROR
    except (analysis.CalculationError, analysis.QualityError, ValueError) as exc:
        _error(f"помилка обчислення: {exc}")
        return EXIT_DATA_ERROR

    try:
        write_outputs(report, args.output_dir)
    except LabError as exc:
        _error(str(exc))
        return EXIT_DATA_ERROR

    quality = report.data["quality"]
    print(f"Варіант {settings.number}: {settings.domain}")
    print(f"Якість даних: {quality}")
    print(conclusion(report, settings))
    print(f"Готово: {', '.join(OUTPUT_FILES)} збережено в {args.output_dir}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
