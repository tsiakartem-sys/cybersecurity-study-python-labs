"""Очищення первинної таблиці, групові зведення, NumPy-показники та кореляція.

Функції не читають і не записують файлів: вони отримують DataFrame і
повертають нові таблиці або словники з числами Python.
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

GROUPS = ("group-1", "group-2", "group-3", "group-4")
# дозволені позначення пропуску y (за первинним текстом, до перетворення)
MISSING_Y_MARKERS = frozenset({"", "—"})
DATE_PATTERN = r"\d{4}-\d{2}-\d{2}"
MIN_PAIRS = 3

CLEAN_COLUMNS = RAW_COLUMNS
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]

STATUS_OK = "ok"
STATUS_INSUFFICIENT = "insufficient_data"
STATUS_CONSTANT = "constant_input"


@dataclass(frozen=True)
class VariantSettings:
    """Предметна сфера варіанта та поріг T для y."""

    number: int
    domain: str
    unit: str
    x_label: str
    y_label: str
    threshold: float


# реалізовано лише власний варіант (див. розділ 5 методички)
VARIANT_SETTINGS = {
    8: VariantSettings(
        number=8,
        domain="Спортивні тренування",
        unit="тренування",
        x_label="Тривалість, хв",
        y_label="Витрати енергії, ккал",
        threshold=500,
    ),
}


class CalculationError(ArithmeticError):
    """Обчислення дало NaN або нескінченність там, де очікувалось число."""


class QualityError(ValueError):
    """Не виконується raw_count = rejected_count + duplicate_count + clean_count."""


@dataclass
class CleaningResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


def _to_number(text: pd.Series) -> pd.Series:
    """Рядок -> float; десяткова кома дозволена; непридатний текст -> NaN."""
    normalized = text.astype(str).str.strip().str.replace(",", ".", regex=False)
    return pd.to_numeric(normalized, errors="coerce").astype(float)


def _is_valid_number(values: pd.Series) -> pd.Series:
    """Скінченне невід'ємне число (NaN, ±inf і від'ємні значення не проходять)."""
    finite = pd.Series(np.isfinite(values.to_numpy(dtype=float)), index=values.index)
    return finite & (values >= 0)


def clean_records(raw: pd.DataFrame) -> CleaningResult:
    """Застосовує правила розділу 3.3 у визначеному порядку.

    1) обов'язкові поля; 2) числа x та y; 3) відхилення з причиною;
    4) видалення повторних record_id (лишається перша поява в порядку рядків raw).
    """
    raw = raw.reindex(columns=RAW_COLUMNS).reset_index(drop=True)
    text = raw[["record_id", "observed_at", "group", "x", "y"]].fillna("").astype(str)
    text = text.apply(lambda column: column.str.strip())

    record_id_ok = text["record_id"] != ""
    # спершу точний формат YYYY-MM-DD (регулярка лише для вже виділеного тексту),
    # потім реальність дати: 2026-02-30 перетвориться на NaT
    dates = pd.to_datetime(text["observed_at"], format="%Y-%m-%d", errors="coerce")
    date_ok = text["observed_at"].str.fullmatch(DATE_PATTERN) & dates.notna()
    group_ok = text["group"].isin(GROUPS)

    x = _to_number(text["x"])
    x_ok = _is_valid_number(x)

    y_missing = text["y"].isin(MISSING_Y_MARKERS)
    y = _to_number(text["y"]).where(~y_missing)
    y_ok = y_missing | _is_valid_number(y)

    # перша причина, що спрацювала, у порядку перевірок
    reason = pd.Series(
        np.select(
            [~record_id_ok, ~date_ok, ~group_ok, ~x_ok, ~y_ok],
            [
                "порожній record_id",
                "observed_at не є реальною датою у форматі YYYY-MM-DD",
                "group не належить до group-1..group-4",
                "x не є скінченним невід'ємним числом",
                "y не є скінченним невід'ємним числом або дозволеним пропуском",
            ],
            default="",
        ),
        index=raw.index,
    )
    valid = reason == ""

    rejected = raw.loc[~valid].copy()
    rejected["reason"] = reason[~valid]
    rejected = rejected.reindex(columns=REJECTED_COLUMNS).reset_index(drop=True)

    candidates = pd.DataFrame(
        {
            "source_file": raw["source_file"],
            "card_index": raw["card_index"],
            "record_id": text["record_id"],
            "observed_at": dates,
            "group": text["group"],
            "x": x,
            "y": y,
        }
    ).loc[valid]
    # ключ - лише record_id: походження (файл, позиція) у ключ не входить
    clean = candidates.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reindex(columns=CLEAN_COLUMNS).reset_index(drop=True)

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(candidates) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    lost = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if quality["raw_count"] != lost:
        raise QualityError(f"баланс рядків порушено: {quality}")
    return CleaningResult(clean=clean, rejected=rejected, quality=quality)


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення по групах: кількості, середнє й медіана відомих y, кількість y >= T."""
    if clean.empty:
        return pd.DataFrame(columns=SUMMARY_COLUMNS)
    # NaN >= T дає False, тож невідомі y не рахуються в above_count
    data = clean.assign(above=clean["y"] >= threshold)
    summary = (
        data.groupby("group", sort=True)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("above", "sum"),
        )
        .reset_index()
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = summary["above_count"].astype(int)
    return summary.reindex(columns=SUMMARY_COLUMNS)


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("серед відомих y є нескінченні значення")
    mean = float(np.mean(values))
    std = float(np.std(values, ddof=0))
    if not (np.isfinite(mean) and np.isfinite(std)):
        raise CalculationError("середнє або стандартне відхилення y не є скінченним")
    return {"mean_y": mean, "std_y": std}


def correlation(x: pd.Series, y: pd.Series) -> dict[str, object]:
    """Коефіцієнт Пірсона за повними парами (x, y) з одних і тих самих рядків."""
    # одна маска на обидва стовпці - пари не розходяться
    complete = x.notna() & y.notna()
    xs = x[complete].to_numpy(dtype=float)
    ys = y[complete].to_numpy(dtype=float)
    pairs = int(complete.sum())

    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": STATUS_INSUFFICIENT}
    if np.all(xs == xs[0]) or np.all(ys == ys[0]):
        return {"pairs": pairs, "r": None, "status": STATUS_CONSTANT}

    r = float(stats.pearsonr(xs, ys).statistic)
    if not np.isfinite(r):
        raise CalculationError(
            f"pearsonr повернув нескінченне значення для {pairs} пар"
        )
    return {"pairs": pairs, "r": r, "status": STATUS_OK}


def correlation_report(clean: pd.DataFrame) -> dict[str, object]:
    """Кореляція для всього чистого набору та окремо для кожної групи."""
    by_group = {
        str(name): correlation(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {"overall": correlation(clean["x"], clean["y"]), "by_group": by_group}


def build_summary(
    variant: int,
    threshold: float,
    quality: dict[str, int],
    numbers: dict[str, float | None],
    correlations: dict[str, object],
) -> dict[str, object]:
    """Структура summary.json (розділ 6.2) лише з чисел Python і None."""
    return {
        "variant": int(variant),
        "threshold": threshold,
        "quality": {key: int(value) for key, value in quality.items()},
        "numpy_summary": numbers,
        "correlation": correlations,
    }


def top_groups(summary: pd.DataFrame) -> tuple[list[str], int]:
    """Група або групи з найбільшим above_count і саме це значення."""
    if summary.empty:
        return [], 0
    best = int(summary["above_count"].max())
    names = summary.loc[summary["above_count"] == best, "group"].astype(str)
    return names.tolist(), best


def describe_r(r: float) -> str:
    """Словесна оцінка сили лінійного зв'язку (навчальна шкала)."""
    strength = abs(r)
    if strength >= 0.9:
        level = "дуже сильний"
    elif strength >= 0.7:
        level = "сильний"
    elif strength >= 0.4:
        level = "помірний"
    elif strength >= 0.2:
        level = "слабкий"
    else:
        level = "практично відсутній"
    direction = "додатний" if r > 0 else "від'ємний"
    return f"{level} {direction}" if strength >= 0.2 else level
