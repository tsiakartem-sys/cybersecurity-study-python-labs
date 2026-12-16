"""Тести парсингу, очищення, зведень, кореляції та CLI лабораторної №5."""

import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05 import analysis, main
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "variant_08"


def card(
    record_id: str = "T-1",
    date: str = "2026-10-19",
    group: str = "group-1",
    x: str = "10",
    y: str | None = "100",
) -> str:
    """HTML однієї картки; y=None - елемента .y немає взагалі."""
    y_html = "" if y is None else f'<span class="y">{y}</span>'
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f"<h2>Спостереження <span>1</span></h2>"
        f'<time datetime="{date}">Дата: {date}</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span>{y_html}</article>'
    )


def page(*cards: str, outside: str = "") -> str:
    return (
        f"<html><body>{outside}<main id='measurements'>"
        f"{''.join(cards)}</main></body></html>"
    )


def raw_frame(rows: list[dict[str, object]]) -> pd.DataFrame:
    """Первинна таблиця з потрібними стовпцями; бракуючі поля - порожні рядки."""
    base = {"source_file": "page_1.html", "observed_at": "2026-10-19"}
    filled = []
    for index, row in enumerate(rows, start=1):
        record = {"card_index": index, "group": "group-1", "y": "", **base, **row}
        filled.append(record)
    return pd.DataFrame(filled, columns=RAW_COLUMNS)


def control_frame() -> pd.DataFrame:
    """Контрольний приклад розділу 6.2: x=[1,2,3], y=[10, пропуск, 30]."""
    return raw_frame(
        [
            {"record_id": "A", "x": "1", "y": "10"},
            {"record_id": "B", "x": "2", "y": ""},
            {"record_id": "C", "x": "3", "y": "30"},
        ]
    )


# --- Розбір HTML ---------------------------------------------------------------


def test_card_inside_container_is_parsed_and_outside_is_skipped() -> None:
    html = page(
        card("V08-001", x=" 15 ", y=" 12,5 "),
        outside='<aside><span class="y">999999</span>Це не запис.</aside>'
        '<article class="measurement" data-id="OUT"></article>',
    )
    records = parse_page(html, "page_1.html")

    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V08-001",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "15",
            "y": "12,5",
        }
    ]


def test_missing_field_stays_in_its_own_card() -> None:
    records = parse_page(page(card("A", y=None), card("B", y="7")), "p.html")

    assert [r["y"] for r in records] == ["", "7"]
    assert [r["card_index"] for r in records] == [1, 2]


@pytest.mark.parametrize(
    "html",
    [
        "<html><body><article class='measurement'></article></body></html>",
        "<html><body><main id='measurements'><p>порожньо</p></main></body></html>",
    ],
)
def test_page_without_container_or_cards_is_structure_error(html: str) -> None:
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


def test_variant_pages_have_twenty_cards_each() -> None:
    for name in main.PAGE_FILES:
        html = (DATA_DIR / name).read_text(encoding="utf-8")
        assert len(parse_page(html, name)) == 20


# --- Очищення ------------------------------------------------------------------


def test_decimal_comma_is_converted() -> None:
    result = analysis.clean_records(
        raw_frame([{"record_id": "A", "x": "1,5", "y": " 25,00 "}])
    )

    assert result.clean.loc[0, "x"] == pytest.approx(1.5)
    assert result.clean.loc[0, "y"] == pytest.approx(25.0)
    assert pd.api.types.is_float_dtype(result.clean["y"])
    assert pd.api.types.is_datetime64_any_dtype(result.clean["observed_at"])


def test_missing_y_is_kept_and_wrong_y_text_is_rejected() -> None:
    raw = raw_frame(
        [
            {"record_id": "EMPTY", "x": "1", "y": ""},
            {"record_id": "DASH", "x": "2", "y": "—"},
            {"record_id": "ZERO", "x": "3", "y": "0"},
            {"record_id": "BAD", "x": "4", "y": "abc"},
        ]
    )
    result = analysis.clean_records(raw)

    assert result.clean["record_id"].tolist() == ["EMPTY", "DASH", "ZERO"]
    assert result.clean["y"].isna().tolist() == [True, True, False]
    assert result.rejected["record_id"].tolist() == ["BAD"]
    # у rejected лишається первинний текст і непорожня причина
    assert result.rejected.loc[0, "y"] == "abc"
    assert result.rejected.loc[0, "reason"]
    assert result.quality["missing_y_count"] == 2


@pytest.mark.parametrize(
    ("row", "fragment"),
    [
        ({"record_id": "  ", "x": "1"}, "record_id"),
        ({"record_id": "A", "x": "1", "observed_at": "2026-02-30"}, "observed_at"),
        ({"record_id": "A", "x": "1", "observed_at": "2026-1-05"}, "observed_at"),
        ({"record_id": "A", "x": "1", "group": "group-5"}, "group"),
        ({"record_id": "A", "x": ""}, "x"),
        ({"record_id": "A", "x": "-1"}, "x"),
        ({"record_id": "A", "x": "NaN"}, "x"),
        ({"record_id": "A", "x": "inf"}, "x"),
        ({"record_id": "A", "x": "1", "y": "-0,5"}, "y"),
    ],
)
def test_invalid_rows_are_rejected_with_reason(
    row: dict[str, object], fragment: str
) -> None:
    result = analysis.clean_records(raw_frame([row]))

    assert result.clean.empty
    assert fragment in result.rejected.loc[0, "reason"]


def test_duplicate_id_keeps_first_valid_occurrence() -> None:
    raw = raw_frame(
        [
            {"record_id": "A", "x": "bad", "y": "1"},  # відхилений - не "перша поява"
            {"record_id": "A", "x": "2", "y": "20", "source_file": "page_1.html"},
            {"record_id": "B", "x": "3", "y": "30"},
            {"record_id": "A", "x": "9", "y": "90", "source_file": "page_2.html"},
        ]
    )
    result = analysis.clean_records(raw)

    assert result.clean["record_id"].tolist() == ["A", "B"]
    first = result.clean.iloc[0]
    assert (first["source_file"], first["card_index"], first["y"]) == (
        "page_1.html",
        2,
        20.0,
    )
    assert result.quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 0,
    }


# --- Контрольний приклад 6.2 ------------------------------------------------------


def test_control_example_summary_numpy_and_correlation() -> None:
    result = analysis.clean_records(control_frame())
    summary = analysis.group_summary(result.clean, threshold=30)

    assert summary.to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": pytest.approx(20.0),
            "median_y": pytest.approx(20.0),
            "above_count": 1,
        }
    ]
    assert analysis.numpy_summary(result.clean) == {
        "mean_y": pytest.approx(20.0),
        "std_y": pytest.approx(10.0),
    }
    report = analysis.correlation_report(result.clean)
    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert report == {"overall": expected, "by_group": {"group-1": expected}}


def test_control_example_summary_json_matches_sample() -> None:
    result = analysis.clean_records(control_frame())
    data = analysis.build_summary(
        1,
        30,
        result.quality,
        analysis.numpy_summary(result.clean),
        analysis.correlation_report(result.clean),
    )
    text = json.dumps(data, allow_nan=False)

    assert json.loads(text) == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }


def test_group_without_known_y_has_empty_mean_and_zero_above() -> None:
    raw = raw_frame(
        [
            {"record_id": "A", "x": "1", "y": "", "group": "group-2"},
            {"record_id": "B", "x": "2", "y": "40", "group": "group-1"},
        ]
    )
    clean = analysis.clean_records(raw).clean
    summary = analysis.group_summary(clean, threshold=30)

    assert summary["group"].tolist() == ["group-1", "group-2"]
    empty = summary.iloc[1]
    assert pd.isna(empty["mean_y"]) and pd.isna(empty["median_y"])
    assert empty["above_count"] == 0


def test_all_y_missing_gives_null_numbers() -> None:
    clean = analysis.clean_records(control_frame().assign(y="")).clean

    assert analysis.numpy_summary(clean) == {"mean_y": None, "std_y": None}
    assert analysis.correlation(clean["x"], clean["y"])["status"] == (
        "insufficient_data"
    )


# --- Кореляція -----------------------------------------------------------------


def test_reversed_pairs_give_r_close_to_minus_one() -> None:
    result = analysis.correlation(
        pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0])
    )

    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_column_gives_constant_input() -> None:
    result = analysis.correlation(
        pd.Series([100.0, 100.0, 100.0]), pd.Series([1.0, 2.0, 3.0])
    )

    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pairs_are_taken_from_same_rows() -> None:
    # якщо прибирати пропуски окремо, пари зсунуться і r стане іншим
    x = pd.Series([1.0, None, 2.0, 3.0, 4.0])
    y = pd.Series([1.0, 50.0, None, 3.0, 4.0])
    result = analysis.correlation(x, y)

    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1.0)


def test_insufficient_is_checked_before_constant() -> None:
    result = analysis.correlation(pd.Series([5.0, 5.0]), pd.Series([1.0, 2.0]))

    assert result["status"] == "insufficient_data"


# --- CLI -----------------------------------------------------------------------


def write_pages(directory: Path, first: str, second: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(first, encoding="utf-8")
    (directory / "page_2.html").write_text(second, encoding="utf-8")
    return directory


def run(input_dir: Path, output_dir: Path) -> int:
    return main.main(["--input-dir", str(input_dir), "--output-dir", str(output_dir)])


def test_full_run_on_variant_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "run_08"

    assert run(DATA_DIR, out) == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(main.OUTPUT_FILES)
    assert "Готово" in capsys.readouterr().out

    data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert data["variant"] == 8
    assert data["threshold"] == 500
    assert data["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert data["correlation"]["overall"]["pairs"] == 32
    assert data["correlation"]["by_group"]["group-4"]["status"] == "constant_input"

    summary = pd.read_csv(out / "group_summary.csv")
    assert summary["rows"].tolist() == [9, 9, 8, 8]
    assert summary["known_y"].tolist() == [8, 8, 8, 8]
    # y = 500 у V08-020 рівно на межі порога і має врахуватися
    assert summary["above_count"].tolist() == [3, 3, 3, 4]

    clean_text = (out / "clean.csv").read_text(encoding="utf-8")
    assert "V08-033,2026-10-21,group-1,338.0,\n" in clean_text
    rejected = pd.read_csv(out / "rejected.csv", keep_default_na=False)
    assert rejected["reason"].ne("").all()
    assert len(rejected) == 4


def test_empty_rejected_file_has_headers(tmp_path: Path) -> None:
    html = page(card("A", y="600"), card("B", x="20", y="700"))
    source = write_pages(tmp_path / "in", html, page(card("C", x="30", y="800")))
    out = tmp_path / "out"

    assert run(source, out) == 0
    header = (out / "rejected.csv").read_text(encoding="utf-8").strip()
    assert header == ",".join(analysis.REJECTED_COLUMNS)


def test_all_y_missing_run_writes_nulls(tmp_path: Path) -> None:
    source = write_pages(
        tmp_path / "in", page(card("A", y="—")), page(card("B", x="5", y=""))
    )
    out = tmp_path / "out"

    assert run(source, out) == 0
    data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert data["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert data["correlation"]["overall"]["status"] == "insufficient_data"


def test_non_empty_output_dir_is_not_overwritten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    old = out / "summary.json"
    old.write_text("старий результат", encoding="utf-8")

    assert run(DATA_DIR, out) == 1
    assert old.read_text(encoding="utf-8") == "старий результат"
    assert "не порожній" in capsys.readouterr().err


def test_missing_page_file_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "in"
    source.mkdir()
    (source / "page_1.html").write_text(page(card()), encoding="utf-8")
    out = tmp_path / "out"

    assert run(source, out) == 1
    assert "page_2.html" in capsys.readouterr().err
    assert not out.exists()


def test_invalid_utf8_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = write_pages(tmp_path / "in", page(card()), page(card("B")))
    (source / "page_2.html").write_bytes(b"<html>\xff\xfe</html>")

    assert run(source, tmp_path / "out") == 1
    assert "UTF-8" in capsys.readouterr().err


def test_wrong_structure_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = write_pages(tmp_path / "in", page(card()), "<html><body></body></html>")

    assert run(source, tmp_path / "out") == 1
    err = capsys.readouterr().err
    assert "структура" in err and "Traceback" not in err


def test_no_valid_rows_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = write_pages(
        tmp_path / "in", page(card(x="-1")), page(card("B", group="group-9"))
    )
    out = tmp_path / "out"

    assert run(source, out) == 1
    assert "придатного" in capsys.readouterr().err
    assert not out.exists()


def test_missing_arguments_exit_with_usage_code() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main.main([])
    assert exc_info.value.code == 2


def test_write_failure_reports_incomplete_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(pd.DataFrame, "to_csv", fail)

    assert run(DATA_DIR, tmp_path / "out") == 1
    captured = capsys.readouterr()
    assert "неповний" in captured.err
    assert "Готово" not in captured.out
