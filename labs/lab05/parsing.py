"""Розбір HTML-сторінки з картками спостережень у первинні записи.

Модуль працює лише з текстом HTML: файли не читає і чисел не перетворює.
Усі значення в записах - рядки, як вони є на сторінці (без пробілів по краях).
"""

from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
# шукаємо картки тільки всередині контейнера, тому <aside> зі span.y не потрапить
CARD_SELECTOR = "article.measurement"

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """На сторінці немає контейнера main#measurements або карток у ньому."""


def _field_text(card: Tag, selector: str) -> str:
    """Текст першого елемента за селектором у межах картки; '' якщо елемента немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attr_text(element: Tag | None, name: str) -> str:
    """Значення атрибута як рядок без пробілів по краях; '' якщо його немає."""
    if element is None:
        return ""
    value = element.get(name)
    if value is None:
        return ""
    # багатозначні атрибути (наприклад class) bs4 повертає списком
    if isinstance(value, list):
        value = " ".join(value)
    return str(value).strip()


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Повертає первинні записи всіх карток сторінки в порядку їх появи.

    Кожне поле збирається в межах своєї картки, тож пропущений елемент
    не зсуває значення сусідніх карток.
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(f"не знайдено контейнер {CONTAINER_SELECTOR}")

    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"у контейнері {CONTAINER_SELECTOR} немає карток {CARD_SELECTOR}"
        )

    records: list[dict[str, object]] = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attr_text(card, "data-id"),
                "observed_at": _attr_text(card.select_one("time"), "datetime"),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records
