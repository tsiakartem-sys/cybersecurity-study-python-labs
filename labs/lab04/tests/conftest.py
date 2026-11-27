"""Спільні фікстури: ізоляція від мережі та ключа, свіжа синтетична відповідь."""

import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Прибирає успадкований ключ і забороняє справжні запити Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    # requests.get усередині викликає Session.request -> без нього мережі немає
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Новий словник синтетичної відповіді для кожного тесту."""
    # щоразу новий dict - тести не впливають один на одного
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def sample_path() -> Path:
    """Шлях до синтетичної відповіді в репозиторії."""
    return SAMPLE_PATH
