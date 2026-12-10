from collections.abc import Iterator
from datetime import datetime, timezone

import pytest

from tocsin import cve
from tocsin.model import Item

def make_item(item_id: str, **fields: object) -> Item:
    """Return an item with the id as its title and a link that has the id.

    The date is the time of the call, so the item is always in the time window of the bot.
    """
    published = datetime.now(timezone.utc)
    values = {"title": item_id, "link": f"https://x.example/{item_id}", "published": published, **fields}
    return Item(item_id, **values)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def empty_cve_cache() -> Iterator[None]:
    cve.score.cache_clear()
    yield
