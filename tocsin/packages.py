"""Match an advisory on its packages. A text keyword can match a different product with the same name."""

from .config import Config
from .model import Item


def _ecosystem(package: str) -> str:
    return package.partition(" ")[0]


def _is_listed(package: str, packages: Config) -> bool:
    """Return True if the config lists the package, or a parent path of it.

    A Go module can have a version or a sub-package after its path:
    "github.com/example/server" also matches "github.com/example/server/v2".
    """
    ecosystem, _, name = package.partition(" ")
    listed = [wanted.lower() for wanted in packages.get(ecosystem, [])]
    return any(name == wanted or name.startswith(f"{wanted}/") for wanted in listed)


def decide(item: Item, packages: Config) -> bool:
    """Return True if the package lists decide about the item, and not the keywords.

    This is so for an item with a package of an ecosystem that has a list.
    """
    return any(_ecosystem(package) in packages for package in item.packages)


def listed_package(item: Item, packages: Config) -> str:
    """Return the first package of the item that the config lists, or an empty text."""
    return next((package for package in item.packages if _is_listed(package, packages)), "")
