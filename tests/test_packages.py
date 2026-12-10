from conftest import make_item

from tocsin import packages

LISTS = {"pip": ["FastAPI", "requests"], "go": ["github.com/example/server"]}


def test_package_of_a_listed_ecosystem_is_decided_by_the_lists() -> None:
    assert packages.decide(make_item("a", packages=("pip django",)), LISTS)


def test_item_with_no_packages_or_an_ecosystem_with_no_list_is_not_decided_by_the_lists() -> None:
    assert not packages.decide(make_item("a"), LISTS)
    assert not packages.decide(make_item("b", packages=("npm fastapi",)), LISTS)


def test_listed_package_ignores_the_case_of_the_config() -> None:
    assert packages.listed_package(make_item("a", packages=("pip django", "pip fastapi")), LISTS) == "pip fastapi"


def test_same_name_in_a_different_ecosystem_is_not_listed() -> None:
    assert packages.listed_package(make_item("a", packages=("npm requests",)), LISTS) == ""


def test_name_that_only_starts_with_a_listed_name_is_not_listed() -> None:
    assert packages.listed_package(make_item("a", packages=("pip requests-oauthlib",)), LISTS) == ""


def test_go_module_with_a_version_after_the_listed_path_is_listed() -> None:
    item = make_item("a", packages=("go github.com/example/server/v2",))
    assert packages.listed_package(item, LISTS) == "go github.com/example/server/v2"
