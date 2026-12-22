import pytest

from app import versions


@pytest.mark.parametrize("text,want", [
    ("0.0.0", (0, 0, 0)), ("1.2.3", (1, 2, 3)), ("1.10.0", (1, 10, 0)),
    ("999999999.999999999.999999999", (999999999,) * 3), ("10.0.100", (10, 0, 100)),
])
def test_valid(text, want):
    assert versions.parse("plain", text) == want
    assert versions.key("plain", text) == want


@pytest.mark.parametrize("text", [
    "", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "-1.2.3", "1.2.-3", "+1.2.3",
    "1.2.3 ", " 1.2.3", "1.2.3\n", "1..3", "a.b.c", "1.2.x", "1.2.3-rc1", "v1.2.3",
    "1000000000.0.0", "0.1000000000.0", "0.0.1000000000", "١.٢.٣", "1_0.0.0", "1.2.3e0",
    None, 1, 1.5, True, [], {}, ("1", "2", "3"), b"1.2.3",
])
def test_invalid(text):
    assert versions.parse("plain", text) is None


def test_key_rejects_invalid():
    with pytest.raises(ValueError):
        versions.key("plain", "1.2")


def test_numeric_not_textual_order():
    assert versions.key("plain", "1.10.0") > versions.key("plain", "1.9.0")
    assert versions.key("plain", "2.0.0") > versions.key("plain", "1.99.99")
    assert versions.key("plain", "0.0.10") > versions.key("plain", "0.0.9")
    assert sorted(["1.10.0", "1.9.0", "1.2.0"], key=lambda v: versions.key("plain", v)) == ["1.2.0", "1.9.0", "1.10.0"]


def test_range_bounds():
    r = {"introduced": "1.0.0", "fixed": "1.2.0"}
    assert versions.inside("plain", "1.0.0", [r])          # introduced is inclusive
    assert versions.inside("plain", "1.1.9", [r])
    assert not versions.inside("plain", "1.2.0", [r])      # fixed is exclusive
    assert not versions.inside("plain", "0.9.9", [r])
    assert not versions.inside("plain", "1.10.0", [r])


def test_open_ended_ranges():
    assert versions.inside("plain", "0.0.0", [{"introduced": None, "fixed": "1.0.0"}])
    assert not versions.inside("plain", "1.0.0", [{"introduced": None, "fixed": "1.0.0"}])
    assert versions.inside("plain", "999.0.0", [{"introduced": "2.0.0", "fixed": None}])
    assert not versions.inside("plain", "1.9.9", [{"introduced": "2.0.0", "fixed": None}])
    assert versions.inside("plain", "5.5.5", [{"introduced": None, "fixed": None}])


def test_any_range_counts():
    rs = [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": "2.0.0", "fixed": "2.5.0"}]
    assert versions.inside("plain", "2.4.9", rs)
    assert not versions.inside("plain", "1.5.0", rs)
    assert not versions.inside("plain", "1.5.0", [])
