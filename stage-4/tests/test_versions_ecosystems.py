"""The four ecosystems' versions (stage-2 spec, "Versions"): what is valid, and the order."""
import itertools

import pytest

from app import versions as V


def parse(eco, text):
    return V.parse(eco, text)


VALID = {
    "plain": ["0.0.0", "1.2.3", "1.10.0", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0",
             "1.0.0-a-b", "1.0.0-alpha.1", "1.0.0+001", "1.0.0-x.-", "1.0.0-rc-1", "1.0.0-1.2.3",
             "1.0.0-A.b.Z", "1.0.0-123456789", "1.0.0-0.0", "1.0.0+a.b-c.7", "1.0.0-1a",
             "1.0.0-a+b-c", "1.0.0+1234567890123"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0", "1.2.3.4.5",
              "0!1", "2.0a0", "2.0b1", "1.0.0.0.0rc9", "999999999!999999999.0",
              "1.0.post0", "10.20.30.40.50.dev999999999", "0.0", "7a1"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1.0", "0:1.0", "1.0-0", "007",
              "1.0~", "1.0.a", "1.0+", "1.0A", "1", "1.2.3-4.5", "1a", "1.0~~", "1.0-~", "1.0-a",
              "1.0-1~bpo1", "999999999:1.0-1", "123456789.123456789-123456789", "1.0.",
              "0", "9" * 9, "1" + "a" * 63],
}
INVALID = {
    "plain": ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", " 1.2.3", "1.2.3 ",
              "1.2.3\n", "1000000000.0.0", "-1.0.0", "1.2.x", "v1.0.0", "1.2.3-rc1", "1..3",
              "١.٢.٣", "1.2.3+1", "1_0.0.0"],
    "wren": ["", "1.4", "1.4.0.0", "1.4.0-", "1.4.0+", "1.4.0-+x", "1.4.0-rc..1", "1.4.0-rc.",
             "1.4.0-.rc", "1.4.0-01", "1.4.0-rc.01", "1.4.0-1234567890", "01.4.0", "1.4.0-rc_1",
             "1.4.0+a b", "v1.4.0", "1.4.0 ", " 1.4.0", "1.4.0\n", "1.4.0+a..b", "1.4.0+.a",
             "1.4.0-é", "1.4.0+é", "1.4.0-rc.2+", "1.4.0+exp+exp", "1000000000.0.0", "1.4.0-00",
             "1.0.0-" + "a" * 59],
    "heron": ["", "1.2.3.4.5.6", "01.0", "1.00", "1.0rc", "1.0rc01", "1.0.rc1", "1.0.post",
              "1.0.dev", "1.0-1", "1.0+local", "1.0.post1.dev2", "1.0a1rc2", "!1.0", "1!",
              "1!!0", "1.0 ", " 1.0", "v1.0", "1.0.post01", "1.0c1", ".1", "1.", "1..0",
              "01!1.0", "1.0a1.post1", "1.0rc1.", "1.0A1", "1.0.POST1", "1.0.0.0.0.0",
              "1000000000", "1.0.dev1000000000", "1!2!3", "1.0\n", "2.0rc-1", "2.0.post-1"],
    "crane": ["", "a1.0", ".1", "~1", "1.0-", "1:", ":1.0", "1.0-1-2", "01:1.0", "1.0_1", "1.0 ",
              " 1.0", "1.0:1", "1.0000000000", "1.2-1234567890", "1:2:3", "1.0\n", "1.0é",
              "-1", "1.0-é", "1-", "1.0/1", "a:1.0", "-1:1.0", "1.0 -1", "1" + "a" * 64,
              "x1.0", "1.0-1.0-1"],
}


@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_valid_versions(eco):
    for text in VALID[eco]:
        assert parse(eco, text) is not None, (eco, text)
        assert V.key(eco, text) == parse(eco, text)


@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_invalid_versions(eco):
    for text in INVALID[eco]:
        assert parse(eco, text) is None, (eco, text)
        with pytest.raises(ValueError):
            V.key(eco, text)


def test_a_version_is_valid_only_in_its_own_ecosystem():
    assert parse("plain", "1.2.3") and parse("wren", "1.2.3") and parse("heron", "1.2.3")
    assert parse("crane", "1.2.3")
    assert parse("plain", "1.4.0-rc.2") is None and parse("wren", "1.4.0-rc.2")
    assert parse("plain", "2.0") is None and parse("heron", "2.0") and parse("crane", "2.0")
    assert parse("wren", "2.0") is None
    assert parse("plain", "1!0.3") is None and parse("heron", "1!0.3")
    assert parse("heron", "2:0.9~rc1-1") is None and parse("crane", "2:0.9~rc1-1")


@pytest.mark.parametrize("bad", [None, 5, 1.5, True, [], {}, b"1.2.3", ("1", "2", "3")])
@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_a_version_that_is_not_text(eco, bad):
    assert parse(eco, bad) is None


@pytest.mark.parametrize("eco", ["pip", "", "Plain", "WREN", None, 5, [], ("plain",)])
def test_an_unknown_ecosystem(eco):
    assert parse(eco, "1.2.3") is None
    with pytest.raises(ValueError):
        V.key(eco, "1.2.3")


def test_the_length_limit_is_64_characters():
    assert V.MAX_LENGTH == 64
    assert parse("wren", "1.0.0-" + "a" * 58) and len("1.0.0-" + "a" * 58) == 64
    assert parse("wren", "1.0.0-" + "a" * 59) is None
    assert parse("crane", "1" + "a" * 63) and parse("crane", "1" + "a" * 64) is None
    longest = "999999999!999999999.999999999.999999999.999999999.999999999"
    assert len(longest) == 59 and parse("heron", longest)
    assert parse("heron", longest + "rc9") and parse("heron", longest + "rc99999") is None


# --- order ----------------------------------------------------------------------------

CHAINS = {
    "plain": [["0.0.1", "0.0.9", "0.0.10", "0.1.0", "0.9.0", "0.10.0", "1.0.0", "1.9.0",
               "1.10.0", "2.0.0", "10.0.0"]],
    "wren": [
        # numbers; a pre-release is older than its release; build metadata is ignored
        ["1.0.0-rc.1", "1.0.0", "1.0.1-0", "1.0.1", "1.1.0", "1.9.0", "1.10.0", "2.0.0-a"],
        # identifier by identifier: alphanumeric < numeric, strings by characters, numbers as
        # numbers, and a prefix is older than the longer one
        ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10",
         "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"],
        ["1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-100", "1.0.0-123456789"],
        ["1.0.0-A", "1.0.0-B", "1.0.0-Z", "1.0.0-a", "1.0.0-b", "1.0.0-b0", "1.0.0-b1",
         "1.0.0-bb", "1.0.0-z"],
        ["1.0.0-a", "1.0.0-a.0", "1.0.0-a.0.0", "1.0.0-a.1", "1.0.0-a-", "1.0.0-a--"],
        ["1.0.0-1", "1.0.0-1.0", "1.0.0-1.0.0", "1.0.0-1.1", "1.0.0-2"],
        ["1.0.0-x", "1.0.0-x.-", "1.0.0-x.-.0", "1.0.0-x.a", "1.0.0-x.0"],
        ["1.0.0-a", "1.0.0-a.b", "1.0.0-a-b", "1.0.0-a0", "1.0.0-a1", "1.0.0-a1.0", "1.0.0-a2"],
    ],
    "heron": [
        ["1.0.dev0", "1.0.dev1", "1.0.dev9", "1.0.dev10", "1.0a0", "1.0a1", "1.0a9", "1.0a10",
         "1.0b0", "1.0b1", "1.0rc0", "1.0rc1", "1.0rc2", "1.0rc10", "1.0", "1.0.post0",
         "1.0.post1", "1.0.post2", "1.0.post10", "1.0.1.dev0", "1.0.1", "1.1.dev0", "1.1"],
        ["0.1", "0.9", "1.0", "1.1", "1.9", "1.10", "1.10.1", "2", "9.9.9.9.9", "10"],
        ["1.0", "1.0.0.0.1", "1.0.0.1", "1.0.1", "1.1"],
        ["0!10", "9999.0", "1!0", "1!0.0.1", "1!1", "2!0.dev1", "2!0a1", "2!0"],
        ["1.0.0rc1", "1.0.0", "1.0.0.post1"],
    ],
    "crane": [
        # ~ is older than the end of a run, which is older than a letter
        ["1.0~~", "1.0~", "1.0~a", "1.0~b", "1.0~rc1", "1.0~rc2", "1.0~rc10", "1.0", "1.0a",
         "1.0b", "1.0.1", "1.0+", "1.0+1", "1.1~", "1.1"],
        # letters before ".", "." before "+", letters as strings
        ["1.0a", "1.0b", "1.0z", "1.0.", "1.0.1", "1.0+"],
        ["1.0A", "1.0B", "1.0Z", "1.0a", "1.0b"],
        # digit runs are numbers
        ["1.2", "1.3", "1.9", "1.10", "1.100", "2", "10", "100.1"],
        ["1.2-1", "1.2-2", "1.2-9", "1.2-10", "1.2-10a", "1.2-11", "1.3"],
        ["1.0-1~bpo1", "1.0-1", "1.0-1a", "1.0-1+b1", "1.0-2~a", "1.0-2"],
        # epochs rule
        ["9.9-9", "1:0", "1:0.1", "2:0~rc1", "2:0", "10:0"],
        ["1.0-~~", "1.0-~", "1.0", "1.0-1", "1.0-a"],
        ["1.a", "1.a1", "1.a2", "1.b", "1.b1"],
    ],
}


@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_order_chains(eco):
    for chain in CHAINS[eco]:
        keys = [V.key(eco, text) for text in chain]
        for (i, a), (j, b) in itertools.combinations(enumerate(keys), 2):
            assert a < b, (eco, chain[i], chain[j])
            assert b > a and a != b and not b < a, (eco, chain[i], chain[j])
            assert a <= b and b >= a and not a >= b
        assert keys == sorted(reversed(keys))
        assert sorted(chain, key=lambda t: V.key(eco, t)) == chain


SAME = {
    "plain": [("1.2.3", "1.2.3"), ("0.0.0", "0.0.0")],
    "wren": [("1.0.0+a", "1.0.0+b"), ("1.0.0", "1.0.0+exp.7"), ("1.0.0-rc.1", "1.0.0-rc.1+x"),
             ("1.0.0+001", "1.0.0+1"), ("1.0.0-rc.2+exp.7", "1.0.0-rc.2")],
    "heron": [("2.0", "2.0.0"), ("2.0", "2.0.0.0.0"), ("0!1.0", "1.0"), ("1.0rc1", "1.0.0rc1"),
              ("1!2", "1!2.0"), ("1.0.post1", "1.0.0.post1"), ("0", "0.0.0"),
              ("1.0.dev0", "1.0.0.dev0"), ("0.0a0", "0a0")],
    "crane": [("1.2", "1.2-0"), ("1.2", "0:1.2"), ("1.01", "1.1"), ("007", "7"),
              ("1.0", "1."), ("1.b", "1.b0"), ("1.0-0", "1.0"), ("0:1.0-1", "1.0-1"), ("1.0-01", "1.0-1"),
              ("1.2-0", "0:1.2-0"), ("1.0.0", "1.0.0-0"), ("1.0", "1.000"), ("1:1.0-1", "1:1.0-001")],
}
NOT_SAME = {
    "plain": [("1.2.3", "1.2.4"), ("1.2.3", "1.3.3"), ("1.2.3", "2.2.3")],
    "wren": [("1.0.0", "1.0.0-0"), ("1.0.0-a", "1.0.0-b"), ("1.0.0-1", "1.0.0-a")],
    "heron": [("1.0", "1.0.1"), ("1!0", "0!0.1"), ("1.0", "1.0.post0"), ("1.0", "1.0rc0"),
              ("1.0.dev0", "1.0a0")],
    "crane": [("1.0", "1.0~"), ("1.0", "1.0a"), ("1.0-1", "1.0-2"), ("1:1.0", "1.0"),
              ("1.0", "1.0.1"), ("1.0", "1.0-1")],
}


@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_the_same_version_written_two_ways(eco):
    for a, b in SAME[eco]:
        assert V.same(eco, a, b) and V.same(eco, b, a), (eco, a, b)
        assert V.key(eco, a) == V.key(eco, b)
        assert hash(V.key(eco, a)) == hash(V.key(eco, b)), (eco, a, b)
        assert not V.key(eco, a) < V.key(eco, b) and not V.key(eco, b) < V.key(eco, a)
        assert {V.key(eco, a): 1}[V.key(eco, b)] == 1


@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_different_versions_are_not_the_same(eco):
    for a, b in NOT_SAME[eco]:
        assert not V.same(eco, a, b), (eco, a, b)
        assert V.key(eco, a) != V.key(eco, b)


def test_keys_are_not_comparable_across_the_same_text_in_other_ecosystems():
    """The same text in two ecosystems is two unrelated versions: only keys of one
    ecosystem are compared, and the key of each is its own."""
    assert V.same("plain", "1.2.3", "1.2.3") and V.same("wren", "1.2.3", "1.2.3")
    assert V.key("wren", "1.0.0-1") > V.key("wren", "1.0.0-a")      # numeric is the newer
    assert V.key("heron", "1.0") < V.key("heron", "1.0.post0")


# --- ranges ---------------------------------------------------------------------------

RANGES = {   # ecosystem: (introduced, fixed, versions inside, versions outside)
    "plain": ("1.0.0", "2.0.0", ["1.0.0", "1.9.9", "1.10.0"], ["0.9.9", "2.0.0", "10.0.0"]),
    "wren": ("1.0.0", "2.0.0-rc.1", ["1.0.0", "1.9.9", "2.0.0-beta", "2.0.0-rc"],
             ["0.9.0", "1.0.0-alpha", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0", "3.0.0"]),
    "heron": ("1.0", "2", ["1.0", "1.0.0", "1.9", "1.99.9", "2.dev0"],
              ["0.9", "1.0.dev1", "2", "2.0.0", "2.0.post1", "1!0"]),
    "crane": ("1.0", "2.0", ["1.0", "1.0-0", "1.5", "1.9.9", "1.10", "2.0~"],
              ["1.0~rc1", "1.0~", "2.0", "2.0-0", "0:2.0", "2.0a", "1:0.5"]),
}


@pytest.mark.parametrize("eco", V.ECOSYSTEMS)
def test_ranges_in_each_ecosystem(eco):
    low, high, inside_, outside = RANGES[eco]
    rng = [{"introduced": low, "fixed": high}]
    for v in inside_:
        assert V.inside(eco, v, rng), (eco, v)
    for v in outside:
        assert not V.inside(eco, v, rng), (eco, v)


def test_bounds_written_differently_still_bound():
    rng = [{"introduced": "1.0", "fixed": "2.0"}]
    assert V.inside("heron", "1.0.0", rng)            # introduced is inclusive, any spelling
    assert not V.inside("heron", "2.0.0", rng)        # fixed is exclusive, any spelling
    assert not V.inside("heron", "2", rng)
    rng = [{"introduced": "0:1.0-0", "fixed": "1.2"}]
    assert V.inside("crane", "1.0", rng) and not V.inside("crane", "1.2-0", rng)
    assert not V.inside("crane", "1.0~", rng)
    rng = [{"introduced": None, "fixed": "1.0.0+build"}]
    assert V.inside("wren", "1.0.0-rc.1", rng) and not V.inside("wren", "1.0.0", rng)


@pytest.mark.parametrize("eco,v", [("plain", "3.0.0"), ("wren", "3.0.0-x"), ("heron", "3rc1"),
                                   ("crane", "3~1")])
def test_open_ranges_and_several_ranges(eco, v):
    assert V.inside(eco, v, [{"introduced": None, "fixed": None}])
    assert V.inside(eco, v, [{"introduced": "0.0.0" if eco in ("plain", "wren") else "0",
                              "fixed": None}])
    assert not V.inside(eco, v, [])
