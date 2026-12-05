"""Public smoke tests for the IKEv2 rekey ledger."""

from __future__ import annotations

import pytest

from ikerekey import (
    STAGES,
    check_msgid,
    check_spi,
    group_events,
    initial_sa,
    parse_request,
    rekey,
    resolve_tie,
)

SPI0 = "0011223344556677"
SPI1 = "8899aabbccddeeff"
SPI2 = "0123456789abcdef"
SPI3 = "fedcba9876543210"
SPI4 = "1111222233334444"
E1 = "kind=init|spi=%s|nonce=200|msgid=1" % SPI1
E2 = "kind=peer|spi=%s|nonce=150|msgid=2" % SPI2
E3 = "kind=init|spi=%s|nonce=300|msgid=1" % SPI3
E4 = "kind=peer|spi=%s|nonce=250|msgid=1" % SPI4
G1 = "kind=init|spi=%s|nonce=300|msgid=3" % SPI3
G2 = "kind=init|spi=%s|nonce=999|msgid=3" % SPI2


def state():
    return initial_sa(SPI0, 100, 0)


def test_requests_are_canonical() -> None:
    assert parse_request(E1) == {"kind": "init", "spi": SPI1, "nonce": 200, "msgid": 1}
    for broken in (
        "kind=init|spi=%s|nonce=200|msgid=1" % SPI1.upper(),
        "kind=init|spi=%s|nonce=00|msgid=1" % SPI1,
        "kind=init|spi=%s|nonce=0|msgid=1" % SPI1,
        "kind=other|spi=%s|nonce=200|msgid=1" % SPI1,
        "kind=init|spi=%s|nonce=200|msgid=01" % SPI1,
        "spi=%s|kind=init|nonce=200|msgid=1" % SPI1,
        "kind=init|spi=%s|nonce=200" % SPI1,
        "kind=init|spi=%s|nonce=4294967296|msgid=1" % SPI1,
    ):
        with pytest.raises(ValueError):
            parse_request(broken)
    with pytest.raises(ValueError):
        initial_sa(SPI0, 0, 0)


def test_message_identifiers_are_strictly_consecutive() -> None:
    current = state()
    assert check_msgid(current, 1)["state"] == "ok"
    assert check_msgid(current, 0)["reason"] == "msgid_order"
    assert check_msgid(current, 2)["reason"] == "msgid_order"
    groups = group_events([E1, E2])
    assert groups["state"] == "ok"
    assert [item[0] for item in groups["groups"]] == [1, 2]
    assert group_events([])["reason"] == "empty_batch"
    same_kind = [G1, G2]
    assert group_events(same_kind)["reason"] == "bad_group"
    assert group_events([G1, "kind=peer|spi=%s|nonce=1|msgid=3" % SPI1,
                         "kind=init|spi=%s|nonce=2|msgid=3" % SPI4])["reason"] == "bad_group"


def test_spi_freshness_and_tie_resolution() -> None:
    current = state()
    assert check_spi(current, SPI1)["state"] == "ok"
    assert check_spi(current, SPI0)["reason"] == "spi_in_use"
    retired = {"current": current["current"], "retired": (SPI1,), "next": 1}
    assert check_spi(retired, SPI1)["reason"] == "spi_retired"
    assert check_spi(retired, "zz")["reason"] == "malformed_spi"
    left = {"kind": "init", "spi": SPI3, "nonce": 300, "msgid": 3}
    right = {"kind": "peer", "spi": SPI4, "nonce": 250, "msgid": 3}
    assert resolve_tie(left, right)["winner"] == SPI4
    assert resolve_tie(right, left)["winner"] == SPI4
    near = {"kind": "peer", "spi": SPI4, "nonce": 300, "msgid": 3}
    assert resolve_tie(left, near)["winner"] == SPI4
    assert resolve_tie(near, left)["winner"] == SPI4
    assert resolve_tie(left, right)["loser"] == SPI3


def test_commit_retires_the_previous_spi() -> None:
    current = state()
    moved = rekey(current, [E1])
    assert moved["state"] == "accepted"
    assert moved["stage"] == "emit"
    assert moved["stages"] == list(STAGES)
    assert moved["current"] == {"spi": SPI1, "nonce": 200, "msgid": 1}
    assert moved["retired"] == (SPI0,)
    assert moved["history"] == ({"msgid": 1, "spi": SPI1, "kind": "init"},)
    assert moved["next"] == 2
    twice = rekey(current, [E1, E2])
    assert twice["current"]["spi"] == SPI2
    assert twice["retired"] == (SPI0, SPI1)
    assert [item["spi"] for item in twice["history"]] == [SPI1, SPI2]
    assert twice["next"] == 3


def test_collisions_install_one_sa_and_refusals_leave_the_ledger() -> None:
    current = state()
    collision = rekey(current, [E3, E4])
    assert collision["state"] == "accepted"
    assert collision["current"]["spi"] == SPI4
    assert collision["retired"] == (SPI0,)
    assert len(collision["history"]) == 1
    gap = rekey(current, ["kind=init|spi=%s|nonce=200|msgid=5" % SPI1])
    assert gap["stage"] == "msgid"
    assert gap["stages"] == ["parse", "msgid"]
    assert gap["current"] == current["current"]
    assert gap["retired"] == ()
    assert gap["next"] == 1
    living = rekey(current, ["kind=init|spi=%s|nonce=200|msgid=1" % SPI0])
    assert living["stage"] == "spi"
    assert living["reason"] == "spi_in_use"
    assert living["stages"] == ["parse", "msgid", "spi"]
    assert living["current"] == current["current"]
    assert living["history"] == ()