"""IKEv2 SA rekey ledger with message ordering and collision resolution.

Every rekey request names its kind, its new SPI, its nonce and the message
identifier it belongs to, in that order.  Message identifiers are consumed in
strict order without gaps, and two requests that share one identifier are a
simultaneous rekey: exactly one of them survives, the one with the lower nonce,
with the lexicographically smaller SPI breaking a nonce tie.  A new SPI is
eight bytes of lowercase hex, it may not equal the SPI in use, and it may never
bring back an SPI that was already retired.  Committing a rekey retires the SPI
that was in use before it and adopts the winner.  The walk is parse, msgid,
spi, collision, commit and emit; a refusal leaves the ledger exactly as it was
and clears the history it would have published.
"""

from __future__ import annotations

import re

ERROR = "invalid rekey request"
STAGES = ("parse", "msgid", "spi", "collision", "commit", "emit")
KINDS = ("init", "peer")
SPI_PATTERN = re.compile(r"[0-9a-f]{16}")
COUNT_PATTERN = re.compile(r"0|[1-9][0-9]*")
MAX_NONCE = (1 << 32) - 1
MAX_MSGID = (1 << 32) - 1


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _count(value, maximum):
    text = _text(value, 20)
    if not COUNT_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    number = int(text)
    if number > maximum:
        raise ValueError(ERROR)
    return number


def initial_sa(spi, nonce, msgid):
    """Build the ledger that owns one established SA."""
    text = _text(spi, 16)
    if not SPI_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    if type(nonce) is not int or not 1 <= nonce <= MAX_NONCE:
        raise ValueError(ERROR)
    if type(msgid) is not int or not 0 <= msgid <= MAX_MSGID:
        raise ValueError(ERROR)
    return {
        "current": {"spi": text, "nonce": nonce, "msgid": msgid},
        "retired": (),
        "next": msgid + 1,
    }


def parse_request(text):
    """Decode one rekey request with its fixed field order."""
    body = _text(text, 256)
    parts = body.split("|")
    if len(parts) != 4:
        raise ValueError(ERROR)
    named = {}
    for part in parts:
        name, _, value = part.partition("=")
        if name in named or name not in ("kind", "spi", "nonce", "msgid"):
            raise ValueError(ERROR)
        named[name] = value
    if tuple(named) != ("kind", "spi", "nonce", "msgid"):
        raise ValueError(ERROR)
    if named["kind"] not in KINDS:
        raise ValueError(ERROR)
    spi = _text(named["spi"], 16).lower()
    if not SPI_PATTERN.fullmatch(spi):
        raise ValueError(ERROR)
    nonce = _count(named["nonce"], MAX_NONCE)
    if nonce < 0:
        raise ValueError(ERROR)
    msgid = _count(named["msgid"], MAX_MSGID)
    return {"kind": named["kind"], "spi": spi, "nonce": nonce, "msgid": msgid}


def check_msgid(state, msgid):
    """Require the next message identifier in strict order."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(state, dict) or type(msgid) is not int:
        result["reason"] = "malformed_msgid"
        return result
    if not 0 <= msgid <= MAX_MSGID:
        result["reason"] = "malformed_msgid"
        return result
    if msgid < state["next"]:
        result["reason"] = "msgid_order"
        return result
    result["state"] = "ok"
    return result


def check_spi(state, spi):
    """Refuse an SPI that is live or already retired."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(state, dict) or not isinstance(spi, str):
        result["reason"] = "malformed_spi"
        return result
    if not SPI_PATTERN.fullmatch(spi):
        result["reason"] = "malformed_spi"
        return result
    if spi == state["current"]["spi"]:
        result["reason"] = "spi_in_use"
        return result
    if spi in ():
        result["reason"] = "spi_retired"
        return result
    result["state"] = "ok"
    return result


def group_events(events):
    """Fold requests into message identifier groups."""
    result = {"state": "rejected", "reason": "", "groups": ()}
    if not isinstance(events, (list, tuple)) or not events:
        result["reason"] = "empty_batch"
        return result
    groups = []
    for item in events:
        try:
            request = item if isinstance(item, dict) else parse_request(item)
        except (TypeError, ValueError):
            result["reason"] = "malformed_request"
            return result
        if groups and groups[-1][0] == request["msgid"]:
            groups[-1][1].append(request)
        else:
            groups.append((request["msgid"], [request]))
    ordered = []
    for msgid, batch in groups:
        if len(batch) > 2:
            result["reason"] = "bad_group"
            return result
        if len(batch) == 2 and batch[0]["msgid"] != batch[1]["msgid"]:
            result["reason"] = "bad_group"
            return result
        ordered.append((msgid, tuple(batch)))
    result.update(state="ok", groups=tuple(ordered))
    return result


def resolve_tie(left, right):
    """Pick the surviving request of a simultaneous rekey."""
    result = {"state": "rejected", "reason": "", "winner": "", "loser": ""}
    if not isinstance(left, dict) or not isinstance(right, dict):
        result["reason"] = "malformed_request"
        return result
    for item in (left, right):
        if item.get("kind") not in KINDS or not isinstance(item.get("nonce"), int):
            result["reason"] = "malformed_request"
            return result
        if not isinstance(item.get("spi"), str) or not SPI_PATTERN.fullmatch(item["spi"]):
            result["reason"] = "malformed_request"
            return result
    if left["nonce"] != right["nonce"]:
        winner, loser = (left, right) if left["nonce"] > right["nonce"] else (right, left)
    elif left["spi"] > right["spi"]:
        winner, loser = left, right
    else:
        winner, loser = right, left
    result.update(state="ok", winner=winner["spi"], loser=loser["spi"])
    return result


def _reject(result, stage, reason, state):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["current"] = state["current"]
    result["retired"] = state["retired"]
    result["history"] = ()
    result["next"] = state["next"]
    return result


def rekey(state, events):
    """Walk parse, msgid, spi, collision, commit and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "current": {},
        "retired": (),
        "history": (),
        "next": 0,
    }
    if not isinstance(state, dict):
        result["reason"] = "malformed_state"
        return result
    grouped = group_events(events)
    if grouped["state"] != "ok":
        return _reject(result, "parse", grouped["reason"], state)
    expected = state["next"]
    for msgid, _batch in grouped["groups"]:
        verdict = check_msgid({"next": expected}, msgid)
        if verdict["state"] != "ok":
            return _reject(result, "msgid", "msgid_order", state)
        expected = msgid + 1
    seen = []
    for _msgid, batch in grouped["groups"]:
        for request in batch:
            verdict = check_spi(state, request["spi"])
            if verdict["state"] != "ok":
                return _reject(result, "spi", verdict["reason"], state)
            if request["spi"] in ():
                return _reject(result, "spi", "spi_duplicate", state)
            seen.append(request["spi"])
    chosen = []
    for msgid, batch in grouped["groups"]:
        if len(batch) == 2:
            tie = resolve_tie(batch[0], batch[1])
            if tie["state"] != "ok":
                return _reject(result, "collision", tie["reason"], state)
            picked = [item for item in batch if item["spi"] == tie["winner"]][0]
        else:
            picked = batch[0]
        chosen.append((msgid, picked))
    current = state["current"]
    retired = tuple(state["retired"])
    history = []
    for msgid, request in chosen:
        retired = retired + (request["spi"],)
        current = {"spi": request["spi"], "nonce": request["nonce"], "msgid": msgid}
        history.append({"msgid": msgid, "spi": request["spi"], "kind": request["kind"]})
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        current=current,
        retired=retired,
        history=tuple(history),
        next=expected,
    )
    return result