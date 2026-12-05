"""IKEv2 SA rekey ledger with message ordering and collision resolution.

Every rekey request names its kind, its new SPI, its nonce and the message
identifier it belongs to, in that fixed order.  Message identifiers are consumed
in strict consecutive order without gaps or rollback, and two requests that
share one identifier are a simultaneous rekey: exactly one of them survives,
the one with the lower nonce, with the lexicographically smaller SPI breaking a
nonce tie.  A new SPI is eight bytes of lowercase hex (sixteen ``[0-9a-f]``
characters), it may not equal the SPI in use, and it may never bring back an SPI
that was already retired.  Committing a rekey first retires the SPI that was in
use before the commit and then adopts the winner's SPI and nonce; the retired
set only grows.  A whole batch is atomic: any failure leaves the ledger exactly
as it was and publishes no history.  The walk is parse, msgid, spi, collision,
commit and emit; a refusal stops at the failing stage and returns the stage
prefix reached so far, with an empty history and no echo of partial commits.
The same input always yields the same verdict.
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
    """Decode one rekey request with its fixed field order.

    The four fields must appear exactly once and in the fixed order
    ``kind=...|spi=...|nonce=...|msgid=...``; any missing, extra, duplicated,
    unknown or reordered field is a format error.  The SPI is required to be
    lowercase hex (no case folding), and the nonce is a positive 32-bit value.
    """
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
    kind = named["kind"]
    if kind not in KINDS:
        raise ValueError(ERROR)
    spi = _text(named["spi"], 16)
    if not SPI_PATTERN.fullmatch(spi):
        raise ValueError(ERROR)
    nonce = _count(named["nonce"], MAX_NONCE)
    if nonce < 1:
        raise ValueError(ERROR)
    msgid = _count(named["msgid"], MAX_MSGID)
    return {"kind": kind, "spi": spi, "nonce": nonce, "msgid": msgid}


def check_msgid(state, msgid):
    """Require the next message identifier in strict consecutive order.

    The identifier must equal the ledger's ``next`` value exactly: a smaller
    value is a rollback and a larger one is a skipped number.
    """
    result = {"state": "rejected", "reason": ""}
    if not isinstance(state, dict) or type(msgid) is not int:
        result["reason"] = "malformed_msgid"
        return result
    if not 0 <= msgid <= MAX_MSGID:
        result["reason"] = "malformed_msgid"
        return result
    expected = state.get("next")
    if type(expected) is not int:
        result["reason"] = "malformed_msgid"
        return result
    if msgid != expected:
        result["reason"] = "msgid_order"
        return result
    result["state"] = "ok"
    return result


def check_spi(state, spi):
    """Refuse an SPI that is malformed, live or already retired."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(state, dict) or not isinstance(spi, str):
        result["reason"] = "malformed_spi"
        return result
    if not SPI_PATTERN.fullmatch(spi):
        result["reason"] = "malformed_spi"
        return result
    current = state.get("current")
    current_spi = current.get("spi") if isinstance(current, dict) else None
    if not isinstance(current_spi, str) or not SPI_PATTERN.fullmatch(current_spi):
        result["reason"] = "malformed_spi"
        return result
    if spi == current_spi:
        result["reason"] = "spi_in_use"
        return result
    retired = state.get("retired", ())
    if isinstance(retired, (tuple, list)) and spi in retired:
        result["reason"] = "spi_retired"
        return result
    result["state"] = "ok"
    return result


def group_events(events):
    """Fold requests into message identifier groups.

    Requests sharing a message identifier form one group.  A group holds at
    most two requests, and a two-request group must be the simultaneous
    rekey pair with one ``init`` (locally initiated) and one ``peer``
    (peer initiated) request; anything else voids the batch as ``bad_group``.
    """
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
        if len(batch) == 2:
            kinds = {request["kind"] for request in batch}
            if kinds != set(KINDS):
                result["reason"] = "bad_group"
                return result
        ordered.append((msgid, tuple(batch)))
    result.update(state="ok", groups=tuple(ordered))
    return result


def resolve_tie(left, right):
    """Pick the surviving request of a simultaneous rekey.

    The request with the smaller nonce survives; equal nonces are broken by
    the lexicographically smaller SPI.  The returned ``winner``/``loser``
    values are their SPI strings.
    """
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
        winner, loser = (left, right) if left["nonce"] < right["nonce"] else (right, left)
    elif left["spi"] < right["spi"]:
        winner, loser = left, right
    else:
        winner, loser = right, left
    result.update(state="ok", winner=winner["spi"], loser=loser["spi"])
    return result


def _reject(result, stage, reason, state):
    """Build the refusal envelope for a failure at ``stage``.

    ``stages`` is the fixed prefix walked up to and including the stage that
    stopped the batch.  The ledger is echoed untouched and no history or
    partial-commit index is published.
    """
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["current"] = state.get("current", {}) if isinstance(state, dict) else {}
    result["retired"] = state.get("retired", ()) if isinstance(state, dict) else ()
    result["history"] = ()
    result["next"] = state.get("next", 0) if isinstance(state, dict) else 0
    return result


def rekey(state, events):
    """Walk parse, msgid, spi, collision, commit and emit for one batch.

    The whole batch is validated before the commit phase runs, so a refusal at
    any stage leaves ``state`` and every returned ledger echo identical to
    the input.  On success each message-identifier group commits in order:
    the index currently in use is retired first and the group's survivor is
    adopted.
    """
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
        result["stages"] = ["parse"]
        return result

    # Stage 1 — parse and fold the batch into message-identifier groups.
    grouped = group_events(events)
    if grouped["state"] != "ok":
        return _reject(result, "parse", grouped["reason"], state)

    # Stage 2 — message identifiers must be exactly the consecutive sequence
    # starting at the ledger's next expected identifier.
    expected = state["next"]
    for msgid, _batch in grouped["groups"]:
        verdict = check_msgid({"next": expected}, msgid)
        if verdict["state"] != "ok":
            return _reject(result, "msgid", "msgid_order", state)
        expected = msgid + 1

    # Stage 3 — every proposed SPI must be well-formed and fresh against the
    # pre-batch ledger, and no SPI may be proposed twice inside one batch.
    seen = []
    for _msgid, batch in grouped["groups"]:
        for request in batch:
            verdict = check_spi(state, request["spi"])
            if verdict["state"] != "ok":
                return _reject(result, "spi", verdict["reason"], state)
            if request["spi"] in seen:
                return _reject(result, "spi", "spi_duplicate", state)
            seen.append(request["spi"])

    # Stage 4 — resolve simultaneous rekey pairs to a single survivor.
    chosen = []
    for msgid, batch in grouped["groups"]:
        if len(batch) == 2:
            tie = resolve_tie(batch[0], batch[1])
            if tie["state"] != "ok":
                return _reject(result, "collision", tie["reason"], state)
            matches = [item for item in batch if item["spi"] == tie["winner"]]
            if not matches:
                return _reject(result, "collision", "malformed_request", state)
            picked = matches[0]
        else:
            picked = batch[0]
        chosen.append((msgid, picked))

    # Stage 5 — atomic commit.  All validation above succeeded, so this phase
    # cannot fail; each group retires the index live before its own adoption.
    current = state["current"]
    retired = tuple(state["retired"])
    history = []
    for msgid, request in chosen:
        retired = retired + (current["spi"],)
        current = {"spi": request["spi"], "nonce": request["nonce"], "msgid": msgid}
        history.append({"msgid": msgid, "spi": request["spi"], "kind": request["kind"]})

    # Stage 6 — emit the accepted ledger and the published history.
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
