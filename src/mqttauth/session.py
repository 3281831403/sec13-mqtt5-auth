"""MQTT 5 session setup: header, properties, enhanced auth, grants, state.

A connect document names one client, a clean start flag, a keep alive and a
property bag.  The client identifier is one to twenty three characters drawn
from lower case letters, digits, dash and underscore; keep alive runs from zero
to six hundred fifty five thirty five; the will topic carries no wildcard.  The
property bag holds session expiry, receive maximum, an optional granted quality
of service, the authentication method and its proof, and nothing else.  The
method must be the one enhanced scheme this endpoint speaks, and the proof is
the HMAC of the client identifier and the method under the shared secret, so a
proof minted for another client never opens this session.  Grants come from the
subscriptions, each quality of service capped by the property ceiling, and any
filter already covered by a wider filter is dropped, which leaves a minimal
cover sorted by filter.  A session resumes only when the clean start flag is
clear, the stored client matches and the stored expiry is positive; otherwise
the stored session is dropped.  The walk is header, properties, auth, grant and
state, and a refusal hands back no grant at all.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid mqtt session"
STAGES = ("header", "properties", "auth", "grant", "state")
MAX_CLIENT = 23
MAX_KEEP_ALIVE = 65535
MAX_WILL = 128
MAX_FILTERS = 8
MAX_QOS = 2
CLIENT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-_"
HEX_CHARS = "0123456789abcdef"
FILTER_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-_+#"
TOPIC_CHARS = FILTER_CHARS + "/"
METHOD = "hmac-sha256"
EXPIRY_RANGE = (0, 86400)
RECEIVE_RANGE = (1, 100)
PROPERTY_NAMES = ("session_expiry", "receive_maximum", "granted_qos", "auth_method", "auth_data")
REQUIRED_PROPERTIES = ("session_expiry", "receive_maximum", "auth_method", "auth_data")
DOCUMENT_KEYS = ("client_id", "clean_start", "keep_alive", "properties", "subscriptions", "will")


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, low, high):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def profile():
    """Report the vocabulary, the property names and the stage list."""
    return {
        "method": METHOD,
        "properties": list(PROPERTY_NAMES),
        "required_properties": list(REQUIRED_PROPERTIES),
        "max_client": MAX_CLIENT,
        "max_filters": MAX_FILTERS,
        "max_qos": MAX_QOS,
        "stages": list(STAGES),
    }


def _levels(name):
    parts = name.split("/")
    for index, level in enumerate(parts):
        if level == "#":
            if index != len(parts) - 1:
                raise ValueError(ERROR)
        elif level == "+":
            continue
        elif not level or any(char not in FILTER_CHARS for char in level):
            raise ValueError(ERROR)
        if "#" in level and level != "#":
            raise ValueError(ERROR)
        if "+" in level and level != "+":
            raise ValueError(ERROR)
    return parts


def parse_header(document):
    """Check the envelope, the client identifier, the will and the filters."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if not set(document) <= set(DOCUMENT_KEYS):
        raise ValueError(ERROR)
    for key in ("client_id", "clean_start", "keep_alive", "properties", "subscriptions"):
        if key not in document:
            raise ValueError(ERROR)
    client = _text(document["client_id"], 1, MAX_CLIENT)
    if any(char not in CLIENT_CHARS for char in client):
        raise ValueError(ERROR)
    clean = document["clean_start"]
    if not isinstance(clean, bool):
        raise ValueError(ERROR)
    keep_alive = _int(document["keep_alive"], 0, MAX_KEEP_ALIVE)

    will = document.get("will")
    clean_will = None
    if will is not None:
        if not isinstance(will, dict) or set(will) != {"topic", "payload", "qos", "retain"}:
            raise ValueError(ERROR)
        topic = _text(will["topic"], 1, 128)
        if any(char in "+#" for char in topic):
            raise ValueError(ERROR)
        if any(char not in TOPIC_CHARS for char in topic):
            raise ValueError(ERROR)
        payload = will["payload"]
        if not isinstance(payload, str) or len(payload) > MAX_WILL or len(payload) % 2:
            raise ValueError(ERROR)
        if any(char not in HEX_CHARS for char in payload):
            raise ValueError(ERROR)
        if not isinstance(will["retain"], bool):
            raise ValueError(ERROR)
        clean_will = {
            "topic": topic,
            "payload": payload,
            "qos": _int(will["qos"], 0, MAX_QOS),
            "retain": will["retain"],
        }

    subscriptions = document["subscriptions"]
    if not isinstance(subscriptions, list) or not 1 <= len(subscriptions) <= MAX_FILTERS:
        raise ValueError(ERROR)
    clean_subs = []
    for entry in subscriptions:
        if not isinstance(entry, dict) or set(entry) != {"filter", "qos"}:
            raise ValueError(ERROR)
        name = _text(entry["filter"], 1, 128)
        _levels(name)
        clean_subs.append({"filter": name, "qos": _int(entry["qos"], 0, MAX_QOS)})
    names = [item["filter"] for item in clean_subs]
    if len(set(names)) != len(names):
        raise ValueError(ERROR)
    return {
        "state": "header",
        "stage": "header",
        "stages": list(STAGES[:1]),
        "client_id": client,
        "clean_start": clean,
        "keep_alive": keep_alive,
        "will": clean_will,
        "subscriptions": clean_subs,
        "properties": document["properties"],
    }


def parse_properties(state):
    """Check the property bag and its budgets."""
    if not isinstance(state, dict) or state.get("state") != "header":
        raise ValueError(ERROR)
    raw = state.get("properties")
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if not set(raw) <= set(PROPERTY_NAMES):
        raise ValueError(ERROR)
    for key in REQUIRED_PROPERTIES:
        if key not in raw:
            raise ValueError(ERROR)
    expiry = _int(raw["session_expiry"], *EXPIRY_RANGE)
    receive = _int(raw["receive_maximum"], *RECEIVE_RANGE)
    ceiling = _int(raw.get("granted_qos", MAX_QOS), 0, MAX_QOS)
    method = raw["auth_method"]
    if not isinstance(method, str) or method != METHOD:
        raise ValueError(ERROR)
    proof = raw["auth_data"]
    if not isinstance(proof, str) or len(proof) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in proof):
        raise ValueError(ERROR)
    out = dict(state)
    out.update(
        state="properties",
        stage="properties",
        stages=list(STAGES[:2]),
        properties={
            "session_expiry": expiry,
            "receive_maximum": receive,
            "granted_qos": ceiling,
            "auth_method": method,
            "auth_data": proof,
        },
    )
    return out


def authenticate(state, secret):
    """Prove the client knows the shared secret it was handed."""
    if not isinstance(state, dict) or state.get("state") != "properties":
        raise ValueError(ERROR)
    if not isinstance(secret, str) or len(secret) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in secret):
        raise ValueError(ERROR)
    method = state["properties"]["auth_method"]
    seed = state["client_id"].encode("ascii") + b"|" + method.encode("ascii")
    expected = hmac.new(bytes.fromhex(secret), seed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, state["properties"]["auth_data"]):
        raise ValueError(ERROR)
    out = dict(state)
    out.update(state="authenticated", stage="auth", stages=list(STAGES[:3]))
    return out


def topic_matches(name, topic):
    """Say whether one filter covers one concrete topic."""
    levels = _levels(name)
    if not isinstance(topic, str) or not topic:
        raise ValueError(ERROR)
    parts = topic.split("/")
    for part in parts:
        if not part or any(char not in FILTER_CHARS for char in part):
            raise ValueError(ERROR)
        if any(char in "+#" for char in part):
            raise ValueError(ERROR)
    index = 0
    for level in levels:
        if level == "#":
            return True
        if index >= len(parts):
            return False
        if level != "+" and level != parts[index]:
            return False
        index += 1
    return index == len(parts)


def _covers(broad, narrow):
    left = broad.split("/")
    right = narrow.split("/")
    for index, level in enumerate(left):
        if level == "#":
            return True
        if index >= len(right):
            return False
        if right[index] == "#":
            return level == "#"
        if level == "+":
            continue
        if level != right[index]:
            return False
    return len(left) == len(right)


def grant_topics(state):
    """Cap every quality of service and keep only the minimal filter cover."""
    if not isinstance(state, dict) or state.get("state") != "authenticated":
        raise ValueError(ERROR)
    ceiling = state["properties"]["granted_qos"]
    entries = [
        {"filter": item["filter"], "qos": min(item["qos"], ceiling)}
        for item in state["subscriptions"]
    ]
    names = [item["filter"] for item in entries]
    kept = []
    for item in entries:
        if any(
            other != item["filter"]
            and _covers(other, item["filter"])
            and not _covers(item["filter"], other)
            for other in names
        ):
            continue
        kept.append(item)
    kept.sort(key=lambda item: item["filter"])
    out = dict(state)
    out.update(state="granted", stage="grant", stages=list(STAGES[:4]), grants=kept)
    return out


def apply_state(state, existing=None):
    """Resume a stored session or start a fresh one."""
    if not isinstance(state, dict) or state.get("state") != "granted":
        raise ValueError(ERROR)
    if existing is not None and not isinstance(existing, dict):
        raise ValueError(ERROR)
    expiry = state["properties"]["session_expiry"]
    resumed = False
    if isinstance(existing, dict) and not state["clean_start"]:
        stored_expiry = existing.get("expiry", 0)
        if (
            existing.get("client") == state["client_id"]
            and isinstance(stored_expiry, (int, float))
            and not isinstance(stored_expiry, bool)
            and stored_expiry > 0
        ):
            resumed = True
            expiry = stored_expiry
    out = dict(state)
    out.update(
        state="connected",
        stage="state",
        stages=list(STAGES),
        session={
            "client": state["client_id"],
            "expiry": expiry,
            "resumed": resumed,
            "keep_alive": state["keep_alive"],
            "receive_maximum": state["properties"]["receive_maximum"],
            "grants": [dict(item) for item in state["grants"]],
            "will": state["will"],
        },
    )
    return out


def _reject(stage, reason, grants=None):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "client_id": "",
        "grants": list(grants or ()),
        "session": {},
    }


def run_session(document, secret, existing=None):
    """Walk header, properties, auth, grant and state."""
    try:
        header = parse_header(document)
    except (KeyError, ValueError):
        return _reject("header", "malformed_header")
    try:
        props = parse_properties(header)
    except ValueError:
        return _reject("properties", "malformed_properties")
    try:
        auth = authenticate(props, secret)
    except ValueError:
        return _reject("auth", "auth_refused")
    try:
        granted = grant_topics(auth)
    except ValueError:
        return _reject("grant", "grant_refused")
    try:
        final = apply_state(granted, existing)
    except ValueError:
        return _reject("state", "state_refused")
    return {
        "state": "connected",
        "stage": "state",
        "reason": "",
        "stages": list(STAGES),
        "client_id": final["client_id"],
        "grants": [dict(item) for item in final["grants"]],
        "session": dict(final["session"]),
    }