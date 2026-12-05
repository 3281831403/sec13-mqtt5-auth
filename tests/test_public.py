"""Public checks for the MQTT 5 session setup walk."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from mqttauth import (
    STAGES,
    apply_state,
    authenticate,
    grant_topics,
    parse_header,
    parse_properties,
    profile,
    run_session,
    topic_matches,
)

SECRET = "aa" * 32
OTHER = "bb" * 32
CLIENT = "plant-01"


def proof(client=CLIENT, method="hmac-sha256", secret=SECRET):
    seed = client.encode("ascii") + b"|" + method.encode("ascii")
    return hmac.new(bytes.fromhex(secret), seed, hashlib.sha256).hexdigest()


def connect(client=CLIENT, clean=False, keep_alive=30, expiry=60, receive=10, ceiling=None,
            method="hmac-sha256", data=None, will=None, subs=None):
    properties = {
        "session_expiry": expiry,
        "receive_maximum": receive,
        "auth_method": method,
        "auth_data": proof(client, method) if data is None else data,
    }
    if ceiling is not None:
        properties["granted_qos"] = ceiling
    document = {
        "client_id": client,
        "clean_start": clean,
        "keep_alive": keep_alive,
        "properties": properties,
        "subscriptions": [{"filter": "plant/line1/temp", "qos": 1}, {"filter": "plant/#", "qos": 2}]
        if subs is None
        else list(subs),
    }
    if will is not None:
        document["will"] = will
    return document


def pipeline(document, secret=SECRET):
    return grant_topics(authenticate(parse_properties(parse_header(document)), secret))


def test_header_and_will_rules():
    front = profile()
    assert front["method"] == "hmac-sha256"
    assert front["max_client"] == 23 and front["stages"] == list(STAGES)
    assert front["required_properties"][0] == "session_expiry"

    will = {"topic": "plant/line1/status", "payload": "00ff", "qos": 1, "retain": False}
    header = parse_header(connect(keep_alive=65535, will=will))
    assert header["state"] == "header" and header["stages"] == ["header"]
    assert header["client_id"] == CLIENT and header["keep_alive"] == 65535
    assert header["will"] == will
    assert header["subscriptions"] == [
        {"filter": "plant/line1/temp", "qos": 1},
        {"filter": "plant/#", "qos": 2},
    ]

    for bad in (
        connect(client="plant-01-very-long-identifier"),
        connect(client="Plant01"),
        connect(client=""),
        connect(keep_alive=70000),
        connect(clean="no"),
        connect(will={"topic": "plant/+", "payload": "00", "qos": 1, "retain": False}),
        connect(will={"topic": "plant/x", "payload": "0", "qos": 1, "retain": False}),
        connect(subs=[{"filter": "plant/#", "qos": 1}, {"filter": "plant/#", "qos": 2}]),
        connect(subs=[{"filter": "plant/#/x", "qos": 1}]),
        connect(subs=[{"filter": "plant/+x", "qos": 1}]),
        connect(subs=[]),
    ):
        with pytest.raises(ValueError):
            parse_header(bad)


def test_property_bag_rules():
    state = parse_properties(parse_header(connect(expiry=0, receive=1, ceiling=1)))
    assert state["state"] == "properties" and state["stages"] == list(STAGES[:2])
    assert state["properties"]["session_expiry"] == 0
    assert state["properties"]["receive_maximum"] == 1
    assert state["properties"]["granted_qos"] == 1

    for bad in (
        connect(expiry=86401),
        connect(receive=0),
        connect(receive=101),
        connect(ceiling=3),
        connect(data="00" * 31),
        connect(data="zz" * 32),
    ):
        with pytest.raises(ValueError):
            parse_properties(parse_header(bad))

    unknown = connect()
    unknown["properties"]["topic_alias"] = 4
    with pytest.raises(ValueError):
        parse_properties(parse_header(unknown))
    missing = connect()
    del missing["properties"]["receive_maximum"]
    with pytest.raises(ValueError):
        parse_properties(parse_header(missing))
    with pytest.raises(ValueError):
        parse_properties({"state": "parsed"})


def test_authentication_binds_client_and_method():
    auth = authenticate(parse_properties(parse_header(connect())), SECRET)
    assert auth["state"] == "authenticated" and auth["stages"] == list(STAGES[:3])

    with pytest.raises(ValueError):
        authenticate(parse_properties(parse_header(connect(data=proof(secret=OTHER)))), SECRET)
    with pytest.raises(ValueError):
        authenticate(parse_properties(parse_header(connect(data=proof("other-client")))), SECRET)
    with pytest.raises(ValueError):
        authenticate(parse_properties(parse_header(connect(data=proof(CLIENT)))), OTHER)
    with pytest.raises(ValueError):
        authenticate(parse_properties(parse_header(connect())), "zz" * 32)
    with pytest.raises(ValueError):
        authenticate(parse_properties(parse_header(connect(data=proof(CLIENT)))), "aa")
    with pytest.raises(ValueError):
        authenticate(parse_header(connect()), SECRET)


def test_topic_matching_and_minimal_cover():
    assert topic_matches("plant/#", "plant") is True
    assert topic_matches("plant/#", "plant/line1/temp") is True
    assert topic_matches("plant/+/temp", "plant/line1/temp") is True
    assert topic_matches("plant/+/temp", "plant/line1/line2/temp") is False
    assert topic_matches("plant/line1/temp", "plant/line1/temp") is True
    assert topic_matches("plant/line1/temp", "plant/line2/temp") is False
    assert topic_matches("plant/+", "plant") is False
    with pytest.raises(ValueError):
        topic_matches("plant/#/temp", "plant/a/b")
    with pytest.raises(ValueError):
        topic_matches("plant/+", "plant/a/+")

    granted = pipeline(connect())
    assert granted["state"] == "granted" and granted["stages"] == list(STAGES[:4])
    assert granted["grants"] == [{"filter": "plant/#", "qos": 2}]

    narrow = pipeline(connect(subs=[{"filter": "plant/#", "qos": 1}, {"filter": "plant/line1", "qos": 2}]))
    assert narrow["grants"] == [{"filter": "plant/#", "qos": 1}]

    capped = pipeline(connect(ceiling=0))
    assert capped["grants"] == [{"filter": "plant/#", "qos": 0}]

    several = pipeline(connect(subs=[{"filter": "b/x", "qos": 1}, {"filter": "a/x", "qos": 2}]))
    assert several["grants"] == [{"filter": "a/x", "qos": 2}, {"filter": "b/x", "qos": 1}]


def test_session_resume_and_full_walk():
    existing = {"client": CLIENT, "expiry": 120}
    resumed = run_session(connect(clean=False), SECRET, existing)
    assert resumed["state"] == "connected" and resumed["stages"] == list(STAGES)
    assert resumed["client_id"] == CLIENT
    assert resumed["session"]["resumed"] is True and resumed["session"]["expiry"] == 120
    assert resumed["session"]["grants"] == [{"filter": "plant/#", "qos": 2}]

    fresh = run_session(connect(clean=True), SECRET, existing)
    assert fresh["session"]["resumed"] is False and fresh["session"]["expiry"] == 60

    other = run_session(connect(clean=False), SECRET, {"client": "other", "expiry": 120})
    assert other["session"]["resumed"] is False
    stale = run_session(connect(clean=False), SECRET, {"client": CLIENT, "expiry": 0})
    assert stale["session"]["resumed"] is False

    refused = run_session(connect(clean=False), SECRET, "not a session")
    assert refused["state"] == "rejected" and refused["stage"] == "state"
    assert refused["stages"] == list(STAGES[:4])
    assert refused["grants"] == [] and refused["session"] == {}

    assert run_session(connect(), SECRET) == run_session(connect(), SECRET)
    assert apply_state(pipeline(connect()), None)["state"] == "connected"