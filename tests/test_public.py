"""Public smoke tests for the DHCP reply guard."""

from __future__ import annotations

import pytest

from dhcpguard import (
    STAGES,
    TYPES,
    clamp_lease,
    mask_for,
    parse_scope,
    profile,
    read_message,
    run_reply,
    server_trusted,
)

NET = "10.30.0.0/24"
ROUTER = "10.30.0.1"
SRV = "10.30.0.2"
SRV_MAC = "02:00:5e:00:53:02"


def server(server=SRV, mac=SRV_MAC, port="gi0/2"):
    return {"server": server, "mac": mac, "port": port}


def static(address="10.30.0.10", mac="02:00:5e:00:53:10"):
    return {"address": address, "mac": mac}


def doc(network=NET, router=ROUTER, floor=300, ceiling=86400, servers=None, static_table=None):
    return {
        "scope": {
            "network": network,
            "router": router,
            "lease_floor": floor,
            "lease_ceiling": ceiling,
        },
        "servers": list([server()] if servers is None else servers),
        "static": list([static()] if static_table is None else static_table),
    }


def message(kind="ack", srv=SRV, srv_mac=SRV_MAC, yiaddr="10.30.0.50",
            chaddr="02:00:5e:00:53:50", lease=3600, router_option=None, dns=None,
            subnet="255.255.255.0", port="gi0/2", xid=4242):
    return {
        "type": kind,
        "server": srv,
        "server_mac": srv_mac,
        "yiaddr": yiaddr,
        "chaddr": chaddr,
        "lease": lease,
        "options": {
            "router": list([ROUTER] if router_option is None else router_option),
            "dns": list(["10.30.0.53"] if dns is None else dns),
            "subnet": subnet,
        },
        "port": port,
        "xid": xid,
    }


def test_scope_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["types"] == list(TYPES)
    assert prof["max_lease"] == 604800 and prof["max_servers"] == 4
    state = parse_scope(doc())
    assert state["network"] == NET and state["router"] == ROUTER
    assert state["floor"] == 300 and state["ceiling"] == 86400
    assert state["servers"][0] == {"server": SRV, "mac": SRV_MAC, "port": "gi0/2"}
    assert state["static"][0]["address"] == "10.30.0.10"
    top = parse_scope(doc(floor=60, ceiling=604800))
    assert top["ceiling"] == 604800
    for broken in (
        doc(network="10.30.0.0/8"),
        doc(network="10.30.0.0/31"),
        doc(router="10.31.0.1"),
        doc(router="10.30.0.2"),
        doc(floor=59),
        doc(floor=300, ceiling=300),
        doc(ceiling=604801),
        doc(servers=[server(ROUTER)]),
        doc(servers=[server(mac="03:00:5e:00:53:02")]),
        doc(servers=[server(), server("10.30.0.4", SRV_MAC, "gi0/3")]),
        doc(static_table=[static(ROUTER, "02:00:5e:00:53:10")]),
        doc(static_table=[static("10.30.0.2", "02:00:5e:00:53:20")]),
        dict(doc(), extra=1),
    ):
        with pytest.raises(ValueError):
            parse_scope(broken)


def test_message_shape_and_reserved_addresses():
    fields = read_message(message())
    assert fields["type"] == "ack" and fields["lease"] == 3600
    assert fields["options"]["subnet"] == "255.255.255.0"
    for broken in (
        message(kind="nak"),
        message(lease=604801),
        message(xid=4294967296),
        message(dns=["10.31.0.53", "10.32.0.53", "10.33.0.53"]),
        message(subnet="255.255.255.256"),
        message(subnet="255.255.255"),
        message(port="gi9/2"),
        dict(message(), extra=1),
    ):
        with pytest.raises(ValueError):
            read_message(broken)
    for address, reason in (
        ("10.30.0.1", "yiaddr_reserved"),
        ("10.30.0.2", "yiaddr_reserved"),
        ("10.30.0.255", "bad_message"),
        ("10.30.0.0", "bad_message"),
        ("10.31.0.50", "bad_message"),
    ):
        out = run_reply(doc(), message(yiaddr=address))
        assert out["state"] == "denied" and out["stage"] == "message"
        assert out["reason"] == reason
    short = run_reply(doc(), message(lease=59))
    assert short["state"] == "denied" and short["reason"] == "bad_message"


def test_server_allowlist_matches_all_three_fields():
    state = parse_scope(doc())
    assert server_trusted(state, message()) is True
    assert server_trusted(state, message(srv_mac="02:00:5e:00:53:66")) is False
    assert server_trusted(state, message(port="gi0/9")) is False
    rogue = run_reply(doc(), message(srv="10.30.0.9"))
    assert rogue["state"] == "denied" and rogue["stage"] == "server"
    assert rogue["reason"] == "rogue_server"
    spoof = run_reply(doc(), message(srv_mac="02:00:5e:00:53:66"))
    assert spoof["reason"] == "server_spoof"
    wrong_port = run_reply(doc(), message(port="gi0/9"))
    assert wrong_port["reason"] == "server_port"


def test_option_contents():
    assert mask_for(NET) == "255.255.255.0"
    assert mask_for("10.30.0.0/16") == "255.255.0.0"
    extra = run_reply(doc(), message(router_option=[ROUTER, "10.30.0.99"]))
    assert extra["stage"] == "options" and extra["reason"] == "router_option"
    missing = run_reply(doc(), message(router_option=["10.30.0.99"]))
    assert missing["reason"] == "router_option"
    subnet = run_reply(doc(), message(subnet="255.255.0.0"))
    assert subnet["reason"] == "subnet_option"
    dns = run_reply(doc(), message(dns=["10.30.0.53", "10.31.0.53"]))
    assert dns["reason"] == "dns_option"
    ok = run_reply(doc(), message(dns=["10.30.0.53", "10.30.0.54"]))
    assert ok["state"] == "granted"


def test_lease_clamp_static_conflict_and_rollback():
    state = parse_scope(doc())
    assert clamp_lease(state, 100) == 300
    assert clamp_lease(state, 300) == 300
    assert clamp_lease(state, 86400) == 86400
    assert clamp_lease(state, 86401) == 86400
    low = run_reply(doc(), message(lease=100))
    assert low["state"] == "granted" and low["lease"] == 300
    high = run_reply(doc(), message(lease=604800))
    assert high["lease"] == 86400
    renew = run_reply(doc(), message(yiaddr="10.30.0.10", chaddr="02:00:5e:00:53:10"))
    assert renew["state"] == "granted"
    stolen = run_reply(doc(), message(yiaddr="10.30.0.10", chaddr="02:00:5e:00:53:66"))
    assert stolen["state"] == "denied" and stolen["stage"] == "emit"
    assert stolen["reason"] == "static_conflict"
    grant = run_reply(doc(), message())
    assert grant["state"] == "granted" and grant["stages"] == list(STAGES)
    assert grant["address"] == "10.30.0.50" and grant["lease"] == 3600
    assert grant["subnet"] == "255.255.255.0" and grant["network"] == NET
    assert grant["xid"] == 4242 and grant["server"] == SRV
    bad = run_reply(doc(), message(srv="10.30.0.9"))
    assert bad["stages"] == list(STAGES[:3])
    assert bad["address"] == "" and bad["client"] == "" and bad["lease"] == 0
    assert bad["subnet"] == "" and bad["network"] == "" and bad["xid"] == 0
