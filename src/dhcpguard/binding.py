"""DHCP reply vetting for one snooping access switch."""

from __future__ import annotations

ERROR = "invalid dhcp guard request"
STAGES = ("document", "message", "server", "options", "emit")
TYPES = ("offer", "ack")
MIN_LEASE = 60
MAX_LEASE = 604800
MAX_SERVERS = 4
MAX_STATIC = 4
MAX_XID = 4294967295
HEX = frozenset("0123456789abcdef")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _port(value):
    text = _text(value, 5, 8)
    if not text.startswith("gi0/"):
        _fail()
    tail = text[4:]
    if not tail.isdigit() or not 1 <= len(tail) <= 2:
        _fail()
    if not 0 <= int(tail) <= 48:
        _fail()
    return text


def _mac(value):
    text = _text(value, 17, 17)
    parts = text.split(":")
    if len(parts) != 6:
        _fail()
    for part in parts:
        if len(part) != 2:
            _fail()
        if any(char not in HEX for char in part):
            _fail()
    if int(parts[0], 16) & 1:
        _fail()
    if text == "00:00:00:00:00:00":
        _fail()
    return text


def _ipv4(value):
    text = _text(value, 7, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    numbers = []
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        number = int(part)
        if number > 255:
            _fail()
        numbers.append(number)
    if not 1 <= numbers[0] <= 223:
        _fail()
    return text


def _masktext(value):
    text = _text(value, 7, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    span = 0
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        number = int(part)
        if number > 255:
            _fail()
        span = (span << 8) | number
    flipped = span ^ 0xFFFFFFFF
    if flipped & (flipped + 1):
        _fail()
    return text


def _prefix(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        _fail()
    if len(value) > 1 and value[0] == "0":
        _fail()
    return _count(int(value), 16, 30)


def _network(value):
    text = _text(value, 9, 18)
    if text.count("/") != 1:
        _fail()
    base, _, width = text.partition("/")
    _ipv4(base)
    _prefix(width)
    return text


def _value(address):
    number = 0
    for part in address.split("."):
        number = (number << 8) | int(part)
    return number


def _shift(network):
    return 32 - int(network.partition("/")[2])


def _base(network):
    return _value(network.partition("/")[0]) >> _shift(network)


def _in_network(address, network):
    return _base(network) == (_value(address) >> _shift(network))


def _hosts(network):
    span = 1 << _shift(network)
    first = (_base(network) << _shift(network)) + 1
    return first, first + span - 3


def mask_for(network):
    """Return the dotted netmask of one prefix."""
    text = _network(network)
    span = (0xFFFFFFFF << (32 - int(text.partition("/")[2]))) & 0xFFFFFFFF
    parts = [(span >> shift) & 0xFF for shift in (24, 16, 8, 0)]
    return ".".join(str(part) for part in parts)


def profile():
    """Report the vocabulary, the stage order and the lease budgets."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "min_lease": MIN_LEASE,
        "max_lease": MAX_LEASE,
        "max_servers": MAX_SERVERS,
        "max_static": MAX_STATIC,
        "max_xid": MAX_XID,
    }


def parse_scope(document):
    """Validate one snooping scope and freeze its allowlists."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"scope", "servers", "static"}:
        _fail()
    scope = document["scope"]
    if not isinstance(scope, dict) or set(scope) != {
        "network",
        "router",
        "lease_floor",
        "lease_ceiling",
    }:
        _fail()
    network = _network(scope["network"])
    router = _ipv4(scope["router"])
    if not _in_network(router, network):
        _fail()
    low, high = _hosts(network)
    if not low <= _value(router) <= high:
        _fail()
    floor = _count(scope["lease_floor"], MIN_LEASE, MAX_LEASE)
    ceiling = _count(scope["lease_ceiling"], MIN_LEASE, MAX_LEASE)
    if not floor < ceiling:
        _fail()
    servers = document["servers"]
    if not isinstance(servers, list) or not 1 <= len(servers) <= MAX_SERVERS:
        _fail()
    frozen_servers = []
    addresses = set()
    macs = set()
    for entry in servers:
        if not isinstance(entry, dict) or set(entry) != {"server", "mac", "port"}:
            _fail()
        address = _ipv4(entry["server"])
        mac = _mac(entry["mac"])
        port = _port(entry["port"])
        if address in addresses or mac in macs:
            _fail()
        if not _in_network(address, network):
            _fail()
        if not low <= _value(address) <= high:
            _fail()
        if address == router:
            _fail()
        addresses.add(address)
        macs.add(mac)
        frozen_servers.append({"server": address, "mac": mac, "port": port})
    static = document["static"]
    if not isinstance(static, list) or len(static) > MAX_STATIC:
        _fail()
    frozen_static = []
    reserved = set()
    for entry in static:
        if not isinstance(entry, dict) or set(entry) != {"address", "mac"}:
            _fail()
        address = _ipv4(entry["address"])
        mac = _mac(entry["mac"])
        if address in reserved:
            _fail()
        if not low <= _value(address) <= high:
            _fail()
        if address == router or address in addresses:
            _fail()
        reserved.add(address)
        frozen_static.append({"address": address, "mac": mac})
    return {
        "network": network,
        "router": router,
        "floor": floor,
        "ceiling": ceiling,
        "servers": frozen_servers,
        "static": frozen_static,
    }


def read_message(message):
    """Validate one DHCP reply and freeze its fields."""
    if not isinstance(message, dict):
        _fail()
    keys = {
        "type",
        "server",
        "server_mac",
        "yiaddr",
        "chaddr",
        "lease",
        "options",
        "port",
        "xid",
    }
    if set(message) != keys:
        _fail()
    kind = message["type"]
    if kind not in TYPES:
        _fail()
    server = _ipv4(message["server"])
    server_mac = _mac(message["server_mac"])
    yiaddr = _ipv4(message["yiaddr"])
    chaddr = _mac(message["chaddr"])
    lease = _count(message["lease"], 0, MAX_LEASE)
    xid = _count(message["xid"], 0, MAX_XID)
    port = _port(message["port"])
    options = message["options"]
    if not isinstance(options, dict) or set(options) != {"router", "dns", "subnet"}:
        _fail()
    for key in ("router", "dns"):
        items = options[key]
        if not isinstance(items, list) or not 1 <= len(items) <= 2:
            _fail()
        for item in items:
            _ipv4(item)
    _masktext(options["subnet"])
    return {
        "type": kind,
        "server": server,
        "server_mac": server_mac,
        "yiaddr": yiaddr,
        "chaddr": chaddr,
        "lease": lease,
        "xid": xid,
        "port": port,
        "options": {
            "router": list(options["router"]),
            "dns": list(options["dns"]),
            "subnet": options["subnet"],
        },
    }


def clamp_lease(state, lease):
    """Clamp one offered lease into the scope floor and ceiling."""
    value = _count(lease, 0, MAX_LEASE)
    if value < state["floor"]:
        return state["floor"]
    if value > state["ceiling"]:
        return state["ceiling"]
    return value


def server_trusted(state, message):
    """Report whether one reply comes from an allowed server binding."""
    fields = read_message(message)
    for entry in state["servers"]:
        if entry["server"] != fields["server"]:
            continue
        if entry["mac"] != fields["server_mac"]:
            return False
        if entry["port"] != fields["port"]:
            return False
        return True
    return False


def _message_reason(state, fields):
    low, high = _hosts(state["network"])
    yiaddr = fields["yiaddr"]
    if not low <= _value(yiaddr) <= high:
        return "bad_message"
    if yiaddr == state["router"]:
        return "yiaddr_reserved"
    if any(yiaddr == entry["server"] for entry in state["servers"]):
        return "yiaddr_reserved"
    if fields["lease"] < MIN_LEASE:
        return "bad_message"
    return ""


def _server_reason(state, fields):
    """Clause 7: match address, then MAC, then port, in that order."""
    for entry in state["servers"]:
        if entry["server"] != fields["server"]:
            continue
        if entry["mac"] != fields["server_mac"]:
            return "server_spoof"
        if entry["port"] != fields["port"]:
            return "server_port"
        return ""
    return "rogue_server"


def _options_reason(state, fields):
    expected_mask = mask_for(state["network"])
    if fields["options"]["router"] != [state["router"]]:
        return "router_option"
    if fields["options"]["subnet"] != expected_mask:
        return "subnet_option"
    for dns in fields["options"]["dns"]:
        if not _in_network(dns, state["network"]):
            return "dns_option"
    return ""


def _static_reason(state, fields):
    """A reserved address may be offered only to the reserved client MAC."""
    for entry in state["static"]:
        if entry["address"] != fields["yiaddr"]:
            continue
        if entry["mac"] != fields["chaddr"]:
            return "static_conflict"
    return ""


def _reject(stage, reason):
    return {
        "state": "denied",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "address": "",
        "client": "",
        "server": "",
        "lease": 0,
        "subnet": "",
        "network": "",
        "xid": 0,
    }


def run_reply(document, message):
    """Walk document, message, server, options and emit for one DHCP reply."""
    try:
        state = parse_scope(document)
    except (ValueError, TypeError):
        return _reject("document", "bad_document")
    try:
        fields = read_message(message)
    except (ValueError, TypeError):
        return _reject("message", "bad_message")
    reason = _message_reason(state, fields)
    if reason:
        return _reject("message", reason)
    reason = _server_reason(state, fields)
    if reason:
        return _reject("server", reason)
    reason = _options_reason(state, fields)
    if reason:
        return _reject("options", reason)
    reason = _static_reason(state, fields)
    if reason:
        return _reject("emit", reason)
    return {
        "state": "granted",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "address": fields["yiaddr"],
        "client": fields["chaddr"],
        "server": fields["server"],
        "lease": clamp_lease(state, fields["lease"]),
        "subnet": mask_for(state["network"]),
        "network": state["network"],
        "xid": fields["xid"],
    }
