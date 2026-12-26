"""The filters of Windows' filtering engine, for every harness that proves one is there or gone.

They are read from `netsh wfp show state`. `show filters` leaves out those that a filter of a higher
weight overrides: during a session none of lockdown's persistent filters is in it.
"""
import collections
import ctypes
import ipaddress
import re
import xml.etree.ElementTree as ElementTree

GUARD = "d12e9fa5-9bd8-42c8-b567-4ee9fbb11994"
LOCKDOWN = "54120230-cad2-4d45-a52d-44b84dc7217c"
LOCKDOWN_PASS = "MasterVPN lockdown: a session's guard or a pause decides"
# Where Windows judges what it forwards for others.
FORWARD_LAYERS = {"FWPM_LAYER_IPFORWARD_V4", "FWPM_LAYER_IPFORWARD_V6"}
# What an XML document may not hold, and netsh might copy from a filter of anybody's.
NOT_XML = re.compile(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")

# `provider` is a bare GUID in lower case, or Windows' own name for it; `number` is what deletes the
# filter; `conditions` is all text of what it matches.
Filter = collections.namedtuple("Filter", "name provider layer action persistent number conditions")


def parse(text):
    """Every filter in the output of `netsh wfp show state`; ValueError if it is not understood."""
    # netsh writes more after the document, such as a <firewallState>, which makes the whole no XML.
    state, end, _ = text.lstrip("\ufeff").partition("</wfpstate>")
    if not end:
        raise ValueError("netsh's list of filters is cut short: it has no </wfpstate>")
    try:
        document = ElementTree.fromstring(NOT_XML.sub("", state + end))
    except ElementTree.ParseError as error:
        raise ValueError(f"netsh's list of filters is not XML: {error}") from None
    found = []
    # A filter is an <item> with a <filterKey>; the conditions inside are items without one.
    for item in document.iter("item"):
        if item.find("filterKey") is None:
            continue
        conditions, number = item.find("filterCondition"), item.findtext("filterId", "")
        one = Filter(item.findtext("displayData/name", ""), item.findtext("providerKey", "").strip("{} ").lower(),
                     item.findtext("layerKey", ""), item.findtext("action/type", ""),
                     any(flag.text == "FWPM_FILTER_FLAG_PERSISTENT" for flag in item.iterfind("flags/item")),
                     int(number) if number.isdigit() else None,
                     " ".join(conditions.itertext()) if conditions is not None else "")
        if one.provider in (GUARD, LOCKDOWN) and not (one.name and one.layer and one.action and one.number):
            raise ValueError(f"a filter of MasterVPN's is not understood: {one}")
        found.append(one)
    if not found:
        raise ValueError("netsh listed no filters")
    return found


def counts(filters):
    """{provider: [persistent, other]} of MasterVPN's own."""
    found = {GUARD: [0, 0], LOCKDOWN: [0, 0]}
    for one in filters:
        if one.provider in found:
            found[one.provider][0 if one.persistent else 1] += 1
    return found


def named(filters, name):
    return [one for one in filters if one.name == name]


def forward_blocks(filters, provider):
    """The forwarding layers where `provider` blocks whatever it is."""
    return {one.layer for one in filters if one.provider == provider and one.layer in FORWARD_LAYERS
            and one.action == "FWP_ACTION_BLOCK" and not one.conditions.strip()}


def lockdown_passes(filters):
    """The layers where lockdown lets everything through, for a session's guard or a pause to decide.
    Its service's process holds these filters: with no service there is none."""
    return {one.layer for one in named(filters, LOCKDOWN_PASS) if one.provider == LOCKDOWN and one.action == "FWP_ACTION_PERMIT"}


def permits(filters, address):
    """How many filters let something through to exactly this address."""
    number = int(ipaddress.ip_address(address))
    exact = re.compile(rf"(?<![\d.])(?:{re.escape(address)}|{number})(?![\d.])")
    return sum(one.action == "FWP_ACTION_PERMIT" and bool(exact.search(one.conditions)) for one in filters)


def delete(numbers):
    """Deletes filters from the engine itself. Returns the error code of each that stays."""
    engine, library = ctypes.c_void_p(), ctypes.WinDLL("fwpuclnt")
    for call in (library.FwpmEngineOpen0, library.FwpmFilterDeleteById0):
        call.restype = ctypes.c_uint32
    library.FwpmFilterDeleteById0.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    library.FwpmEngineClose0.argtypes = [ctypes.c_void_p]
    code = library.FwpmEngineOpen0(None, 10, None, None, ctypes.byref(engine))  # RPC_C_AUTHN_WINNT
    if code:
        raise OSError(f"the filtering engine did not open: {code:#x}")
    try:
        return [code for code in (library.FwpmFilterDeleteById0(engine, number) for number in numbers) if code]
    finally:
        library.FwpmEngineClose0(engine)
