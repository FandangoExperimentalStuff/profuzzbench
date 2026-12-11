# dns.fan -- Domain Name System (RFC 1034/1035 and the RFCs in refs/spec/manifest.json) over UDP.
# Fandango plays the `Client` (stub resolver / updating client / notifying master); the server under test is `Server`.
# Every rule is commented with the section of the spec it derives from.

# ======================================================================================================================
# TEST SETUP -- everything the test setup decides, read from the environment with a default.
# ======================================================================================================================
import base64
import hashlib
import hmac
import os
import random
import struct
import sys

# Zones the servers are authoritative for (UPDATE zone section, NOTIFY/IXFR/AXFR question, SOA queries).
DNS_ZONES = [z for z in os.environ.get("DNS_ZONES", "example.com,catalog.example").split(",") if z]
# The zones the owner names of DNS_NAMES / DNS_DATA_NAMES lie in: the UPDATE requests that carry those names address them (the catalog
# zone is updated by its own exchanges, <ex_update_catalog>, with names of its own).
DNS_UPDATE_ZONES = [z for z in os.environ.get("DNS_UPDATE_ZONES", "example.com").split(",") if z]
# Owner names that exist in those zones (query targets).
DNS_NAMES = [n for n in os.environ.get(
    "DNS_NAMES",
    "example.com,www.example.com,alias.example.com,mail.example.com,ns1.example.com,ns2.example.com,"
    "_sip._tcp.example.com,sub.example.com,host.sub.example.com,ns.sub.example.com,foo.wild.example.com,"
    "x.d.example.com,naptr.example.com,ssh.example.com,host.example.com,txt.example.com,uri.example.com,"
    "big.example.com,dangling.example.com,nonexistent.example.com,d.example.com,*.wild.example.com,"
    "ns1.catalog.example,version.catalog.example,catalog.example").split(",") if n]
# The owner names of those that lie in a zone UPDATE requests with these names address (DNS_UPDATE_ZONES).
DNS_UPDATE_NAMES = [n for n in DNS_NAMES if any(n.lower() == z.lower() or n.lower().endswith("." + z.lower()) for z in DNS_UPDATE_ZONES)]
# The SOA probe (<req_soa_probe>) asks RD=0 for the SOA of the apexes of DNS_UPDATE_ZONES. The plain queries with RD=0 and QTYPE SOA take
# their names from these lists, which leave those apexes out, so that no plain query derives the bytes of the probe (the other apexes stay).
DNS_PROBE_APEXES = [z.lower() for z in DNS_UPDATE_ZONES]
DNS_NAMES_NOPROBE = [n for n in DNS_NAMES if n.lower() not in DNS_PROBE_APEXES] or ["nx." + DNS_UPDATE_ZONES[0]]
DNS_ZONES_NOPROBE = [z for z in DNS_ZONES if z.lower() not in DNS_PROBE_APEXES] or ["nx." + DNS_UPDATE_ZONES[0]]
# Host names with address records that are no aliases (targets of NS, MX, SRV, KX, PTR RDATA we send).
DNS_HOSTS = [n for n in os.environ.get("DNS_HOSTS", "mail.example.com,ns1.example.com,ns2.example.com,sip.example.com,host.example.com").split(",") if n]
# Owner names we add data to by UPDATE: no alias (CNAME/DNAME) owners and nothing below a DNAME.
DNS_DATA_NAMES = [n for n in os.environ.get(
    "DNS_DATA_NAMES", "example.com,mail.example.com,ns1.example.com,ns2.example.com,sip.example.com,host.example.com,"
    "txt.example.com,naptr.example.com,ssh.example.com,uri.example.com,big.example.com").split(",") if n]
# Delegation points of the zones (their names are answered with referrals), DNAME owners, a CNAME whose target does not exist,
# names whose RRset exceeds 512 octets, and the SOA serial of the zones as configured.
DNS_DELEGATIONS = [n.lower() for n in os.environ.get("DNS_DELEGATIONS", "sub.example.com").split(",") if n]
DNS_DNAME_OWNERS = [n.lower() for n in os.environ.get("DNS_DNAME_OWNERS", "d.example.com").split(",") if n]
DNS_MISSING_NAMES = [n.lower() for n in os.environ.get("DNS_MISSING_NAMES", "nonexistent.example.com").split(",") if n]
# Hosts that have an A and an AAAA record (RFC 3596 3), CNAME owners (aliases) and names without address records.
DNS_V6_HOSTS = [n.lower() for n in os.environ.get("DNS_V6_HOSTS", "ns2.example.com").split(",") if n]
DNS_ALIAS_NAMES = [n for n in os.environ.get("DNS_ALIAS_NAMES", "alias.example.com,www.example.com").split(",") if n]
DNS_NOADDR_NAMES = [n for n in os.environ.get("DNS_NOADDR_NAMES", "txt.example.com,sub.example.com").split(",") if n]
DNS_BAD_TARGETS = DNS_ALIAS_NAMES + DNS_NOADDR_NAMES
DNS_DANGLING = [n.lower() for n in os.environ.get("DNS_DANGLING", "dangling.example.com").split(",") if n]
DNS_LARGE_RRSETS = [n.lower() for n in os.environ.get("DNS_LARGE_RRSETS", "big.example.com").split(",") if n]
# SOA serial of each zone as configured (the session reads the current one from the replies; this only starts it).
DNS_ZONE_SERIALS = dict((item.split(":", 1)[0].lower(), int(item.split(":", 1)[1])) for item in os.environ.get(
    "DNS_ZONE_SERIALS", "example.com:2024010101,catalog.example:1").split(",") if ":" in item)
DNS_ZONE_SERIAL = DNS_ZONE_SERIALS.get(DNS_ZONES[0].lower(), 2024010101)
# The name resolvers publish their information at (RFC 9606 5).
DNS_RESINFO_NAMES = [n for n in os.environ.get("DNS_RESINFO_NAMES", "resolver.arpa").split(",") if n]
# Catalog zone (RFC 9432), the unique labels of its member zones, and a member zone name that two members use.
DNS_CATALOG_ZONES = [n for n in os.environ.get("DNS_CATALOG_ZONES", "catalog.example").split(",") if n]
DNS_CATALOG_IDS = [n for n in os.environ.get("DNS_CATALOG_IDS", "a1b2c3d4,e5f6a7b8").split(",") if n]
DNS_CATALOG_CLASH = [n for n in os.environ.get("DNS_CATALOG_CLASH", "clash.example").split(",") if n]
# Names outside every zone the servers serve (REFUSED / not-authoritative targets).
DNS_FOREIGN_NAMES = [n for n in os.environ.get("DNS_FOREIGN_NAMES", "www.example.org,example.net").split(",") if n]
# Seconds the client waits for a reply that the spec lets the server leave out (RFC 1035 4.2.1: retransmission after 2-5 seconds).
DNS_SILENCE_WAIT = os.environ.get("DNS_SILENCE_WAIT", "3")
# TSIG keys configured on the servers (RFC 8945): key names; the secrets stay in the servers' configuration.
DNS_TSIG_KEYS = [k for k in os.environ.get("DNS_TSIG_KEYS", "testkey.example.com").split(",") if k]
# The secrets of those keys (name:base64, comma separated); the servers hold the same secrets in their configuration. With them the client
# signs requests whose Time Signed lies outside every Fudge window (RFC 8945 5.2.3: BADTIME), which needs no clock.
DNS_TSIG_SECRETS = dict((item.split(":", 1)[0].lower(), base64.b64decode(item.split(":", 1)[1])) for item in os.environ.get(
    "DNS_TSIG_SECRETS", "testkey.example.com:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2Nzg=").split(",") if ":" in item)
# Comma-separated names of tolerated server deviations (see tolerances.json); empty by default.
TOLERATED = os.environ.get("TOLERATED", "")


def tolerated(name):
    return name in [t.strip() for t in TOLERATED.split(",")]


# ======================================================================================================================
# HELPERS (Python)
# ======================================================================================================================
def u16(tree):
    """Value of a 2-byte big-endian field (or of a one-byte length)."""
    return int.from_bytes(bytes(tree), "big")


def rdlen_ok(rr):
    """RDLENGTH equals the length of the RDATA that follows it (RFC 1035 4.1.3)."""
    kids = rr.children[0].children
    if str(rr.children[0].symbol) == "<rr_empty>":
        return u16(kids[-1]) == 0      # no RDATA node: the RDLENGTH itself is the last child
    return u16(kids[-2]) == len(bytes(kids[-1]))


def rdlen_ok_plain(rr):
    """RDLENGTH of an OPT RR equals the length of its options (RFC 6891 6.1.2)."""
    kids = rr.children
    return u16(kids[-2]) == len(bytes(kids[-1]))


def tlv_options(data):
    """Parse EDNS options {code, length, data} (RFC 6891 6.1.2); None when they do not fill the RDATA exactly."""
    out, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            return None
        code, n = struct.unpack(">HH", data[i:i + 4])
        if i + 4 + n > len(data):
            return None
        out.append((code, data[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def opt_tlv_ok(opt):
    """The RDATA of an OPT RR is a sequence of well-formed options (RFC 6891 6.1.2)."""
    return tlv_options(bytes(opt.children[-1])) is not None


def strings_ok(rr):
    """RDATA of a TXT RR is a sequence of <character-string>s filling it exactly (RFC 1035 3.3.14)."""
    data, i = bytes(rr.children[-1]), 0
    while i < len(data):
        i += 1 + data[i]
    return i == len(data) and len(data) > 0


def len_bytes(*parts):
    """2-byte big-endian total length of the given parts (RDLENGTH / OPTION-LENGTH of what we send)."""
    return struct.pack(">H", sum(len(bytes(p)) for p in parts))


def last_len(node):
    """2-byte big-endian length of the last child of `node` (the RDATA of an RR rule)."""
    return struct.pack(">H", len(bytes(node.children[-1])))


def rest_len(node):
    """2-byte big-endian length of everything after the first child of `node` (an RDLENGTH that opens an RDATA rule)."""
    return struct.pack(">H", sum(len(bytes(c)) for c in node.children[1:]))


def first_child_last_len(node):
    """2-byte length of the RDATA (last child) of the RR rule a union nonterminal derives."""
    return last_len(node.children[0])


def tsig_records(parsed):
    """The TSIG RRs of a message with the fields of their RDATA: (algorithm name, error)."""
    out = []
    for name, rtype, rclass, ttl, rdata, _ in parsed["ar"]:
        if rtype != 250:
            continue
        i = 0
        while i < len(rdata) and rdata[i]:
            i += 1 + rdata[i]
        i += 1
        if i + 16 > len(rdata):
            out.append((None, None, None))
            continue
        mac_size = struct.unpack(">H", rdata[i + 8:i + 10])[0]
        j = i + 10 + mac_size
        out.append((rdata[:i], struct.unpack(">H", rdata[j + 2:j + 4])[0] if j + 4 <= len(rdata) else None, mac_size))
    return out


def tsig_fields(rdata):
    """The fields of the RDATA of a TSIG RR (RFC 8945 4.2): algorithm name, Time Signed, Fudge, MAC Size, Error, Other Data."""
    i = 0
    while i < len(rdata) and rdata[i]:
        i += 1 + rdata[i]
    alg = rdata[:i + 1].lower()
    i += 1
    if i + 10 > len(rdata):
        return None
    size = struct.unpack(">H", rdata[i + 8:i + 10])[0]
    j = i + 10 + size
    if j + 6 > len(rdata):
        return None
    olen = struct.unpack(">H", rdata[j + 4:j + 6])[0]
    return {"alg": alg, "time": rdata[i:i + 6], "fudge": rdata[i + 6:i + 8], "mac_size": size,
            "error": struct.unpack(">H", rdata[j + 2:j + 4])[0], "other": rdata[j + 6:j + 6 + olen], "other_len": olen}


def tsig_mac(node):
    """The MAC of a request that carries a TSIG RR as its last child (RFC 8945 4.3.3, 5.1): HMAC-SHA256 over the message without the
    TSIG RR (ARCOUNT decremented) and the TSIG variables, truncated to the MAC Size field. `node` is the request nonterminal."""
    kids = node.children
    parts = [bytes(c) for c in kids[-1].children]
    name, fixed, alg, tm, fudge, macsize, tail = parts[0], parts[1], parts[3], parts[4], parts[5], parts[6], parts[8]
    msg = b"".join(bytes(k) for k in kids[:-1])
    msg = msg[:10] + b"\x00\x00" + msg[12:]
    digest = msg + name.lower() + fixed[2:8] + alg.lower() + tm + fudge + tail[2:4] + tail[4:6]
    key_name, _ = read_name(name, 0)
    key = DNS_TSIG_SECRETS.get(dotted(key_name), b"")
    return hmac.new(key, digest, hashlib.sha256).digest()[:u16(macsize)]


def tsig_badtime_ok(ex, errors):
    """RFC 8945 5.2.3: a request with a correct MAC and a Time Signed outside the Fudge window is answered NOTAUTH with a signed TSIG
    RR of the same key whose Error is BADTIME (18), Time Signed the request's, Fudge the request's, Other Data the six octets of the
    server's time; holds once TSIG support was shown (BADTRUNC (22) is the answer of a server whose policy refuses a truncated MAC)."""
    if not tsig_shown(ex):
        return True
    if silent(ex):
        return False
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None:
        return True
    want = [rr for rr in got[0]["ar"] if rr[1] == 250]
    have = [rr for rr in got[1]["ar"] if rr[1] == 250]
    if got[1]["rcode"] != 9 or not have or not want:
        return False
    sent, back = tsig_fields(want[0][4]), tsig_fields(have[0][4])
    if back is not None and back["error"] == 17 and back["mac_size"] == 0:
        return True        # RFC 8945 5.2.1 runs before 5.2.3: a key configured for another algorithm is answered NOTAUTH/BADKEY, unsigned
    return sent is not None and back is not None and back["error"] in errors and have[0][0] == want[0][0] and back["alg"] == sent["alg"] \
        and (back["error"] != 18 or (back["mac_size"] > 0 and back["time"] == sent["time"] and back["fudge"] == sent["fudge"]
                                     and back["other_len"] == 6 and len(back["other"]) == 6))


def tsig_shown(ex):
    """True once an earlier response of the session carried a TSIG RR: the server then implements TSIG (RFC 8945 5.2)."""
    for prev in earlier_exchanges(ex):
        _, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and tsig_records(parsed):
            return True
    return False


def silent(ex):
    """The exchange ended with the expiry of a timer: the server left the request unanswered."""
    stack = [ex]
    while stack:
        node = stack.pop()
        if str(node.symbol).endswith("_expired>"):
            return True
        stack.extend(node.children)
    return False


def tsig_notauth_ok(ex, errors):
    """RFC 8945 5.2.1/5.2.2: NOTAUTH with an unsigned TSIG RR whose Error is one of `errors` (BADKEY 17 / BADSIG 16); holds once
    TSIG support was shown (until then every reply, and silence, is allowed)."""
    if not tsig_shown(ex):
        return True
    if silent(ex):
        return False
    got = checked(ex)
    if got is None or got[1] is None:
        return True
    return got[1]["rcode"] == 9 and any(err in errors and size == 0 for _, err, size in tsig_records(got[1]))


def tsig_formerr_ok(ex, allow_badkey=False):
    """RFC 8945 5.2, 5.2.2.1: a malformed TSIG / invalid MAC size is answered with FORMERR (BADKEY first when the algorithm is not
    the key's: allow_badkey); holds once TSIG support was shown (until then every reply, and silence, is allowed)."""
    if not tsig_shown(ex):
        return True
    if silent(ex):
        return False
    got = checked(ex)
    if got is None or got[1] is None:
        return True
    if got[1]["rcode"] == 1:
        return True
    return allow_badkey and got[1]["rcode"] == 9 and any(err == 17 and size == 0 for _, err, size in tsig_records(got[1]))


def update_shown(ex):
    """True once an earlier UPDATE response showed that the server processes UPDATE (RFC 2136 3: an implementation that does not
    answers NOTIMP; REFUSED may be a permission refusal). A NOTAUTH answer to a signed request comes from the TSIG check
    (RFC 8945 5.2), not from UPDATE processing: it does not count."""
    for prev in earlier_exchanges(ex):
        req, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and parsed["opcode"] == 5 and parsed["rcode"] in (0, 3, 6, 7, 8, 9, 10):
            sent = read_message(req) if req else None
            if parsed["rcode"] == 9 and (sent is None or tsig_records(sent) or tsig_records(parsed)):
                continue
            return True
    return False


def update_permitted(ex):
    """True once an earlier UPDATE with a non-empty update section was answered NOERROR: the server passed the permission check of
    RFC 2136 3.3 for this requestor (the zone (3.1) and prerequisite (3.2) outcomes come before that check and do not show it)."""
    for prev in earlier_exchanges(ex):
        req, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        sent = read_message(req) if req else None
        if parsed and sent and parsed["opcode"] == 5 and parsed["rcode"] == 0 and sent["opcode"] == 5 and sent["ns"] and not tsig_records(sent):
            return True
    return False


PRESCAN_TAGS = ("bad_class", "metatype", "any_rdata", "delete_ttl", "update_none_ttl", "notzone")   # RFC 2136 3.4.1 checks follow the permission check (3.3)


def update_reaction_ok(ex, want, tag=""):
    """RFC 2136 3.1-3.4: the mandatory reaction of a primary master that implements UPDATE and permits the requestor; holds once
    an earlier UPDATE response showed this, until then every reply (NOTIMP, REFUSED, silence) is allowed."""
    if not update_shown(ex):
        return True
    got = checked(ex)
    if tag in PRESCAN_TAGS and not (tag == "notzone" and got is not None and got[0] is not None and got[0]["an"]) and not update_permitted(ex):
        return True        # RFC 2136 3.3 may answer REFUSED before the prescan of 3.4.1: every reply until a permitted UPDATE was shown
    if silent(ex):
        return False
    return got is None or got[1] is None or got[1]["rcode"] == want


def notify_shown(ex):
    """True once an earlier NOTIFY response was NOERROR: the server handles NOTIFY for the zone (RFC 1996 4.7)."""
    for prev in earlier_exchanges(ex):
        _, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and parsed["opcode"] == 4 and parsed["rcode"] == 0:
            return True
    return False


def notify_ignored_ok(ex):
    """RFC 1996 3.2: a NOTIFY with undescribed fields set is ignored: no response once the server showed it handles NOTIFY."""
    got = checked(ex)
    return got is None or got[1] is None or not notify_shown(ex)


def notify_processed_ok(ex):
    """RFC 1996 3.9: extra authority/additional sections are ignored, the NOTIFY is processed like a plain one."""
    if not notify_shown(ex):
        return True
    if silent(ex):
        return False
    got = checked(ex)
    return got is None or got[1] is None or got[1]["rcode"] == 0


def ecs_shown(ex):
    """True once an earlier response of the session carried an ECS option: the server then implements ECS (RFC 7871 7.2.1)."""
    for prev in earlier_exchanges(ex):
        _, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and ecs_of(parsed):
            return True
    return False


def ecs_formerr_ok(ex):
    """RFC 7871 7.2.1: a server implementing ECS answers an unknown FAMILY with FORMERR; holds once ECS support was shown."""
    if not ecs_shown(ex):
        return True
    if silent(ex):
        return False
    got = checked(ex)
    return got is None or got[1] is None or got[1]["rcode"] == 1


def dotted(name):
    return name.decode("latin-1") if name is not None else ""


def under(name, owners):
    """`name` is one of `owners` or below one of them (lower-case dotted names)."""
    return any(name == o or name.endswith("." + o) for o in owners)


def names_wellformed_ok(ex):
    """RFC 1035 3.1, 4.1.4: every name of a response is at most 255 octets and every compression pointer resolves."""
    pair = exchange_messages(ex)
    if pair[1] is not None and read_message(pair[1]) is None and tolerated("question_echoed_malformed") and question_echoed(pair):  # [PFB-DNS-T2] see README.md
        return True  # [PFB-DNS-T2] see README.md
    return pair[1] is None or read_message(pair[1]) is not None


PLAIN_QUERY_EXCHANGES = ("<ex_query>", "<ex_soa_probe>", "<ex_query_follow>", "<ex_edns_none>", "<ex_edns_nsid>", "<ex_edns_padding>", "<ex_edns_unknown_opt>",
                         "<ex_edns_ecs>")


def exchange_kind(ex):
    """Name of the <ex_...> nonterminal an <exchange> node derives (the groups <exchange_query>, ... are passed over)."""
    node = ex
    while node.children and not str(node.symbol).startswith("<ex_"):
        node = node.children[0]
    return str(node.symbol)


def is_plain_query(ex):
    """The exchange is a well-formed standard query (the content checks of answers apply to these)."""
    return exchange_kind(ex) in PLAIN_QUERY_EXCHANGES


def large_rrset_tc_ok(ex):
    """RFC 2181 9: a response that cannot carry the whole RRset is marked truncated. The test zone's RRsets of DNS_LARGE_RRSETS
    exceed 512 octets, so without EDNS (or with a payload size up to 512) the TXT answer for them carries TC."""
    got = checked(ex)
    if not is_plain_query(ex):
        return True
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(got[0]["qd"]) != 1:
        return True
    item = got[0]["qd"][0]
    qname = item[0]
    qtype, qclass = item[1]
    sizes = [rr[2] for rr in root_opt_rrs(got[0])]
    if qtype != 16 or qclass != 1 or dotted(qname) not in DNS_LARGE_RRSETS or any(s > 512 for s in sizes):
        return True
    return got[1]["rcode"] != 0 or got[1]["tc"] == 1


def aa_ok(ex):
    """RFC 2181 5.4.1: authoritative answers (NOERROR/NXDOMAIN for names of a served zone, no referral) have AA set."""
    got = checked(ex)
    if not is_plain_query(ex):
        return True
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(got[0]["qd"]) != 1:
        return True
    item = got[0]["qd"][0]
    qname = item[0]
    qtype, qclass = item[1]
    name, resp = dotted(qname), got[1]
    if qclass != 1 or qtype in (251, 252) or resp["rcode"] not in (0, 3) or resp["tc"] or any((o[3] >> 24) & 255 for o in opt_rrs(resp)):
        return True
    if not under(name, [z.lower() for z in DNS_ZONES]) or under(name, DNS_DELEGATIONS):
        return True
    if not resp["an"] and any(rr[1] == 2 for rr in resp["ns"]) and not any(rr[1] == 6 for rr in resp["ns"]):
        return True            # a referral (a zone cut that an UPDATE of the session created) is no authoritative answer
    return resp["aa"] == 1


def is_transfer(got):
    """The request is an IXFR/AXFR query (its answers hold removed and added RRs, RFC 1995 4)."""
    return got[0] is not None and any(q[1][0] in (251, 252) for q in got[0]["qd"])


def cname_exclusive_ok(ex):
    """RFC 2181 10.1: a name that owns a CNAME RR owns no other RR (DNSSEC types aside) and only one CNAME, in the whole message."""
    got = checked(ex)
    if got is None or got[1] is None or is_transfer(got):
        return True
    owners, cnames = {}, {}
    for section in ("an", "ns", "ar"):
        for name, rtype, rclass, _, _, _ in got[1][section]:
            if rtype == 41:
                continue
            owners.setdefault(name, set()).add(rtype)
            if rtype == 5:
                cnames[(name, rclass)] = cnames.get((name, rclass), 0) + 1
    if any(count > 1 for count in cnames.values()):
        return False
    return not any(5 in types and types - {5, 24, 25, 30, 46, 47} for types in owners.values())


def opt_formerr_ok(ex):
    """RFC 6891 7: a malformed OPT is answered with FORMERR; once EDNS support was shown the response carries an OPT and is the
    minimal response (header, question, OPT)."""
    got = checked(ex)
    if got is None or got[1] is None:
        return True
    if tolerated("opt_ignored") and not opt_rrs(got[1]):  # [PFB-DNS-T3] see README.md
        return True  # [PFB-DNS-T3] see README.md
    if got[1]["rcode"] != 1:
        return False
    return not edns_shown(ex) or (bool(opt_rrs(got[1])) and not got[1]["an"] and not got[1]["ns"] and len(got[1]["qd"]) >= 1
                                  and all(rr[1] == 41 for rr in got[1]["ar"]))


def no_tsig_unrequested_ok(ex):
    """RFC 8945 5.3: an unsigned request gets an unsigned response."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None:
        return True
    return tsig_records(got[0]) or not tsig_records(got[1])


def axfr_error_question_ok(ex):
    """RFC 5936 2.2: an error response to an AXFR query copies the question."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(got[0]["qd"]) != 1:
        return True
    if got[0]["qd"][0][1][0] != 252 or got[1]["rcode"] == 0:
        return True
    return len(got[1]["qd"]) == 1 and got[1]["qd"][0][2] == got[0]["qd"][0][2]


def dname_untouched(ex):
    """No earlier UPDATE of the session named a DNAME owner (or a name below it): the DNAME RR of the zone is still there, so a name below it
    is answered by synthesis. (A valid UPDATE may delete the RRsets of the DNAME owner; then NXDOMAIN is right.)"""
    for prev in earlier_exchanges(ex):
        req = exchange_messages(prev)[0]
        sent = read_message(req) if req is not None and len(req) > 2 and (req[2] >> 3) & 15 == 5 else None
        if sent is not None and any(under(dotted(rr[0]).lower(), [o.lower() for o in DNS_DNAME_OWNERS]) for rr in sent["ns"] + sent["an"]):
            return False
    return True


def dname_synthesis_ok(ex):
    """RFC 6672 3.1: names below a DNAME owner are answered with the DNAME RR and a synthesized CNAME."""
    got = checked(ex)
    if not is_plain_query(ex):
        return True
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(got[0]["qd"]) != 1:
        return True
    item = got[0]["qd"][0]
    qname = item[0]
    qtype, qclass = item[1]
    name = dotted(qname)
    if qclass != 1 or qtype in (5, 39, 255, 251, 252) or not any(name.endswith("." + o) for o in DNS_DNAME_OWNERS) \
            or not dname_untouched(ex):
        return True
    resp = got[1]
    return any(rr[1] == 5 and rr[0] == qname for rr in resp["an"]) and any(rr[1] == 39 for rr in resp["an"])


def xname_rcode_ok(ex):
    """RFC 6604 3: the RCODE of a response with a CNAME chain is that of the last query cycle: a chain whose last target does not
    exist ends in NXDOMAIN, a chain that ends in data of the queried type ends in NOERROR."""
    got = checked(ex)
    if not is_plain_query(ex):
        return True
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(got[0]["qd"]) != 1:
        return True
    item = got[0]["qd"][0]
    qname = item[0]
    qtype, qclass = item[1]
    if qclass != 1 or qtype in (5, 255, 251, 252):
        return True
    if dotted(qname) in DNS_DANGLING:
        return not zone_untouched(ex) or (got[1]["rcode"] == 3 and any(rr[1] == 5 for rr in got[1]["an"]))
    cnames = {rr[0]: read_name(exchange_messages(ex)[1], rr[5])[0] for rr in got[1]["an"] if rr[1] == 5}
    target, hops = qname, 0
    while target in cnames and hops < 32:
        target, hops = cnames[target], hops + 1
    if hops and any(rr[0] == target and rr[1] == qtype for rr in got[1]["an"]):
        return got[1]["rcode"] == 0
    if hops and zone_untouched(ex):
        last = dotted(target)
        if last in DNS_MISSING_NAMES:
            return got[1]["rcode"] == 3            # the chain ends in an error: the RCODE of the last cycle
        if last in [n.lower() for n in DNS_NAMES] and last not in DNS_DANGLING:
            return got[1]["rcode"] == 0            # the chain ends at an existing name (NODATA included): NOERROR
    return True


def referral_glue_ok(ex):
    """RFC 9471 1: a referral carries all in-domain glue of its name servers or is marked truncated."""
    got = checked(ex)
    if not is_plain_query(ex):
        return True
    if got is None or got[1] is None or got[0] is None or got[0]["opcode"] != 0:
        return True
    resp = got[1]
    if resp["rcode"] != 0 or resp["aa"] or resp["an"] or resp["tc"]:
        return True
    resp_bytes = exchange_messages(ex)[1]
    have = {rr[0] for rr in resp["ar"] if rr[1] in (1, 28)}
    for owner, rtype, _, _, _, off in resp["ns"]:
        if rtype != 2:
            continue
        target, _ = read_name(resp_bytes, off)
        if target is not None and (target == owner or target.endswith(b"." + owner)) and target not in have:
            return False
    return True


def resinfo_understood(ex):
    """True once an earlier reply showed that the server knows the RESINFO type: it refused (FORMERR) an UPDATE that added RDATA with an
    unregistered key (RFC 9606 5.1). A server that stores the type as opaque data is not held to the RESINFO rules (RFC 9606 3)."""
    for prev in earlier_exchanges(ex):
        if exchange_kind(prev) == "<ex_update_resinfo_key>":
            resp = exchange_messages(prev)[1]
            parsed = read_message(resp) if resp else None
            if parsed and parsed["rcode"] == 1:
                return True
    return False


def resinfo_ok(ex):
    """RFC 9606 5: "the client MUST discard the response if AA=0": a NOERROR, untruncated response that carries a RESINFO answer (type 261)
    with AA=0 is rejected, whatever the owner name. RFC 9606 3: a resolver that understands RESINFO publishes exactly one record per RRset
    (holds once resinfo_understood)."""
    got = checked(ex)
    if got is None or got[1] is None:
        return True
    owners = {}
    for name, rtype, _, _, _, _ in got[1]["an"]:
        if rtype == 261:
            owners[name] = owners.get(name, 0) + 1
    if owners and got[1]["rcode"] == 0 and not got[1]["tc"] and not got[1]["aa"]:
        return False
    return all(count == 1 for count in owners.values()) or not resinfo_understood(ex)


def soa_serial_at(msg, off):
    """SERIAL of the SOA RDATA at `off` (after its MNAME and RNAME), or None."""
    _, off = read_name(msg, off)
    if off is None:
        return None
    _, off = read_name(msg, off)
    if off is None or off + 4 > len(msg):
        return None
    return struct.unpack(">I", msg[off:off + 4])[0]


def wire_dotted(wire):
    """Dotted, lower-case form of an uncompressed wire name."""
    labels, i = [], 0
    while i < len(wire) and wire[i]:
        labels.append(wire[i + 1:i + 1 + wire[i]].decode("latin-1"))
        i += 1 + wire[i]
    return ".".join(labels).lower()


ZONE_SYMBOLS = ("<qname_zone>", "<qname_zone_update>", "<qname_zone_dep>", "<qname_catalog>")


def exchange_zone(ex):
    """The zone an exchange's request addresses (the first zone name of the request: ZNAME or the question), lower-case dotted."""
    stack = [ex] if ex is not None else []
    while stack:
        node = stack.pop()
        if str(node.symbol) in ZONE_SYMBOLS:
            return wire_dotted(bytes(node))
        stack.extend(reversed(node.children))
    return DNS_ZONES[0].lower()


def session_serial(ex, zone=None):
    """The SOA serial of `zone` the session knows: the serial in the latest SOA answer for the zone (the probe of a <exchange_probe> is the last
    exchange before the SOA update), moved up by the serial of an earlier SOA update that was answered NOERROR and is after it in RFC 1982
    order. The configured serial (DNS_ZONE_SERIALS) is only what a hint such as a NOTIFY uses when the session has seen no SOA yet."""
    zone = zone or DNS_ZONES[0].lower()
    best = None
    for prev in (earlier_exchanges(ex) if ex is not None else []):
        req, resp = exchange_messages(prev)
        got = read_message(resp) if resp else None
        if got is None:
            continue
        seen = [soa_serial_at(resp, rr[5]) for rr in got["an"] if rr[1] == 6 and dotted(rr[0]).lower() == zone]
        seen = [x for x in seen if x is not None]
        if seen:
            best = seen[0]
            for serial in seen[1:]:
                if 0 < ((serial - best) & 0xFFFFFFFF) < 2**31:
                    best = serial
        sent = read_message(req) if req else None
        if sent is not None and sent["opcode"] == 5 and got["rcode"] == 0:
            for rr in sent["ns"]:
                if rr[1] == 6 and rr[2] == 1 and dotted(rr[0]).lower() == zone:
                    serial = soa_serial_at(req, rr[5])
                    if serial is not None and (best is None or 0 < ((serial - best) & 0xFFFFFFFF) < 2**31):
                        best = serial
    return DNS_ZONE_SERIALS.get(zone, DNS_ZONE_SERIAL) if best is None else best


def soa_probe_ok(ex):
    """RFC 1034 4.3.2: a SOA query for the apex of a served zone is answered with the zone's SOA RR. Only a NOERROR, untruncated reply with
    answers parses as the reply of the probe that is followed by a SOA update (<resp_probe_ok>); every other reply (SERVFAIL, REFUSED, TC=1, an empty answer)
    parses as <resp_probe_err>, which ends the probe exchange: no SOA update follows a probe that showed no serial. A reply that has answers
    but not the zone's SOA is no answer the spec allows: the check fails it."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[1]["rcode"] != 0:
        return True
    zone = exchange_zone(ex)
    return any(rr[1] == 6 and dotted(rr[0]).lower() == zone for rr in got[1]["an"])


def dep_zone(node):
    """The zone of the SOA probe that precedes the SOA update that depends on it (<exchange_dep>), as the wire name the update's ZNAME takes."""
    ex = exchange_of(node)
    before = earlier_exchanges(ex)
    name = exchange_zone(before[-1]) if before else DNS_UPDATE_ZONES[0].lower()
    return b"".join(bytes([len(label)]) + label.encode("latin-1") for label in name.split(".") if label) + b"\x00"


def node_serial(node):
    """The serial of the zone the request of `node` addresses, as the session knows it."""
    ex = exchange_of(node)
    return session_serial(ex, exchange_zone(ex))


def next_serial(node):
    """A SOA serial after the zone's (RFC 2136 4.2, RFC 1982: the change is positive, never zero): the serial of the SOA answer of the probe
    that precedes the SOA update (<exchange_dep>), plus one."""
    return struct.pack(">I", (node_serial(node) + 1) & 0xFFFFFFFF)


def notify_serial(node):
    """The serial of the SOA hint of a NOTIFY (RFC 1996 3.7: a hint, no requirement): after the serial the session knows."""
    ex = exchange_of(node)
    n = len(earlier_exchanges(ex)) if ex is not None else 0
    return struct.pack(">I", (session_serial(ex, exchange_zone(ex)) + 1 + 100 * n) & 0xFFFFFFFF)


def equal_serial(node):
    """The serial the session knows for the zone (an update RR with it is ignored: RFC 2136 3.4.2.2)."""
    return struct.pack(">I", node_serial(node))


def older_update_serial(node):
    """A serial arithmetically older than the zone's (RFC 1982)."""
    return struct.pack(">I", (node_serial(node) - 1) & 0xFFFFFFFF)


def wrapped_update_serial(node):
    """Numerically larger but arithmetically older than the zone's serial (the step is 2^31 + 1: RFC 1982 3.2)."""
    return struct.pack(">I", (node_serial(node) + 2**31 + 1) & 0xFFFFFFFF)


def far_update_serial(node):
    """Arithmetically greater than the zone's serial by the largest step RFC 1982 defines (2^31 - 1)."""
    return struct.pack(">I", (node_serial(node) + 2**31 - 1) & 0xFFFFFFFF)


def same_owner(node):
    """The octets of the first child of an update RR (its owner name)."""
    return bytes(node.children[0])


def _zone_entry_len(req):
    for kid in req.children:
        if str(kid.symbol) == "<zone_entry>":
            return bytes(kid)
    return b"\x00"


def ptr_first_rr(req):
    """Compression pointer to the first RR after the zone entry of an UPDATE (the header is 12 octets)."""
    off = 12 + len(_zone_entry_len(req))
    return bytes([0xC0 | (off >> 8), off & 255])


def ptr_mx_exchange(req):
    """Compression pointer to the EXCHANGE name of the MX RR that follows the owner chain of <req_update_ptr_forms> (12 octets of
    owner, TYPE, CLASS, TTL and RDLENGTH and the 2-octet PREFERENCE precede it)."""
    lens = {str(kid.symbol): len(bytes(kid)) for kid in req.children}
    off = 12 + lens["<zone_entry>"] + lens["<up_ptr_host>"] + lens["<up_ptr_chain>"] + 14
    return bytes([0xC0 | (off >> 8), off & 255])


def ptr_zone_suffix(req):
    """Compression pointer to the zone name after its first label (the zone entry begins at octet 12)."""
    off = 12 + 1 + _zone_entry_len(req)[0]
    return bytes([0xC0 | (off >> 8), off & 255])


def current_serial(node):
    """The serial the client holds when it asks for an IXFR and is up to date: the serial of the zone the session knows."""
    return struct.pack(">I", node_serial(node))


def older_serial(node):
    """A serial older than the zone's (RFC 1982 serial arithmetic)."""
    return struct.pack(">I", (node_serial(node) - 1) & 0xFFFFFFFF)


def newer_serial(node):
    """A serial newer than the zone's by a small step (RFC 1982)."""
    return struct.pack(">I", (node_serial(node) + 100000) & 0xFFFFFFFF)


def far_newer_serial(node):
    """A serial newer than the zone's by the largest step RFC 1982 defines (2^31 - 1)."""
    return struct.pack(">I", (node_serial(node) + 2**31 - 1) & 0xFFFFFFFF)


def wrapped_older_serial(node):
    """A numerically larger serial that is arithmetically older than the zone's (RFC 1982: the step exceeds 2^31 - 1)."""
    return struct.pack(">I", (node_serial(node) + 2**31 + 1) & 0xFFFFFFFF)


def zero_serial(node):
    return b"\x00\x00\x00\x00"


def message_id(msg):
    """The 2-byte ID of a request message node (its <h_id>, found without rendering the whole message)."""
    node = msg
    while node.children and str(node.symbol) != "<h_id>":
        node = node.children[0]
    return bytes(node)


def sb_rdlen(sb):
    """RDLENGTH of a sent RR body: the length of its last child, the RDATA (RFC 1035 4.1.3)."""
    node = sb
    while str(node.symbol) in ("<sb>", "<sb_data>", "<sb_dns>", "<sb_security>", "<sb_alias>"):
        node = node.children[0]
    return struct.pack(">H", len(bytes(node.children[-1])))


# ---- a small independent DNS message reader for the semantic checks on received messages -------------------------
import functools


def read_name(msg, off, fold=True):
    """Decompressed name (lower-case when `fold`) starting at `off` and the offset after it in the message (RFC 1035 4.1.4)."""
    labels, end, hops = [], None, 0
    while 0 <= off < len(msg):
        n = msg[off]
        if n == 0:
            if sum(len(label) + 1 for label in labels) + 1 > 255:
                return None, None                             # RFC 1035 3.1: a name is at most 255 octets
            name = b".".join(labels)
            return (name.lower() if fold else name), (off + 1 if end is None else end)
        if n >= 0xC0:
            if off + 1 >= len(msg):
                return None, None
            if end is None:
                end = off + 2
            off, hops = ((n & 0x3F) << 8) | msg[off + 1], hops + 1
            if hops > 64:
                return None, None
            continue
        labels.append(msg[off + 1:off + 1 + n])
        off += 1 + n
    return None, None


@functools.lru_cache(maxsize=256)
def read_message(msg):
    """Header fields, questions and the three RR sections of a message; None if it does not parse."""
    if len(msg) < 12:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    off, out = 12, {"id": ident, "flags": flags, "opcode": (flags >> 11) & 15, "rcode": flags & 15,
                    "aa": (flags >> 10) & 1, "tc": (flags >> 9) & 1, "qd": [], "an": [], "ns": [], "ar": []}
    for _ in range(qd):
        start = off
        name, off = read_name(msg, off)
        if name is None or off + 4 > len(msg):
            return None
        out["qd"].append((name, struct.unpack(">HH", msg[off:off + 4]), msg[start:off + 4]))
        off += 4
    for section, count in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(count):
            name, off = read_name(msg, off)
            if name is None or off + 10 > len(msg):
                return None
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            out[section].append((name, rtype, rclass, ttl, msg[off:off + rdlen], off))
            off += rdlen
    return out


MESSAGE_BYTES = {}   # structural hash of a message node -> its bytes: ~35 checks read the same exchange, and flattening a tree costs ~0.4 ms each time


def node_bytes(node):
    """bytes(node) of a RECEIVED message node, cached by the structural hash of the node (such a node is parsed once and never changes).
    Not for sent nodes: those can come from a mutated earlier tree whose cached hash is stale."""
    key = hash(node)
    got = MESSAGE_BYTES.get(key)
    if got is None:
        if len(MESSAGE_BYTES) > 2000:
            MESSAGE_BYTES.clear()
        got = MESSAGE_BYTES[key] = bytes(node)
    return got


def exchange_messages(ex):
    """(request bytes, response bytes) of an exchange node; the response is None while it is still to come."""
    req = resp = None
    stack = [ex]
    while stack:
        node = stack.pop()
        if req is not None and resp is not None:
            break        # the dependent exchange inside a probe is no part of the probe's own messages
        if node.sender == "Client" and req is None:
            req = bytes(node)        # never cached by hash: a request node may come from a mutated earlier tree whose cached hash is stale (a stale
                                     # hash gave the bytes of the old tree: `added_lookup_ok` then judged a query against an UPDATE that was never sent)
        elif node.sender == "Server" and resp is None:
            resp = node_bytes(node)
        else:
            stack.extend(reversed(node.children))
    return req, resp


def z_set_in_request(node):  # [PFB-DNS-T1] see README.md
    """The request of the exchange the node belongs to has Z set."""  # [PFB-DNS-T1] see README.md
    req = exchange_messages(exchange_of(node))[0]  # [PFB-DNS-T1] see README.md
    return req is not None and len(req) > 3 and bool(req[3] & 0x40)  # [PFB-DNS-T1] see README.md


def question_echoed(pair):  # [PFB-DNS-T2] see README.md
    """The response repeats the question section of the request byte for byte."""  # [PFB-DNS-T2] see README.md
    return pair[1] is not None and pair[1][4:6] == pair[0][4:6] and pair[1][12:len(pair[0])] == pair[0][12:]  # [PFB-DNS-T2] see README.md


def opt_rrs(parsed):
    return [rr for rr in parsed["ar"] if rr[1] == 41]


def root_opt_rrs(parsed):
    """OPT RRs with the root NAME (RFC 6891 6.1.2)."""
    return [rr for rr in parsed["ar"] if rr[1] == 41 and rr[0] == b""]


EXCHANGE_SYMBOLS = ("<exchange>", "<exchange_probe>", "<exchange_dep>")   # an exchange node: a free one, a SOA probe, or the SOA update after it


def _exchange_nodes(node):
    """The exchange nodes below a step of <idle> in order: an <exchange>, or an <exchange_probe> and the <exchange_dep> inside it."""
    if str(node.symbol) in EXCHANGE_SYMBOLS:
        out = [node]
        if str(node.symbol) == "<exchange_probe>":
            stack = list(reversed(node.children))
            while stack:
                kid = stack.pop()
                if str(kid.symbol) == "<exchange_dep>":
                    out.append(kid)
                else:
                    stack.extend(reversed(kid.children))
        return out
    out = []
    if str(node.symbol) in ("<idle>", "<step>"):
        for kid in node.children:
            out.extend(_exchange_nodes(kid))
    return out


def earlier_exchanges(ex):
    """The exchanges of the session before `ex`, oldest first (the steps of <idle>: an <exchange>, or a probe and the update inside it)."""
    ex = exchange_of(ex) or ex
    idle = ex.parent
    while idle is not None and str(idle.symbol) != "<idle>":
        idle = idle.parent
    out = []
    for kid in (_exchange_nodes(idle) if idle is not None else []):
        if kid is ex:
            break
        out.append(kid)
    return out


NAME_SPOTS = {2: (0,), 3: (0,), 4: (0,), 5: (0,), 7: (0,), 8: (0,), 9: (0,), 12: (0,), 39: (0,), 15: (2,), 33: (6,), 36: (2,),
              6: (0, None), 14: (0, None)}           # where the domain names of the RDATA of the known types begin
COMPRESSIBLE = {2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 15}   # the types RFC 1035 defines: their embedded names may be compressed and change case


def rdata_canon(msg, rtype, rdata, off):
    """RDATA with its embedded names decompressed (case folded only for the types whose names may be compressed, RFC 3597 3, 4),
    so that the RDATA of a request and of a response can be compared; None when a name does not read."""
    spots = NAME_SPOTS.get(rtype)
    if not spots:
        return rdata
    out, at, end = b"", off, off + len(rdata)
    for spot in spots:
        if spot is not None:
            out += msg[at:off + spot]
            at = off + spot
        nm, at = read_name(msg, at, rtype in COMPRESSIBLE)
        if nm is None:
            return None
        out += wire_name(nm.decode("latin-1"))
    return out + msg[at:end]


@functools.lru_cache(maxsize=512)
def _update_model(pairs):
    """RRs that the UPDATEs of `pairs` (request, response) added to the session's zones and nobody removed: {(owner, type): {RDATA}},
    and the (raw owner name, type) of the last addition."""
    model, last = {}, None
    for req, resp in pairs:
        q, r = read_message(req), read_message(resp)
        if q is None or r is None or r["rcode"] != 0:
            continue
        for owner, rtype, rclass, ttl, rdata, off in q["ns"]:
            if rclass == 1 and rtype not in (6, 41, 250):
                canon = rdata_canon(req, rtype, rdata, off)
                if canon is None:
                    continue
                bucket = model.setdefault((owner, rtype), set())
                if rtype == 11:                         # RFC 2136 3.4.2.2: WKS RRs with equal ADDRESS and PROTOCOL are duplicates: replaced
                    bucket.difference_update({x for x in bucket if x[:5] == canon[:5]})
                elif rtype == 5:                        # RFC 2136 3.4.2.2: a CNAME replaces the CNAME of the name
                    bucket.clear()
                bucket.add(canon)
                raw, _ = read_name(req, owner_offset(req, q, off), False)
                last = (wire_name(raw.decode("latin-1")), rtype) if raw is not None else last
            elif rclass == 255:
                for key in [k for k in model if k[0] == owner and (rtype == 255 or k[1] == rtype)]:
                    del model[key]
            elif rclass == 254:
                canon = rdata_canon(req, rtype, rdata, off)
                model.get((owner, rtype), set()).discard(canon)
    return model, last


def owner_offset(req, parsed, rdata_off):
    """Offset of the owner name of the RR whose RDATA starts at `rdata_off` (the RR header is 10 octets before it)."""
    i = rdata_off - 10 - 1
    # walk back is ambiguous: find the name start by re-reading the update section from the start
    off = 12
    for _ in range(len(parsed["qd"])):
        _, off = read_name(req, off)
        off += 4
    for section in ("an", "ns", "ar"):
        for rr in parsed[section]:
            start = off
            _, off = read_name(req, off)
            off += 10 + len(rr[4])
            if rr[5] == rdata_off:
                return start
    return 12


def session_updates(ex):
    """(request, response) of the earlier UPDATEs of the session that the grammar sends as valid updates (the violation requests
    are left out: servers may ignore them)."""
    pairs = []
    for prev in earlier_exchanges(ex):
        if exchange_kind(prev) not in ("<ex_update>", "<ex_update_rrset_ops>", "<ex_update_compressed>"):
            continue
        req, resp = exchange_messages(prev)
        if req is not None and resp is not None:
            pairs.append((req, resp))
    return tuple(pairs)


def added_name(request):
    """Wire name of the owner the last valid UPDATE of the session added an RR to (the zone apex while there was none)."""
    ex = exchange_of(request)
    last = _update_model(session_updates(ex))[1] if ex is not None else None
    name = last[0] if last else wire_name(DNS_ZONES[0])
    out, i = bytearray(), 0
    while i < len(name) and name[i]:                       # RFC 4343 3: ask in another case: the letters at odd positions of every label are flipped
        out.append(name[i])
        for k, b in enumerate(name[i + 1:i + 1 + name[i]]):
            out.append(b ^ 0x20 if k % 2 and (65 <= b <= 90 or 97 <= b <= 122) else b)
        i += 1 + name[i]
    return bytes(out) + b"\x00"


def added_type(request):
    """RR type (2 octets) of that addition (TXT while there was none)."""
    ex = exchange_of(request)
    last = _update_model(session_updates(ex))[1] if ex is not None else None
    return struct.pack(">H", last[1] if last else 16)


def rdata_preserved_ok(ex):
    """RFC 3597 3: the RDATA a server stores for an RR added by UPDATE comes back unchanged (embedded names of the types RFC 1035
    defines may be decompressed and change case); checked for the owner and type of the last addition of the session."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[1]["rcode"] != 0 or got[1]["tc"] or len(got[0]["qd"]) != 1:
        return True
    item = got[0]["qd"][0]
    qname, qtype = item[0], item[1][0]
    want = _update_model(session_updates(ex))[0].get((qname, qtype))
    if not want:
        return True
    resp = exchange_messages(ex)[1]
    have = {rdata_canon(resp, rr[1], rr[4], rr[5]) for rr in got[1]["an"] + got[1]["ns"] if rr[0] == qname and rr[1] == qtype}
    return want <= have


def added_lookup_ok(ex):
    """RFC 1035 3.1, RFC 4343 3: the name an UPDATE of the session added an RR to is found whatever its case: asking for it in another
    case is no NXDOMAIN, REFUSED or SERVFAIL."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or len(got[0]["qd"]) != 1:
        return True
    item = got[0]["qd"][0]
    if not _update_model(session_updates(ex))[0].get((item[0], item[1][0])):
        return True
    return got[1]["rcode"] not in (2, 3, 5)


def update_not_formerr_ok(ex):
    """RFC 3597 4: a server decompresses the names in the RDATA of the well-known types it receives; once it processes UPDATE,
    FORMERR is no answer to a well-formed update that carries such names."""
    got = checked(ex)
    return got is None or got[1] is None or not update_shown(ex) or got[1]["rcode"] != 1


def tsig_last_ok(ex):
    """RFC 8945 5.3, RFC 6891 6.1.1: a TSIG RR is the last record of the additional section."""
    got = checked(ex)
    if got is None or got[1] is None:
        return True
    tsigs = [i for i, rr in enumerate(got[1]["ar"]) if rr[1] == 250]
    return not tsigs or tsigs == [len(got[1]["ar"]) - 1]


def option_ignored_ok(ex):
    """RFC 6891 6.1.2: unknown EDNS options are ignored: an EDNS server answers such a query without an error because of them."""
    return nsid_ignored_ok(ex)


def resinfo_keys_ok(ex):
    """RFC 9606 5.1: the keys of a RESINFO RR are registered (qnamemin, exterr, infourl) or begin with temp-."""
    got = checked(ex)
    if got is None or got[1] is None or not resinfo_understood(ex):
        return True
    for name, rtype, _, _, rdata, _ in got[1]["an"]:
        i = 0
        while rtype == 261 and i < len(rdata):
            key = rdata[i + 1:i + 1 + rdata[i]].split(b"=")[0]
            if key not in (b"qnamemin", b"exterr", b"infourl") and not key.startswith(b"temp-"):
                return False
            i += 1 + rdata[i]
    return True


def exchange_of(node):
    """The <exchange> (or <exchange_probe>, <exchange_dep>) node a message node belongs to."""
    while node is not None and str(node.symbol) not in EXCHANGE_SYMBOLS:
        node = node.parent
    return node


def follow_name(request):
    """follow_name_any, except for a query that is the SOA probe's request: RD=0, QTYPE SOA, the apex of an UPDATE zone (<req_soa_probe> has
    its own exchange; no plain query derives its bytes). Such a query asks for the first name of DNS_NAMES_NOPROBE instead."""
    name = follow_name_any(request)
    msg = bytes(request)    # not node_bytes: the request is still being generated (its hash cache can be stale)
    if len(msg) > 16 and not msg[2] & 1 and msg[-4:-2] == b"\x00\x06" and name.lower() in [wire_name(z) for z in DNS_PROBE_APEXES]:
        return wire_name(DNS_NAMES_NOPROBE[0])
    return name


def follow_name_any(request):
    """A name an earlier reply of the session names (CNAME/DNAME/NS/PTR target, MX exchange, SRV target), in wire form;
    the first configured name while no reply named one (RFC 1034 5.3.3: a resolver follows the names the replies give)."""
    ex = exchange_of(request)
    for prev in reversed(earlier_exchanges(ex) if ex is not None else []):
        req, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and parsed["rcode"] == 3 and parsed["qd"] and parsed["qd"][0][0]:
            return wire_name("below." + parsed["qd"][0][0].decode("latin-1"))     # RFC 8020: nothing exists below an NXDOMAIN name
        srvs = [rr for rr in (parsed["an"] + parsed["ns"] + parsed["ar"]) if rr[1] == 33 and len(rr[4]) > 7] if parsed else []
        if srvs:     # RFC 2782: the client contacts the target of the lowest-numbered priority first
            best = min(srvs, key=lambda rr: struct.unpack(">H", rr[4][:2])[0])
            name, _ = read_name(resp, best[5] + 6)
            if name:
                return wire_name(name.decode("latin-1"))
        for section in (parsed["an"] + parsed["ns"] + parsed["ar"]) if parsed else []:
            skip = {2: 0, 5: 0, 12: 0, 39: 0, 15: 2, 33: 6}.get(section[1])
            if skip is not None and not (section[1] == 15 and len(section[4]) < 3):
                name, _ = read_name(resp, section[5] + skip)
                if name:
                    return wire_name(name.decode("latin-1"))
    return wire_name(DNS_NAMES[0])


def edns_shown(ex):
    """True once an earlier response of the session carried an OPT RR: the server then implements EDNS (RFC 6891 7)."""
    for prev in earlier_exchanges(ex):
        _, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and opt_rrs(parsed):
            return True
    return False


def checked(ex):
    """(request, response) parsed, or None where a check does not apply yet."""
    req, resp = exchange_messages(ex)
    if req is None or resp is None:
        return None
    return read_message(req), read_message(resp), req, resp


def response_id_ok(ex):
    """RFC 1035 4.1.1: the ID is copied to the response."""
    pair = exchange_messages(ex)
    return pair[1] is None or (len(pair[1]) >= 2 and pair[1][:2] == pair[0][:2])


def opcode_copied_ok(ex):
    """RFC 1035 4.1.1: the OPCODE is copied into the response."""
    pair = exchange_messages(ex)
    return pair[1] is None or (len(pair[1]) >= 3 and (pair[1][2] >> 3) & 15 == (pair[0][2] >> 3) & 15)


def single_opt_ok(ex):
    """RFC 6891 6.1.1: at most one OPT RR in a message."""
    got = checked(ex)
    return got is None or got[1] is None or len(opt_rrs(got[1])) <= 1


def udp_size_ok(ex):
    """RFC 1035 4.2.1: UDP messages are at most 512 octets; RFC 6891 6.2.3-6.2.4: up to the requestor's payload size."""
    got = checked(ex)
    if got is None or got[0] is None:
        return True
    limit = 512
    for rr in opt_rrs(got[0]):
        limit = max(limit, rr[2])
    return len(got[3]) <= limit


def no_opt_unrequested_ok(ex):
    """RFC 6891 7: a request without OPT is answered without an OPT record."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0:
        return True
    return opt_rrs(got[0]) or not opt_rrs(got[1])


def opt_answered_ok(ex):
    """RFC 6891 6.1.1, 7: a responder that implements EDNS includes an OPT in the response to a request with OPT; once the session
    showed that, a response without OPT breaks it. Until then the response has an OPT (EDNS responder) or is FORMERR without OPT
    (non-EDNS responder)."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(opt_rrs(got[0])) != 1 \
            or not root_opt_rrs(got[0]) or tsig_records(got[0]):
        return True
    if tolerated("opt_ignored") and not opt_rrs(got[1]):  # [PFB-DNS-T3] see README.md
        return True  # [PFB-DNS-T3] see README.md
    return bool(opt_rrs(got[1])) or (not edns_shown(ex) and got[1]["rcode"] == 1)


def badvers_ok(ex):
    """RFC 6891 6.1.3: an unsupported EDNS VERSION is answered with BADVERS (extended RCODE 16)."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0:
        return True
    reqs = opt_rrs(got[0])
    if not reqs or (reqs[0][3] >> 16) & 255 == 0 or not edns_shown(ex):
        return True
    resp_opts = opt_rrs(got[1])
    return bool(resp_opts) and ((resp_opts[0][3] >> 24) & 255) == 1 and got[1]["rcode"] == 0


def negative_soa_ok(ex):
    """RFC 2308 3: an authoritative NXDOMAIN or NODATA answer carries the zone's SOA in the authority section."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or not got[0]["qd"]:
        return True
    qtype = got[0]["qd"][0][1][0]
    resp = got[1]
    if not resp["aa"] or qtype in (251, 252) or resp["tc"] or any((o[3] >> 24) & 255 for o in opt_rrs(resp)):
        return True
    negative = resp["rcode"] == 3 or (resp["rcode"] == 0 and not resp["an"] and not any(rr[1] == 2 for rr in resp["ns"]))
    qname = got[0]["qd"][0][0]
    return not negative or any(rr[1] == 6 and (qname == rr[0] or qname.endswith(b"." + rr[0]) or rr[0] == b"") for rr in resp["ns"])


def ecs_of(parsed):
    out = []
    for rr in opt_rrs(parsed):
        for code, data in tlv_options(rr[4]) or []:
            if code == 8:
                out.append(data)
    return out


def ecs_response_ok(ex):
    """RFC 7871 7.2.1/6: no ECS option in a response to a query without one; FAMILY, SOURCE PREFIX-LENGTH and ADDRESS of a
    response ECS option equal those of the query."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0:
        return True
    want, have = ecs_of(got[0]), ecs_of(got[1])
    if not want:
        return not have
    if not all(len(h) >= 4 and h[:3] == want[0][:3] and h[4:] == want[0][4:] for h in have):
        return False
    opt = want[0]
    well_formed = len(opt) >= 4 and opt[3] == 0 and opt[:2] in (b"\x00\x01", b"\x00\x02") and len(opt) - 4 == (opt[2] + 7) // 8 \
        and opt[2] <= (32 if opt[:2] == b"\x00\x01" else 128)
    return bool(have) or not well_formed or got[1]["rcode"] in (1, 2, 4, 5) or not ecs_shown(ex)   # RFC 7871 7.2.1: an ECS-aware server echoes the option in every response of a processed query (NXDOMAIN too)


def nsid_response_ok(ex):
    """RFC 5001 2.2: the NSID option appears in a response only if the query carried one."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0:
        return True
    def has_nsid(parsed):
        return any(code == 3 for rr in opt_rrs(parsed) for code, _ in tlv_options(rr[4]) or [])
    return has_nsid(got[0]) or not has_nsid(got[1])


def rrset_ttl_ok(ex):
    """RFC 2181 5.2: the RRs of one RRset in a message have the same TTL."""
    got = checked(ex)
    if got is None or got[1] is None:
        return True
    transfer = is_transfer(got)
    seen = {}
    for section in ("an", "ns", "ar"):
        for name, rtype, rclass, ttl, rdata, off in got[1][section]:
            if rtype == 41:
                continue
            # RFC 2181 5.2/5.5: the RRs of one RRset share one TTL; in a transfer the old and new SOA of an IXFR (different RDATA) are
            # different RRs, but a deliberately repeated RR (equal owner, type, class and RDATA: first and last SOA) keeps its TTL
            key = (name, rtype, rclass) + ((rdata_canon(exchange_messages(ex)[1], rtype, rdata, off),) if transfer else ())
            if seen.setdefault(key, ttl) != ttl:
                return False
    return True


def question_echoed_ok(ex):
    """RFC 1035 4.1.1, RFC 4343 4.3, RFC 7766 7: a response that carries a question carries the one of the query (QNAME with its
    case, QTYPE, QCLASS), byte for byte."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or len(got[0]["qd"]) != 1:
        return True
    return not got[1]["qd"] or got[1]["qd"][0][2] == got[0]["qd"][0][2]


def qdcount_ok(ex):
    """RFC 9619 4: QDCOUNT is at most 1 in every message with OPCODE 0."""
    got = checked(ex)
    if got is not None and got[1] is not None and tolerated("qdcount_two_refused") and got[1]["rcode"] == 5 and question_echoed(got[2:]):  # [PFB-DNS-T4] see README.md
        return True  # [PFB-DNS-T4] see README.md
    return got is None or got[1] is None or got[1]["opcode"] != 0 or len(got[1]["qd"]) <= 1


def rd_copied_ok(ex):
    """RFC 1035 4.1.1: RD is copied from the query into the response (of a processed query)."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or got[1]["rcode"] not in (0, 3):
        return True
    return (got[1]["flags"] >> 8) & 1 == (got[0]["flags"] >> 8) & 1


def padding_count(parsed):
    return sum(1 for rr in opt_rrs(parsed) for code, _ in tlv_options(rr[4]) or [] if code == 12)


def padding_shown(ex):
    """True once an earlier response of the session carried a Padding option (RFC 7830 4): the server then implements Padding."""
    for prev in earlier_exchanges(ex):
        _, resp = exchange_messages(prev)
        parsed = read_message(resp) if resp else None
        if parsed and padding_count(parsed):
            return True
    return False


def padding_response_ok(ex):
    """RFC 7830 4: "Responders MUST pad DNS responses when the respective DNS query included the Padding option, unless doing so would
    violate the maximum UDP payload size": the response to a query with exactly one Padding option is padded unless a minimal 4-octet
    option would exceed max(512, the requestor's payload size). It holds once padding support was shown (padding_shown); before, every
    reply is accepted. A request with two Padding options (RFC 7830 3, <ex_edns_padding_two>) is malformed and exempt."""
    got = checked(ex)
    if got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or padding_count(got[0]) != 1:
        return True
    limit = max([512] + [rr[2] for rr in opt_rrs(got[0])])
    if padding_count(got[1]) or len(got[3]) + 4 > limit or not padding_shown(ex):
        return True
    return False


def padding_once_ok(opt):
    """RFC 7830 3: at most one Padding option per OPT RR."""
    return sum(1 for code, _ in tlv_options(bytes(opt.children[-1])) or [] if code == 12) <= 1


def nsid_ignored_ok(ex):
    """RFC 5001 2.1: an NSID option with a payload in a query is ignored: an EDNS server answers it like any query."""
    if not edns_shown(ex):
        return True
    if silent(ex):
        return False
    got = checked(ex)
    return got is None or got[1] is None or got[1]["rcode"] != 1


def zone_untouched(ex):
    """No earlier exchange of the session was an UPDATE: the zones still hold the configured data."""
    for prev in earlier_exchanges(ex):
        req = exchange_messages(prev)[0]
        if req is not None and len(req) > 2 and (req[2] >> 3) & 15 == 5:
            return False
    return True


def case_lookup_ok(ex):
    """RFC 1035 3.1, RFC 4343 3: names are matched without regard to case: a name the zones contain is found whatever its case."""
    got = checked(ex)
    if not is_plain_query(ex) or got is None or got[0] is None or got[1] is None or got[0]["opcode"] != 0 or len(got[0]["qd"]) != 1:
        return True
    qname = got[0]["qd"][0][0]
    qtype, qclass = got[0]["qd"][0][1]
    if qclass != 1 or dotted(qname) in DNS_MISSING_NAMES or dotted(qname) not in [n.lower() for n in DNS_NAMES] \
            or not zone_untouched(ex):
        return True
    if qtype in (251, 252):
        return True
    if got[1]["rcode"] in (2, 5) or (got[1]["rcode"] == 3 and dotted(qname) not in DNS_DANGLING):
        return False       # a case-sensitive lookup finds no name or zone: NXDOMAIN, REFUSED (no zone) or SERVFAIL for a name the zones hold
    return qtype != 6 or dotted(qname) not in [z.lower() for z in DNS_ZONES] or got[1]["rcode"] != 0 \
        or any(rr[1] == 6 for rr in got[1]["an"])


def _embedded_name_at(rtype, rdata):
    """Offset inside the RDATA where the domain name of a NAPTR (REPLACEMENT after three character-strings), IPSECKEY (gateway of
    gateway type 3), TSIG (algorithm name), SRV (target), KX (exchanger) or DNAME RR begins; None where there is none."""
    if rtype == 35:
        i = 4
        for _ in range(3):
            if i >= len(rdata):
                return None
            i += 1 + rdata[i]
        return i if i < len(rdata) else None
    if rtype == 45:
        return 3 if len(rdata) > 3 and rdata[1] == 3 else None
    return {250: 0, 33: 6, 36: 2, 39: 0}.get(rtype) if len(rdata) > 0 else None


def rdata_names_ok(ex):
    """RFC 1035 3.1, RFC 2181 11: every domain name inside the RDATA of a received RR (after decompression) is a well-formed name of at
    most 255 octets."""
    pair = exchange_messages(ex)
    if pair[1] is None:
        return True
    parsed = read_message(pair[1])
    if parsed is None:
        return True
    for section in ("an", "ns", "ar"):
        for name, rtype, _, _, rdata, off in parsed[section]:
            spots = {2: (0,), 5: (0,), 12: (0,), 39: (0,), 7: (0,), 8: (0,), 9: (0,), 3: (0,), 4: (0,), 15: (2,), 33: (6,), 36: (2,),
                     6: (0, None), 14: (0, None)}.get(rtype)
            if rtype in (35, 45, 250):
                at = _embedded_name_at(rtype, rdata)
                if at is not None and read_name(pair[1], off + at)[0] is None:
                    return False         # RFC 1035 3.1, RFC 2181 11: the REPLACEMENT / gateway / algorithm name is at most 255 octets
                continue
            if not spots or len(rdata) < 1:
                continue
            at = off
            for spot in spots:
                if spot is not None:
                    at = off + spot
                nm, nxt = read_name(pair[1], at)
                if nm is None:
                    return False
                at = nxt
    return True


def uncompressed_rdata_ok(ex):
    """RFC 3597 4, RFC 2782, RFC 2230 3.1, RFC 3403 4.1, RFC 6672 2.5, RFC 4025 2.5, RFC 8945 4.2: the domain name inside the RDATA of
    every received RR of a type RFC 1035 does not define (SRV, NAPTR, KX, DNAME, IPSECKEY gateway, TSIG algorithm name) is a plain
    label sequence: no compression pointer."""
    pair = exchange_messages(ex)
    parsed = read_message(pair[1]) if pair[1] else None
    for section in (("an", "ns", "ar") if parsed else ()):
        for name, rtype, _, _, rdata, off in parsed[section]:
            if rtype not in (33, 35, 36, 39, 45, 250) or len(rdata) < 1:
                continue
            i = _embedded_name_at(rtype, rdata)
            if i is None:
                continue
            while i < len(rdata) and rdata[i] and rdata[i] < 0xC0:
                i += 1 + rdata[i]
            if i >= len(rdata) or rdata[i]:
                return False
    return True


ALIAS_TARGET_VIOLATIONS = ("<ex_update_ptr_alias>", "<ex_update_ns_alias>", "<ex_update_mx_alias>", "<ex_update_srv_target>", "<ex_update_cname_over_data>", "<ex_update_cname_two>")


def target_alias_ok(ex):
    """RFC 2181 10.3 (MX, NS), 10.2 (PTR), RFC 2782 (SRV, MUST NOT be an alias): the domain name in the RDATA of a PTR, NS, MX or SRV RR is no alias: no CNAME RR
    has that name as its owner (checked against the CNAME owners of this message and the configured aliases DNS_ALIAS_NAMES: the grammar
    adds aliases only at new random names, which no target it sends names). Skipped after the session sent an UPDATE that planted such a target itself."""
    pair = exchange_messages(ex)
    parsed = read_message(pair[1]) if pair[1] else None
    if parsed is None:
        return True
    uses = [(rtype, rdata, off) for section in ("an", "ns", "ar") for _, rtype, _, _, rdata, off in parsed[section]
            if rtype in (2, 12, 15, 33) and len(rdata) > 0]
    if not uses or any(exchange_kind(prev) in ALIAS_TARGET_VIOLATIONS for prev in earlier_exchanges(ex)):
        return True
    aliases = {n.lower().encode("latin-1") for n in DNS_ALIAS_NAMES}
    for section in ("an", "ns", "ar"):
        aliases.update(rr[0] for rr in parsed[section] if rr[1] == 5)
    for rtype, rdata, off in uses:
        if rtype == 15 and len(rdata) < 3:
            continue
        name, _ = read_name(pair[1], off + {2: 0, 12: 0, 15: 2, 33: 6}[rtype])
        if name is not None and name in aliases:
            return False
    return True


def additional_aaaa_ok(ex):
    """RFC 3596 3: additional section processing of NS, MX and SRV adds both A and AAAA records; checked for the hosts the test setup
    gives an AAAA record (DNS_V6_HOSTS) whenever the response carries their A record in the additional section."""
    got = checked(ex)
    if got is None or got[1] is None or got[1]["tc"] or not is_plain_query(ex):
        return True
    have = {(rr[0], rr[1]) for rr in got[1]["ar"]}
    return all((name, 28) in have for name, rtype in have if rtype == 1 and dotted(name) in DNS_V6_HOSTS)


def wire_name(dotted):
    """Uncompressed wire form of a dotted name (RFC 1035 3.1)."""
    out = b""
    for label in dotted.strip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode("latin-1")
    return out + b"\x00"


def mixed_case(text):
    """Random upper/lower case of the letters (RFC 4343 2: case-insensitive matching, case preserved)."""
    return "".join(c.upper() if random.random() < 0.3 else c for c in text)


def pick_label(labels):
    """Wire form of one label out of a list of plain labels."""
    label = random.choice(labels)
    return bytes([len(label)]) + label.encode("latin-1")


def pick_name(names):
    return wire_name(mixed_case(random.choice(names)))


# One `where` for the received-message checks that no tested server breaks: Fandango evaluates every `where` again for each message (about
# 0.7 ms each here, three times over for <exchange_probe> and <exchange_dep>). The checks that have findings (opt_answered_ok, opt_formerr_ok,
# rdata_preserved_ok, notify_ignored_ok, update_reaction_ok) keep a `where` of their own, so that a violation names the requirement.
EXCHANGE_CHECKS = (
    (response_id_ok, ''),
    (opcode_copied_ok, ''),
    (question_echoed_ok, ''),
    (udp_size_ok, ''),
    (single_opt_ok, ''),
    (no_opt_unrequested_ok, ''),
    (badvers_ok, ''),
    (negative_soa_ok, ''),
    (ecs_response_ok, ''),
    (nsid_response_ok, ''),
    (rrset_ttl_ok, ''),
    (names_wellformed_ok, ''),
    (large_rrset_tc_ok, ''),
    (aa_ok, ''),
    (cname_exclusive_ok, ''),
    (qdcount_ok, ''),
    (no_tsig_unrequested_ok, ''),
    (axfr_error_question_ok, ''),
    (dname_synthesis_ok, ''),
    (xname_rcode_ok, ''),
    (referral_glue_ok, ''),
    (rd_copied_ok, 'RFC 1035 4.1.1: RD is copied into the response'),
    (case_lookup_ok, 'RFC 4343 3: names match whatever their case'),
    (rdata_names_ok, 'RFC 1035 3.1, RFC 2181 11: names inside RDATA are at most 255 octets'),
    (uncompressed_rdata_ok, 'RFC 3597 4, RFC 4025 2.5'),
    (additional_aaaa_ok, 'RFC 3596 3'),
    (target_alias_ok, 'RFC 2181 10.3 (NS, MX), 10.2 (PTR), RFC 2782 (SRV): targets are no aliases (RFC 2230 3 has a KX EXCHANGER be a CNAME, A or AAAA owner: an alias is allowed)'),
    (resinfo_ok, ''),
    (tsig_last_ok, 'RFC 8945 5.3: TSIG is the last record of the additional section'),
    (resinfo_keys_ok, 'RFC 9606 5.1'),
)


def exchange_checks_ok(ex):
    """All the received-message checks of EXCHANGE_CHECKS on one exchange, in order; the first that fails ends it (its name goes to stderr)."""
    if exchange_messages(ex)[1] is None:
        return True      # no reply yet: every check below passes then
    for check, why in EXCHANGE_CHECKS:
        if not check(ex):
            print("check failed: %s (%s)" % (check.__name__, why), file=sys.stderr)
            return False
    return True


# ======================================================================================================================
# PRIMITIVES
# ======================================================================================================================
<u16> ::= <byte>{2}                                       # unsigned 16-bit integer, network byte order (RFC 1035 2.3.2)
<u32> ::= <byte>{4}                                       # unsigned 32-bit integer
# Fixed counts/lengths (the exchange, not the server, requires these specific values)
<cnt_0> ::= b'\x00\x00'   # PRIMITIVES
<cnt_1> ::= b'\x00\x01'   # PRIMITIVES
<cnt_2> ::= b'\x00\x02'   # PRIMITIVES
<cnt_3> ::= b'\x00\x03'   # PRIMITIVES
<cnt_4> ::= b'\x00\x04'   # PRIMITIVES
<cnt_7> ::= b'\x00\x07'   # PRIMITIVES
<cnt_8> ::= b'\x00\x08'   # PRIMITIVES
<cnt_10> ::= b'\x00\x0a'   # PRIMITIVES
<cnt_11> ::= b'\x00\x0b'   # PRIMITIVES
<cnt_12> ::= b'\x00\x0c'   # PRIMITIVES
<cnt_14> ::= b'\x00\x0e'   # PRIMITIVES
<cnt_20> ::= b'\x00\x14'   # PRIMITIVES
<cnt_24> ::= b'\x00\x18'   # PRIMITIVES
<cnt_93> ::= b'\x00\x5d'   # PRIMITIVES
<cnt_77> ::= b'\x00\x4d'   # PRIMITIVES
<cnt_62> ::= b'\x00\x3e'   # PRIMITIVES
<cnt_61> ::= b'\x00\x3d'   # PRIMITIVES
<cnt_58> ::= b'\x00\x3a'   # PRIMITIVES
<cnt_57> ::= b'\x00\x39'   # PRIMITIVES
<cnt_47> ::= b'\x00\x2f'   # PRIMITIVES
<cnt_33> ::= b'\x00\x21'   # PRIMITIVES
<cnt_45> ::= b'\x00\x2d'   # PRIMITIVES
<cnt_49> ::= b'\x00\x31'   # PRIMITIVES
<cnt_53> ::= b'\x00\x35'   # PRIMITIVES
<cnt_65> ::= b'\x00\x41'   # PRIMITIVES
<cnt_50> ::= b'\x00\x32'   # PRIMITIVES
<cnt_6> ::= b'\x00\x06'   # PRIMITIVES
<cnt_18> ::= b'\x00\x12'   # PRIMITIVES
<cnt_54> ::= b'\x00\x36'   # PRIMITIVES

# ======================================================================================================================
# DOMAIN NAMES -- RFC 1035 3.1 (label syntax), 4.1.4 (compression), RFC 2181 11 (any octet in a label)
# ======================================================================================================================
<label_len> ::= rb'[\x01-\x3f]'                           # RFC 1035 3.1: length octet 1..63 (two high bits 00)
<label> ::= <label_len> <byte>{u16(<label_len>)}          # RFC 1035 3.1 + RFC 2181 11: any octet value in a label
<root_label> ::= b'\x00'                                  # RFC 1035 3.1: the root label, a zero length octet
<ptr_hi> ::= rb'[\xc0-\xff]'                              # RFC 1035 4.1.4: two high bits 11 + 6 bits of the offset
<pointer> ::= <ptr_hi> <byte>                             # RFC 1035 4.1.4: compression pointer (14-bit offset)
<name_uncompressed> ::= <label>* <root_label>             # RFC 1035 3.1: sequence of labels ending in the root label
<name> ::= <label>* (<root_label> | <pointer>)            # RFC 1035 4.1.4: a name may end in a pointer


# ======================================================================================================================
# TYPES, CLASSES, TTL -- RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
# ======================================================================================================================
<type_a> ::= b'\x00\x01'                                  # RFC 1035 3.2.2: A host address
<type_ns> ::= b'\x00\x02'                                 # NS authoritative name server
<type_md> ::= b'\x00\x03'                                 # MD mail destination (obsolete)
<type_mf> ::= b'\x00\x04'                                 # MF mail forwarder (obsolete)
<type_cname> ::= b'\x00\x05'                              # CNAME canonical name
<type_soa> ::= b'\x00\x06'                                # SOA start of authority
<type_mb> ::= b'\x00\x07'                                 # MB mailbox (experimental)
<type_mg> ::= b'\x00\x08'                                 # MG mail group member (experimental)
<type_mr> ::= b'\x00\x09'                                 # MR mail rename (experimental)
<type_null> ::= b'\x00\x0a'                               # NULL (experimental)
<type_wks> ::= b'\x00\x0b'                                # WKS well known service
<type_ptr> ::= b'\x00\x0c'                                # PTR domain name pointer
<type_hinfo> ::= b'\x00\x0d'                              # HINFO host information
<type_minfo> ::= b'\x00\x0e'                              # MINFO mailbox information (experimental)
<type_mx> ::= b'\x00\x0f'                                 # MX mail exchange
<type_txt> ::= b'\x00\x10'                                # TXT text strings
<type_aaaa> ::= b'\x00\x1c'                               # RFC 3596 2.1: AAAA
<type_srv> ::= b'\x00\x21'                                # RFC 2782: SRV
<type_naptr> ::= b'\x00\x23'                              # RFC 3403 4: NAPTR
<type_kx> ::= b'\x00\x24'                                 # RFC 2230 2: KX
<type_cert> ::= b'\x00\x25'                               # RFC 4398 2: CERT
<type_dname> ::= b'\x00\x27'                              # RFC 6672 2.1: DNAME
<type_opt> ::= b'\x00\x29'                                # RFC 6891 6.1.2: OPT pseudo-RR
<type_sshfp> ::= b'\x00\x2c'                              # RFC 4255 3.1: SSHFP
<type_ipseckey> ::= b'\x00\x2d'                           # RFC 4025 2.1: IPSECKEY
<type_dhcid> ::= b'\x00\x31'                              # RFC 4701 3: DHCID
<type_csync> ::= b'\x00\x3e'                              # RFC 7477 2.1: CSYNC
<type_zonemd> ::= b'\x00\x3f'                             # RFC 8976 2: ZONEMD
<type_eui48> ::= b'\x00\x6c'                              # RFC 7043 3: EUI48
<type_eui64> ::= b'\x00\x6d'                              # RFC 7043 4: EUI64
<type_ixfr> ::= b'\x00\xfb'                               # RFC 1995 2: IXFR (QTYPE only)
<type_axfr> ::= b'\x00\xfc'                               # RFC 1035 3.2.3: AXFR (QTYPE only)
<type_mailb> ::= b'\x00\xfd'                              # MAILB (QTYPE only)
<type_maila> ::= b'\x00\xfe'                              # MAILA (QTYPE only)
<type_any> ::= b'\x00\xff'                                # * (QTYPE only)
<type_uri> ::= b'\x01\x00'                                # RFC 7553 4: URI
<type_caa> ::= b'\x01\x01'                                # RFC 8659 4.1: CAA
<type_resinfo> ::= b'\x01\x05'                            # RFC 9606 3: RESINFO
# QTYPE unknown to this grammar (RFC 3597 3: unknown types are valid)
<qtype_unknown> ::= b'\x00' <qtype_lo_unknown> | b'\x01' <qtype_hi1_unknown> | <type_hi_other> <byte>   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<qtype_lo_unknown> ::= rb'[\x00\x11-\x1b\x1d-\x20\x22\x26\x28\x2a-\x2b\x2e-\x30\x32-\x3d\x40-\x6b\x6e-\xf9]'   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<qtype_hi1_unknown> ::= rb'[\x02-\x04\x06-\xff]'   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<type_hi_other> ::= rb'[\x02-\xff]'   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
# RR type of a received RR that this grammar parses opaquely (RFC 3597 5; all types it has no typed RDATA rule for)
<type_other> ::= b'\x00' <type_other_lo> | <type_other_hi> <byte>   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<type_other_lo> ::= rb'[\x00\x0a-\x0b\x11-\x1b\x1d-\x20\x22\x25-\x26\x28\x2a-\x6b\x6e-\xff]'   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<type_other_hi> ::= rb'[\x01-\xff]'   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<qtype> ::= <type_a> | <type_ns> | <type_md> | <type_mf> | <type_cname> | <type_soa> | <type_mb> | <type_mg> | <type_mr> | <type_null> | <type_wks> | <type_ptr> | <type_hinfo> | <type_minfo> | <type_mx> | <type_txt> | <type_aaaa> | <type_srv> | <type_naptr> | <type_kx> | <type_cert> | <type_dname> | <type_sshfp> | <type_ipseckey> | <type_dhcid> | <type_csync> | <type_zonemd> | <type_eui48> | <type_eui64> | <type_ixfr> | <type_axfr> | <type_mailb> | <type_maila> | <type_any> | <type_uri> | <type_caa> | <type_resinfo> | <qtype_unknown>   # RFC 1035 3.2.3: received QTYPEs
<qtype_nosoa> ::= <type_a> | <type_ns> | <type_md> | <type_mf> | <type_cname> | <type_mb> | <type_mg> | <type_mr> | <type_null> | <type_wks> | <type_ptr> | <type_hinfo> | <type_minfo> | <type_mx> | <type_txt> | <type_aaaa> | <type_srv> | <type_naptr> | <type_kx> | <type_cert> | <type_dname> | <type_sshfp> | <type_ipseckey> | <type_dhcid> | <type_csync> | <type_zonemd> | <type_eui48> | <type_eui64> | <type_ixfr> | <type_axfr> | <type_mailb> | <type_maila> | <type_any> | <type_uri> | <type_caa> | <qtype_unknown>   # the QTYPEs of the general queries except SOA (RFC 1035 3.2.2): a plain query with RD=0 and QTYPE SOA has a rule of its own, <req_query>
<qtype_query> ::= <qtype_nosoa> | <type_soa>   # QTYPEs of the general queries (RESINFO is queried by its own exchange: RFC 9606 5: RD=0)

<class_in> ::= b'\x00\x01'                                # RFC 1035 3.2.4: IN
<class_cs> ::= b'\x00\x02'                                # CS
<class_ch> ::= b'\x00\x03'                                # CH
<class_hs> ::= b'\x00\x04'                                # HS
<class_none> ::= b'\x00\xfe'                              # RFC 2136 2.4: NONE
<class_any> ::= b'\x00\xff'                               # RFC 1035 3.2.5: * (ANY)
<class_unknown> ::= b'\x00' rb'[\x00\x05-\xfd]' | rb'[\x01-\xff]' <byte>   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<rr_class> ::= <class_in> | <class_cs> | <class_ch> | <class_hs> | <class_none> | <class_any> | <class_unknown>   # RFC 1035 3.2.2-3.2.4, RFC 2181 8, and the RFCs that define the types
<qclass> ::= <rr_class>                                   # RFC 1035 3.2.5: QCLASS = CLASS values + *
<ttl> ::= rb'[\x00-\x7f]' <byte>{3}                       # RFC 2181 8: TTL 0..2^31-1, most significant bit zero

# ======================================================================================================================
# RESOURCE RECORDS -- RFC 1035 4.1.3 and 3.3, one rule per type
# ======================================================================================================================
<rdlen> ::= <u16>                                         # RFC 1035 4.1.3: RDLENGTH
<cstr_len> ::= <byte>   # RFC 1035 4.1.3 and 3.3, one rule per type
<cstr> ::= <cstr_len> <byte>{u16(<cstr_len>)}             # RFC 1035 3.3: <character-string> (length octet + text)
<rdata_a> ::= <byte>{4}                                   # RFC 1035 3.4.1: 32-bit Internet address
<rdata_name> ::= <name>                                   # RFC 1035 3.3.1/3.3.11/3.3.12 (+MD/MF/MB/MG/MR): a domain name; RFC 3597 4: well-known types may be compressed
<rdata_soa> ::= <name> <name> <u32>{5}                    # RFC 1035 3.3.13: MNAME RNAME SERIAL REFRESH RETRY EXPIRE MINIMUM
<rdata_hinfo> ::= <cstr> <cstr>                           # RFC 1035 3.3.2: CPU OS
<rdata_minfo> ::= <name> <name>                           # RFC 1035 3.3.7: RMAILBX EMAILBX
<rdata_mx> ::= <u16> <name>                               # RFC 1035 3.3.9: PREFERENCE EXCHANGE
<rdata_txt> ::= <byte>{u16(<rdlen>)}                      # RFC 1035 3.3.14: one or more <character-string>s (bounded by RDLENGTH; structure checked by a where below)
<rdata_aaaa> ::= <byte>{16}                               # RFC 3596 2.2: 128-bit IPv6 address
<rdata_srv> ::= <u16> <u16> <u16> <name_uncompressed>     # RFC 2782, RFC 3597 4: Priority Weight Port Target; the Target is not compressed (a server that compresses it breaks the MUST NOT)
<rdata_naptr> ::= <u16> <u16> <cstr> <cstr> <cstr> <name_uncompressed>   # RFC 3403 4.1: ORDER PREFERENCE FLAGS SERVICES REGEXP REPLACEMENT (not compressed)
<rdata_kx> ::= <u16> <name_uncompressed>                  # RFC 2230 3.1: PREFERENCE EXCHANGER (not compressed)
<rdata_dname> ::= <name_uncompressed>                     # RFC 6672 2.1: TARGET (not compressed)
<rdata_eui48> ::= <byte>{6}                               # RFC 7043 3.1: 48-bit address
<rdata_eui64> ::= <byte>{8}                               # RFC 7043 4.1: 64-bit address
<rdata_opaque> ::= <byte>{u16(<rdlen>)}                   # RFC 3597 5: RDATA of other types, opaque

<rr_a> ::= <name> <type_a> <rr_class> <ttl> <rdlen> <rdata_a>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_ns> ::= <name> <type_ns> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_md> ::= <name> <type_md> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_mf> ::= <name> <type_mf> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_cname> ::= <name> <type_cname> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_soa> ::= <name> <type_soa> <rr_class> <ttl> <rdlen> <rdata_soa>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_mb> ::= <name> <type_mb> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_mg> ::= <name> <type_mg> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_mr> ::= <name> <type_mr> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_ptr> ::= <name> <type_ptr> <rr_class> <ttl> <rdlen> <rdata_name>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_hinfo> ::= <name> <type_hinfo> <rr_class> <ttl> <rdlen> <rdata_hinfo>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_minfo> ::= <name> <type_minfo> <rr_class> <ttl> <rdlen> <rdata_minfo>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_mx> ::= <name> <type_mx> <rr_class> <ttl> <rdlen> <rdata_mx>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_txt> ::= <name> <type_txt> <rr_class> <ttl> <rdlen> <rdata_txt>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_aaaa> ::= <name> <type_aaaa> <rr_class> <ttl> <rdlen> <rdata_aaaa>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_srv> ::= <name> <type_srv> <rr_class> <ttl> <rdlen> <rdata_srv>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_naptr> ::= <name> <type_naptr> <rr_class> <ttl> <rdlen> <rdata_naptr>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_kx> ::= <name> <type_kx> <rr_class> <ttl> <rdlen> <rdata_kx>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_dname> ::= <name> <type_dname> <rr_class> <ttl> <rdlen> <rdata_dname>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_eui48> ::= <name> <type_eui48> <rr_class> <ttl> <rdlen> <rdata_eui48>   # RFC 1035 4.1.3 and 3.3, one rule per type
<rr_eui64> ::= <name> <type_eui64> <rr_class> <ttl> <rdlen> <rdata_eui64>   # RFC 1035 4.1.3 and 3.3, one rule per type
<type_empty> ::= <type_a> | <type_ns> | <type_md> | <type_mf> | <type_cname> | <type_soa> | <type_mb> | <type_mg> | <type_mr> | <type_ptr> | <type_hinfo> | <type_minfo> | <type_mx> | <type_txt> | <type_aaaa> | <type_srv> | <type_naptr> | <type_kx> | <type_dname> | <type_eui48> | <type_eui64>   # RFC 2136 2.4-2.5: types of the RRs an UPDATE response may copy back with an empty RDATA
<class_anynone> ::= <class_any> | <class_none>   # RFC 2136 2.4.1, 2.4.3, 2.5.2: ANY and NONE RRs have RDLENGTH 0
<rr_empty> ::= <name> <type_empty> <class_anynone> <ttl> <cnt_0>   # RFC 2136 3.8: the sections of the request copied into the response, RDATA empty (RDLENGTH 0)
<rr_other> ::= <name> <type_other> <rr_class> <ttl> <rdlen> <rdata_opaque>    # RFC 3597: everything else
<rr> ::= <rr_a> | <rr_ns> | <rr_md> | <rr_mf> | <rr_cname> | <rr_soa> | <rr_mb> | <rr_mg> | <rr_mr> | <rr_ptr> | <rr_hinfo> | <rr_minfo> | <rr_mx> | <rr_txt> | <rr_aaaa> | <rr_srv> | <rr_naptr> | <rr_kx> | <rr_dname> | <rr_eui48> | <rr_eui64> | <rr_empty> | <rr_other>   # RFC 1035 4.1.3 and 3.3, one rule per type

# RFC 1035 4.1.3: RDLENGTH is the length of RDATA
where forall <r> in <rr_txt>: strings_ok(<r>)   # RFC 1035 4.1.3 and 3.3, one rule per type
where forall <r> in <rr>: rdlen_ok(<r>)   # RFC 1035 4.1.3 and 3.3, one rule per type

# ======================================================================================================================
# EDNS(0) -- RFC 6891
# ======================================================================================================================
<udp_size> ::= <u16>                                      # RFC 6891 6.1.2/6.2.3: CLASS field = requestor's/responder's UDP payload size
<ext_rcode> ::= <byte>                                    # RFC 6891 6.1.3: upper 8 bits of the extended RCODE
<edns_version> ::= <byte>                                 # RFC 6891 6.1.3: VERSION
<opt_flags_do0> ::= b'\x00\x00'                           # RFC 6891 6.1.4: DO=0; the other 15 flag bits MUST be zero when sent
<opt_flags_do1> ::= b'\x80\x00'                           # RFC 6891 6.1.4: DO=1
<opt_flags> ::= <opt_flags_do0> | <opt_flags_do1>   # RFC 6891
<opt_flags_recv> ::= <byte>{2}                              # RFC 6891 6.1.4: DO and 15 Z bits; receivers ignore Z, so every value is accepted
<opt_ttl> ::= <ext_rcode> <edns_version> <opt_flags_recv>      # RFC 6891 6.1.3: extended RCODE, VERSION, flags
<code_nsid> ::= b'\x00\x03'                               # RFC 5001 2.3: NSID
<code_ecs> ::= b'\x00\x08'                                # RFC 7871 6: edns-client-subnet
<code_padding> ::= b'\x00\x0c'                            # RFC 7830 3: Padding
<code_ede> ::= b'\x00\x0f'                                # RFC 8914 2: Extended DNS Error
<code_unknown> ::= b'\xfd' rb'[\xe9-\xff]' | b'\xfe' <byte> | b'\xff' rb'[\x00-\xfe]'   # RFC 6891 6.1.2: other codes
<opt_rdata> ::= <byte>{u16(<rdlen>)}                    # RFC 6891 6.1.2: {attribute,value} pairs, bounded by RDLENGTH; the TLV structure is checked by a where below
<rr_opt> ::= <root_label> <type_opt> <udp_size> <opt_ttl> <rdlen> <opt_rdata>     # RFC 6891 6.1.2: NAME is the root
where forall <o> in <rr_opt>: rdlen_ok_plain(<o>) and opt_tlv_ok(<o>)   # RFC 6891
where forall <o> in <rr_opt>: padding_once_ok(<o>)   # RFC 7830 3: at most one Padding option per OPT RR

# ======================================================================================================================
# HEADER -- RFC 1035 4.1.1
# ======================================================================================================================
<h_id> ::= <u16>                                          # ID: chosen by the requester, copied to the response
# The flag byte pairs are byte-aligned terminals (Fandango's session profiler cannot handle single-bit terminals).
# First flag byte = QR OPCODE(4) AA TC RD; AA, TC and RD are free (one bit each) inside every OPCODE class.
# TODO: RFC 1035 4.1.1 / 3.2: AA and TC are response fields ("valid in responses"); queries are sent with AA=0 and TC=0 only.
# The forms with TC=1 (and AA=1) are left out in <f1_query_op0>, <f1_query_op1>, <f1_query_op2>: PowerDNS drops every query with TC=1 without
# any reply (nothing the spec defines as a reply), which ends the session at once.
<f1_query_op0> ::= <f1_query_rd0> | <f1_query_rd1>   # QR=0, OPCODE 0 QUERY, AA=0, TC=0, RD free (RFC 1035 4.1.1)
<f1_query_rd0> ::= b'\x00'                                  # QR=0, OPCODE 0, AA=0, TC=0, RD=0 (RFC 1035 4.1.1)
<f1_query_rd1> ::= b'\x01'                                  # QR=0, OPCODE 0, AA=0, TC=0, RD=1
<f1_query_op1> ::= rb'[\x08\x09]'                          # QR=0, OPCODE 1 IQUERY
<f1_query_op2> ::= rb'[\x10\x11]'                          # QR=0, OPCODE 2 STATUS
<f1_query_op3> ::= rb'[\x18\x19]'                          # QR=0, OPCODE 3 (reserved)
<f1_query_op4> ::= b'\x24'                                  # RFC 1996 3.2: QR=0, OPCODE 4 NOTIFY, AA=1, TC=0, RD=0
<f1_query_op5> ::= b'\x28'                                  # RFC 2136 2.2: QR=0, OPCODE 5 UPDATE (other flags zero)
<f1_query_opx> ::= rb'[\x30\x38\x40\x48\x50\x58\x60\x68\x70\x78]'   # QR=0, OPCODE 6-15 (reserved), AA=TC=RD=0
<f1_resp_op0> ::= rb'[\x80-\x87]'                          # QR=1, OPCODE 0
<f1_resp_op1> ::= rb'[\x88-\x8f]'                          # QR=1, OPCODE 1
<f1_resp_op2> ::= rb'[\x90-\x97]'                          # QR=1, OPCODE 2
<f1_resp_op3> ::= rb'[\x98-\x9f]'                          # QR=1, OPCODE 3
<f1_resp_op4> ::= rb'[\xa0-\xa7]'                          # QR=1, OPCODE 4
<f1_resp_op5> ::= rb'[\xa8-\xaf]'                          # QR=1, OPCODE 5
<f1_resp_opx> ::= rb'[\xb0-\xff]'                          # QR=1, OPCODE 6-15
# Second flag byte = RA Z AD CD RCODE(4). Z is always zero (RFC 1035 4.1.1); RA, AD, CD are free in responses.
<f2_request> ::= b'\x00'                                    # RA=0 Z=0 AD=0 CD=0 RCODE=0 in requests (RFC 1035 4.1.1: RA/RCODE are response fields)
<f2_request_z> ::= b'\x40'                                  # Z=1: breaks RFC 1035 4.1.1 "Z must be zero in all queries"
<rc_noerror> ::= rb'[\x00\x10\x20\x30\x80\x90\xa0\xb0]'   # RCODE 0 No error condition
<rc_formerr> ::= rb'[\x01\x11\x21\x31\x81\x91\xa1\xb1]'   # RCODE 1 Format error
<rc_servfail> ::= rb'[\x02\x12\x22\x32\x82\x92\xa2\xb2]'  # RCODE 2 Server failure
<rc_nxdomain> ::= rb'[\x03\x13\x23\x33\x83\x93\xa3\xb3]'  # RCODE 3 Name error
<rc_notimp> ::= rb'[\x04\x14\x24\x34\x84\x94\xa4\xb4]'    # RCODE 4 Not implemented
<rc_refused> ::= rb'[\x05\x15\x25\x35\x85\x95\xa5\xb5]'   # RCODE 5 Refused
<rc_yxdomain> ::= rb'[\x06\x16\x26\x36\x86\x96\xa6\xb6]'  # RFC 2136 1.3: RCODE 6 YXDOMAIN
<rc_yxrrset> ::= rb'[\x07\x17\x27\x37\x87\x97\xa7\xb7]'   # RCODE 7 YXRRSET
<rc_nxrrset> ::= rb'[\x08\x18\x28\x38\x88\x98\xa8\xb8]'   # RCODE 8 NXRRSET
<rc_notauth> ::= rb'[\x09\x19\x29\x39\x89\x99\xa9\xb9]'   # RCODE 9 NOTAUTH
<rc_notzone> ::= rb'[\x0a\x1a\x2a\x3a\x8a\x9a\xaa\xba]'   # RCODE 10 NOTZONE
<rc_other> ::= rb'[\x0b-\x0f\x1b-\x1f\x2b-\x2f\x3b-\x3f\x8b-\x8f\x9b-\x9f\xab-\xaf\xbb-\xbf]'   # RCODE 11-15
<rcode_error> ::= <rc_formerr> | <rc_servfail> | <rc_nxdomain> | <rc_notimp> | <rc_refused> | <rc_yxdomain> | <rc_yxrrset> | <rc_nxrrset> | <rc_notauth> | <rc_notzone> | <rc_other>   # RFC 1035 4.1.1: every RCODE but NOERROR
<rcode> ::= <rc_noerror> | <rc_formerr> | <rc_servfail> | <rc_nxdomain> | <rc_notimp> | <rc_refused> | <rc_yxdomain> | <rc_yxrrset> | <rc_nxrrset> | <rc_notauth> | <rc_notzone> | <rc_other> | <rc_z_copied>   # RFC 1035 4.1.1  # [PFB-DNS-T1] see README.md
<rc_z_copied> ::= rb'[\x40-\x7f\xc0-\xff]'  # [PFB-DNS-T1] see README.md
where forall <x> in <rc_z_copied>: tolerated("z_copied") and z_set_in_request(<x>)  # [PFB-DNS-T1] see README.md
<flags_query> ::= <f1_query_op0> <f2_request>   # RFC 1035 4.1.1
<flags_resp_query> ::= <f1_resp_op0> <rcode>   # RFC 1035 4.1.1
<qdcount> ::= <u16>                                       # QDCOUNT: number of entries in the question section
<ancount> ::= <u16>   # RFC 1035 4.1.1
<nscount> ::= <u16>   # RFC 1035 4.1.1
<arcount> ::= <u16>   # RFC 1035 4.1.1
<question> ::= <name> <qtype> <qclass>                    # RFC 1035 4.1.2: QNAME QTYPE QCLASS
<rr_add> ::= <rr_opt> | <rr>                              # RFC 6891 6.1.1: the OPT RR lives in the additional section
<resp_body> ::= <qdcount> <ancount> <nscount> <arcount> <question>{u16(<qdcount>)} <rr>{u16(<ancount>)} <rr>{u16(<nscount>)} <rr_add>{u16(<arcount>)}   # RFC 1035 4.1.1: the counts drive the sections
<resp_query> ::= <h_id> <flags_resp_query> <resp_body>   # RFC 1035 4.1.1

# ======================================================================================================================
# REQUESTS -- RFC 1035 4.1
# ======================================================================================================================
<qd_one> ::= <cnt_1>   # RFC 1035 4.1
<qname_target> ::= <label>+ <root_label> := pick_name(DNS_NAMES)             # a name the servers' zones contain (target resource)
<qname_foreign> ::= <label>+ <root_label> := pick_name(DNS_FOREIGN_NAMES)    # a name outside every served zone (target resource)
<qname_zone> ::= <label>+ <root_label> := pick_name(DNS_ZONES)               # a served zone apex (target resource)
<qname_zone_update> ::= <label>+ <root_label> := pick_name(DNS_UPDATE_ZONES)               # the apex of a zone the UPDATE requests with the names of DNS_UPDATE_NAMES address (target resource)
<qname_random> ::= <label>{1,3} <root_label>                                 # RFC 1035 3.1: any label sequence
<qname_root> ::= <root_label>                                                # the root name
<rev_octet> ::= b'\x01' <dec> | b'\x02' <dec> <dec> | b'\x03' <dec> <dec> <dec>   # RFC 1035 4.1
<dec> ::= rb'[0-9]'   # RFC 1035 4.1
<rev_nibble> ::= b'\x01' rb'[0-9a-f]'   # RFC 1035 4.1
<in_addr_arpa> ::= b'\x07in-addr\x04arpa\x00' | b'\x07IN-ADDR\x04ARPA\x00'   # RFC 1035 3.5: the IN-ADDR.ARPA domain, any case (RFC 4343)
<qname_reverse_v4> ::= <rev_octet>{1,4} <in_addr_arpa>               # RFC 1035 3.5: up to four octet labels below IN-ADDR.ARPA (network nodes and hosts)
<qname_reverse_v6> ::= <rev_nibble>{32} b'\x03ip6\x04arpa\x00'                 # RFC 3596 2.5: IP6.ARPA reverse mapping names
<qname_dangling> ::= <label>+ <root_label> := pick_name(DNS_DANGLING)   # a CNAME whose target does not exist (RFC 6604 3; target resource)
<qname> ::= <qname_target> | <qname_dangling> | <qname_foreign> | <qname_zone> | <qname_random> | <qname_root> | <qname_reverse_v4> | <qname_reverse_v6>   # RFC 1035 4.1
<question_s> ::= <qname> <qtype_query> <qclass>   # RFC 1035 4.1
<qname_target_noprobe> ::= <label>+ <root_label> := pick_name(DNS_NAMES_NOPROBE)    # a name the servers' zones contain, except the apexes the SOA probe asks for (target resource)
<qname_zone_noprobe> ::= <label>+ <root_label> := pick_name(DNS_ZONES_NOPROBE)       # a served zone apex that the SOA probe does not ask for (target resource)
<byte_hi> ::= rb'[\x80-\xff]'                                   # RFC 2181 11: an octet above 7F (no letter, digit or hyphen of a configured zone name)
<label_hi> ::= b'\x01' <byte_hi> | b'\x02' <byte_hi> <byte> | b'\x03' <byte_hi> <byte> <byte>   # RFC 1035 3.1: a label of 1 to 3 octets whose first octet is above 7F
<qname_random_noprobe> ::= <label_hi>{1,3} <root_label>             # RFC 1035 3.1: a random label sequence that is the apex of no zone (a label starting with an octet above 7F is no label of a configured zone name)
# TODO: RFC 1035 3.1 / <qname_random_noprobe>: the random names of the RD=0 SOA query keep to labels of 1 to 3 octets that start above 7F. The shared rule <qname_random> (any
# label sequence) is not used there because it derives the QNAME of <req_soa_probe> (\x07example\x03com\x00). A where on the shared rule costs 25 to 40 ms of the request delay (measured: medians 371/356/352 ms without it, 396/394/407 ms with it), so the rule is narrowed by its structure instead. RD=1 queries and RD=0 queries of other types keep <qname_random>.
<qname_noprobe> ::= <qname_target_noprobe> | <qname_dangling> | <qname_foreign> | <qname_zone_noprobe> | <qname_random_noprobe> | <qname_root> | <qname_reverse_v4> | <qname_reverse_v6>   # RFC 1035 4.1: <qname> without the apexes of the probe
# A plain query splits by RD and QTYPE so that no alternative derives the bytes of <req_soa_probe> (RD=0, QTYPE SOA, the apex of an UPDATE zone, IN):
# RD=1 takes every QTYPE, RD=0 every QTYPE but SOA, and RD=0 with SOA every name but those apexes. The probe is the only request with those bytes,
# so an error reply to the probe parses only as the error alternative of <ex_soa_probe> (the same split holds for <req_query_follow>).
<req_query> ::= <h_id> <f1_query_rd1> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <question_s> | <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname> <qtype_nosoa> <qclass> | <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_noprobe> <type_soa> <qclass>   # RFC 1035 4.1
<ex_query> ::= <Client:req_query> <Server:resp_query>   # RFC 1035 4.1
<qname_zone_dep> ::= <label>+ <root_label>   # the apex of the zone of the probe before this SOA update (a `where` equality below): the update names the zone whose serial the probe showed
where forall <q> in <qname_zone_dep>: <q> == dep_zone(<q>)   # RFC 2136 4.2: probe and SOA update address the same zone
<req_soa_probe> ::= <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_zone_update> <type_soa> <class_in>   # RFC 1035 4.1: the SOA of the zone the next SOA update addresses (its serial)
# The probe has two reply classes that select the next state (RFC 2136 4.2): a reply that shows the zone's serial (NOERROR, not truncated, a
# non-empty answer section: <resp_probe_ok>) is followed by the SOA update that builds on it (<exchange_dep>); every other reply (SERVFAIL,
# REFUSED, NXDOMAIN, TC=1, an empty answer ...: <resp_probe_err>) is accepted and goes back to <idle> without an update.
# Both classes are alternatives of ONE exchange, because Fandango's driver forecasts the reply from the request nonterminal it sent (the node
# <req_soa_probe> of the session tree): a reply that is not forecast there (a REFUSED probe, parsed by an <ex_query> alternative that reads the
# same request bytes) ends the session with `syntax <resp_probe_ok>` (measured in turn 7: the server's REFUSED, a conforming reply, became a violation).
<f1_resp_op0_whole> ::= rb'[\x80\x81\x84\x85]'   # QR=1, OPCODE 0, TC=0 (RFC 1035 4.1.1)
<ancount_some> ::= b'\x00' rb'[\x01-\xff]' | rb'[\x01-\xff]' <byte>   # ANCOUNT of at least one answer RR
<resp_body_answered> ::= <qdcount> <ancount_some> <nscount> <arcount> <question>{u16(<qdcount>)} <rr>{u16(<ancount_some>)} <rr>{u16(<nscount>)} <rr_add>{u16(<arcount>)}   # RFC 1035 4.1.1
<resp_probe_ok> ::= <h_id> <f1_resp_op0_whole> <rc_noerror> <resp_body_answered>   # RFC 1034 4.3.2: the answer of a SOA query for a zone apex
<f1_resp_op0_part> ::= rb'[\x82\x83\x86\x87]'   # QR=1, OPCODE 0, TC=1 (RFC 1035 4.1.1)
<ancount_none> ::= b'\x00\x00'   # ANCOUNT 0
<resp_body_unanswered> ::= <qdcount> <ancount_none> <nscount> <arcount> <question>{u16(<qdcount>)} <rr>{u16(<ancount_none>)} <rr>{u16(<nscount>)} <rr_add>{u16(<arcount>)}   # RFC 1035 4.1.1
<resp_probe_err> ::= <h_id> <f1_resp_op0_whole> <rcode_error> <resp_body> | <h_id> <f1_resp_op0_part> <rcode> <resp_body> | <h_id> <f1_resp_op0_whole> <rc_noerror> <resp_body_unanswered>   # RFC 1035 4.1.1: every reply of the probe that <resp_probe_ok> does not take (an error, TC=1, NOERROR without answers): no SOA update followss
<ex_soa_probe> ::= <Client:req_soa_probe> <Server:resp_probe_ok> <exchange_dep> | <Client:req_soa_probe> <Server:resp_probe_err>   # RFC 1035 4.1, RFC 2136 4.2: the reply that shows the serial is followed by the SOA update that depends on it; any other reply is not
# A query for a name an earlier reply of the session names: the name is repeated from that reply
<qname_follow> ::= <name_uncompressed>   # RFC 1035 4.1
<req_query_follow> ::= <h_id> <f1_query_rd1> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_follow> <qtype_query> <qclass> | <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_follow> <qtype_nosoa> <qclass> | <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_follow> <type_soa> <qclass>   # RFC 1035 4.1: split by RD and QTYPE like <req_query>; follow_name never returns an apex of the probe for RD=0 and SOA
where forall <q> in <req_query_follow>: <q>.<qname_follow> == follow_name(<q>)   # RFC 1035 4.1
<ex_query_follow> ::= <Client:req_query_follow> <Server:resp_query>   # RFC 1035 4.1
<qname_resinfo> ::= <label>+ <root_label> := pick_name(DNS_RESINFO_NAMES)                        # where resolvers publish their information (target resource)
<req_query_resinfo> ::= <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_resinfo> <type_resinfo> <class_in>   # RFC 9606 5: RD=0
<ex_query_resinfo> ::= <Client:req_query_resinfo> <Server:resp_query>   # RFC 1035 4.1

# ======================================================================================================================
# REQUEST NAMES FOR UPDATE / NOTIFY / IXFR (zone section at offset 12 enables compression pointers to it)
# ======================================================================================================================
<ttl_zero> ::= b'\x00\x00\x00\x00'                        # TTL 0 (RFC 2136 2.4/2.5: prerequisites and some updates)
<pointer_zone> ::= b'\xc0\x0c'                            # RFC 1035 4.1.4: pointer to offset 12 = the name of the zone section entry
<upd_name_target> ::= <label>+ <root_label> := pick_name(DNS_UPDATE_NAMES)          # an existing owner name of the zones the update requests address (target resource)
<upd_name_new> ::= <label>{1,2} <pointer_zone>                               # a (new) name below the zone, compressed against the zone name
<upd_name_foreign> ::= <label>+ <root_label> := pick_name(DNS_FOREIGN_NAMES) # a name outside the zone (NOTZONE target)
<upd_name_zone> ::= <pointer_zone>                                           # the zone apex
<upd_name> ::= <upd_name_target> | <upd_name_new> | <upd_name_zone>   # REQUEST NAMES FOR UPDATE / NOTIFY / IXFR (zone section at offset 12 enables compression pointers to it)
<zone_entry_dep> ::= <qname_zone_dep> <type_soa> <class_in>        # RFC 2136 2.3: ZNAME (the zone of the probe before it), ZTYPE=SOA, ZCLASS: the zone entry of the SOA updates that depend on the zone serial (<exchange_probe> with the <exchange_dep> inside it)
<zone_entry> ::= <qname_zone_update> <type_soa> <class_in>        # RFC 2136 2.3: ZNAME, ZTYPE=SOA, ZCLASS (message offset 12)

# ======================================================================================================================
# RESPONSES BY OPCODE -- RFC 1035 4.1.1 (the opcode is copied into the response)
# ======================================================================================================================
<flags_resp_iquery> ::= <f1_resp_op1> <rcode>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<flags_resp_status> ::= <f1_resp_op2> <rcode>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<flags_resp_op3> ::= <f1_resp_op3> <rcode>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<flags_resp_opx> ::= <f1_resp_opx> <rcode>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<flags_resp_notify> ::= <f1_resp_op4> <rcode>             # RFC 1996 4.7: NOTIFY response
<flags_resp_update> ::= <f1_resp_op5> <rcode>             # RFC 2136 3.8: UPDATE response
<resp_iquery> ::= <h_id> <flags_resp_iquery> <resp_body>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<resp_status> ::= <h_id> <flags_resp_status> <resp_body>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<resp_op3> ::= <h_id> <flags_resp_op3> <resp_body>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<resp_opx> ::= <h_id> <flags_resp_opx> <resp_body>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<resp_notify> ::= <h_id> <flags_resp_notify> <resp_body>   # RFC 1035 4.1.1 (the opcode is copied into the response)
<resp_update> ::= <h_id> <flags_resp_update> <resp_body>   # RFC 1035 4.1.1 (the opcode is copied into the response)

# ======================================================================================================================
# EDNS(0) REQUESTS -- RFC 6891, RFC 5001, RFC 7830, RFC 7871
# ======================================================================================================================
<ext_rcode_0> ::= b'\x00'                                 # RFC 6891 6.1.3: requests carry extended RCODE 0
<edns_version_0> ::= b'\x00'                              # RFC 6891 6.1.3: VERSION 0 is the version this spec defines
<edns_version_bad> ::= rb'[\x01-\xff]'                    # a version the responder does not implement -> BADVERS (RFC 6891 6.1.3)
<opt_ttl_v0> ::= <ext_rcode_0> <edns_version_0> <opt_flags>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<opt_ttl_vbad> ::= <ext_rcode_0> <edns_version_bad> <opt_flags>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<opt_head> ::= <root_label> <type_opt> <udp_size> <opt_ttl_v0>        # OPT RR up to RDLENGTH (NAME is the root)
<opt_head_vbad> ::= <root_label> <type_opt> <udp_size> <opt_ttl_vbad>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
# RDLENGTH + options. One option per OPT RR in each of the following alternatives.
<opt_body_none> ::= <cnt_0>                                                # no options: EDNS negotiation alone
<opt_body_nsid> ::= <cnt_4> <code_nsid> <cnt_0>                            # RFC 5001 2.1: NSID with empty payload in a query
<opt_body_padding_0> ::= <cnt_4> <code_padding> <cnt_0>                    # RFC 7830 3: Padding, 0 octets
<opt_body_padding_8> ::= <cnt_12> <code_padding> <cnt_8> <byte>{8}         # Padding, 8 octets, any values (RFC 7830 3)
<opt_body_unknown_one> ::= <cnt_7> <code_unknown> <cnt_3> <byte>{3}       # RFC 6891 6.1.2: unknown option codes are ignored
<opt_body_unknown_empty> ::= <cnt_4> <code_unknown> <cnt_0>                # an unknown option without data
<opt_body_unknown_nsid> ::= <cnt_11> <code_unknown> <cnt_3> <byte>{3} <code_nsid> <cnt_0>   # an unknown option before a known one: skipped, the others still apply
<opt_body_nsid_unknown> ::= <cnt_11> <code_nsid> <cnt_0> <code_unknown> <cnt_3> <byte>{3}   # an unknown option after a known one
<opt_body_unknown_ecs> ::= <cnt_18> <code_unknown> <cnt_3> <byte>{3} <code_ecs> <cnt_7> <ecs_fam_v4> <pfx_24> <pfx_0> <byte>{3}   # an unknown option before ECS
<opt_body_unknown> ::= <opt_body_unknown_one> | <opt_body_unknown_empty> | <opt_body_unknown_nsid> | <opt_body_nsid_unknown> | <opt_body_unknown_ecs>   # RFC 6891 6.1.2: OPT RDATA holds options in any order
<opt_body_ecs_v4_0> ::= <cnt_8> <code_ecs> <cnt_4> <ecs_fam_v4> <pfx_0> <pfx_0>             # RFC 7871 7.1.2: SOURCE PREFIX-LENGTH 0, no address (privacy opt-out)
<opt_body_ecs_v4_24> ::= <cnt_11> <code_ecs> <cnt_7> <ecs_fam_v4> <pfx_24> <pfx_0> <byte>{3}   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<opt_body_ecs_v4_20> ::= <cnt_11> <code_ecs> <cnt_7> <ecs_fam_v4> <pfx_20> <pfx_0> <byte> <byte> <byte_nibble>  # RFC 7871 6: ADDRESS padded with zero bits
<opt_body_ecs_v4_32> ::= <cnt_12> <code_ecs> <cnt_8> <ecs_fam_v4> <pfx_32> <pfx_0> <byte>{4}   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<opt_body_ecs_v6_0> ::= <cnt_8> <code_ecs> <cnt_4> <ecs_fam_v6> <pfx_0> <pfx_0>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<opt_body_ecs_v6_48> ::= <cnt_14> <code_ecs> <cnt_10> <ecs_fam_v6> <pfx_48> <pfx_0> <byte>{6}   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<opt_body_ecs_v6_128> ::= <cnt_24> <code_ecs> <cnt_20> <ecs_fam_v6> <pfx_128> <pfx_0> <byte>{16}   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ecs_fam_v4> ::= b'\x00\x01'                              # RFC 7871 6: FAMILY 1 = IPv4
<ecs_fam_v6> ::= b'\x00\x02'                              # FAMILY 2 = IPv6
<pfx_0> ::= b'\x00'   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<pfx_20> ::= b'\x14'   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<pfx_24> ::= b'\x18'   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<pfx_32> ::= b'\x20'   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<pfx_48> ::= b'\x30'   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<pfx_128> ::= b'\x80'   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<byte_nibble> ::= rb'[\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0]'   # last ADDRESS octet of a /20: low 4 bits zero
<req_edns_none> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_s> <opt_head> <opt_body_none>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<req_edns_nsid> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_s> <opt_head> <opt_body_nsid>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<req_edns_padding> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_s> <opt_head> (<opt_body_padding_0> | <opt_body_padding_8>)   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<req_edns_unknown_opt> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <opt_body_unknown>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<req_edns_ecs> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_s> <opt_head> (<opt_body_ecs_v4_0> | <opt_body_ecs_v4_24> | <opt_body_ecs_v4_20> | <opt_body_ecs_v4_32> | <opt_body_ecs_v6_0> | <opt_body_ecs_v6_48> | <opt_body_ecs_v6_128>)   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<req_edns_badver> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_s> <opt_head_vbad> <opt_body_none>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ex_edns_none> ::= <Client:req_edns_none> <Server:resp_query>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ex_edns_nsid> ::= <Client:req_edns_nsid> <Server:resp_query>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ex_edns_padding> ::= <Client:req_edns_padding> <query_or_silence>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ex_edns_unknown_opt> ::= <Client:req_edns_unknown_opt> <Server:resp_query>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ex_edns_ecs> ::= <Client:req_edns_ecs> <Server:resp_query>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871
<ex_edns_badver> ::= <Client:req_edns_badver> <Server:resp_query>   # RFC 6891, RFC 5001, RFC 7830, RFC 7871

# ======================================================================================================================
# OTHER OPCODES -- STATUS, IQUERY, reserved opcodes (RFC 1035 4.1.1, 6.4; RFC 3425)
# ======================================================================================================================
# RFC 3425 obsoletes IQUERY (servers SHOULD answer NOTIMP), RFC 1035 4.1.1 lists STATUS and the reserved OPCODEs without a server behaviour:
# the spec makes no reply mandatory, so the client waits with a timer (RFC 1035 4.2.1) and accepts the silence (expiry) as well as any reply.
<wait_start> ::= <timer_start>   # RFC 1035 4.2.1: the client waits for a reply that the spec does not require
<wait_cancel> ::= <timer_cancel>   # RFC 1035 4.2.1
<wait_expired> ::= <timer_expired>   # RFC 1035 4.2.1
# The reply comes at once or not at all. The client sends the request and awaits the reply; if none comes (the driver's response timeout), it starts the
# timer (RFC 1035 4.2.1: retransmit after 2-5 seconds) and waits for the reply or the expiry; the expiry ends the exchange in the same state.
# Where a reaction is mandatory (once the server showed the property: update_reaction_ok, tsig_formerr_ok, ...) the expiry is a violation.
<query_or_silence> ::= <Server:resp_query> | <TimerControl:wait_start> <query_late>   # RFC 1035 4.2.1
<query_late> ::= <Server:resp_query> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 1035 4.2.1
<update_or_silence> ::= <Server:resp_update> | <TimerControl:wait_start> <update_late>   # RFC 2136 3.8
<update_late> ::= <Server:resp_update> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 2136 3.8
<status_or_silence> ::= <Server:resp_status> | <TimerControl:wait_start> <status_late>   # RFC 1035 4.1.1
<status_late> ::= <Server:resp_status> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 1035 4.1.1
<iquery_or_silence> ::= <Server:resp_iquery> | <TimerControl:wait_start> <iquery_late>   # RFC 1035 6.4
<iquery_late> ::= <Server:resp_iquery> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 1035 6.4
<op3_or_silence> ::= <Server:resp_op3> | <TimerControl:wait_start> <op3_late>   # RFC 1035 4.1.1
<op3_late> ::= <Server:resp_op3> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 1035 4.1.1
<opx_or_silence> ::= <Server:resp_opx> | <TimerControl:wait_start> <opx_late>   # RFC 1035 4.1.1
<opx_late> ::= <Server:resp_opx> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 1035 4.1.1
where forall <t> in <wait_start>: <t>..<timer_id> == '2' and <t>..<timer_timeout> == DNS_SILENCE_WAIT   # RFC 1035 4.2.1: 2-5 seconds
where forall <t> in <wait_cancel>: <t>..<timer_id> == '2'   # RFC 1035 4.2.1
where forall <t> in <wait_expired>: <t>..<timer_id> == '2'   # RFC 1035 4.2.1
<req_status> ::= <h_id> <f1_query_op2> <f2_request> <cnt_0> <cnt_0> <cnt_0> <cnt_0>   # RFC 1035 4.1.1: STATUS, a server status request
<ex_status> ::= <Client:req_status> <status_or_silence>   # RFC 1035 4.1.1
# RFC 1035 6.4.1: an inverse query carries one RR of any resource type in the answer section (owner name and TTL are not significant)
<iquery_owner> ::= <root_label> | <upd_name_target>   # RFC 1035 6.4.1: the owner name is not significant
<req_iquery> ::= <h_id> <f1_query_op1> <f2_request> <cnt_0> <cnt_1> <cnt_0> <cnt_0> <iquery_owner> <sb>   # RFC 1035 6.4.1: one RR in the answer section, empty question
<ex_iquery> ::= <Client:req_iquery> <iquery_or_silence>   # RFC 1035 6.4
<req_op3> ::= <h_id> <f1_query_op3> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <question_s>   # RFC 1035 4.1.1: OPCODE 3 is reserved for future use
<ex_op3> ::= <Client:req_op3> <op3_or_silence>   # RFC 1035 4.1.1
<req_opx> ::= <h_id> <f1_query_opx> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <question_s>   # RFC 1035 4.1.1: OPCODEs 6-15 are reserved
<ex_opx> ::= <Client:req_opx> <opx_or_silence>   # RFC 1035 4.1.1

# ======================================================================================================================
# NOTIFY -- RFC 1996 3
# ======================================================================================================================
<notify_soa_rr> ::= <pointer_zone> <type_soa> <class_in> <ttl> <rdlen> <rdata_soa_s>   # RFC 1996 3.7: optional SOA RR of the zone in the answer section
<req_notify> ::= <h_id> <f1_query_op4> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_notify>   # RFC 1996 3
where forall <m> in <req_notify_soa>: <m>..<soa_serial> == notify_serial(<m>)       # RFC 1996 3.7: the SOA hint carries the new serial
<req_notify_extra> ::= <h_id> <f1_query_op4> <f2_request> <qd_one> <cnt_0> <cnt_1> <cnt_1> <zone_entry_notify> <notify_ns_rr> <notify_a_rr>   # RFC 1996 3.9: authority and additional sections are ignored, not the message
<notify_ns_rr> ::= <pointer_zone> <type_ns> <class_in> <ttl> <cnt_2> <pointer_zone>   # RFC 1996 3
<notify_a_rr> ::= <pointer_zone> <type_a> <class_in> <ttl> <cnt_4> <rdata_a>   # RFC 1996 3
<req_notify_soa> ::= <h_id> <f1_query_op4> <f2_request> <qd_one> <cnt_1> <cnt_0> <cnt_0> <zone_entry_notify> <notify_soa_rr>   # RFC 1996 3
<zone_entry_notify> ::= <qname_zone> <type_soa> <class_in>   # RFC 1996 3.7: question = zone name, QTYPE SOA, QCLASS
# RFC 1996 3.10: a server that does not accept the NOTIFY "should ignore the request": the reply may be missing, the client waits
# for it with a timer (RFC 1035 4.2.1: retransmission after a few seconds) and the expiry ends the exchange in the same state
<notify_start> ::= <timer_start>   # RFC 1996 3
<notify_cancel> ::= <timer_cancel>   # RFC 1996 3
<notify_expired> ::= <timer_expired>   # RFC 1996 3
<notify_reply> ::= <Server:resp_notify> <TimerControl:notify_cancel> | <TimerEvent:notify_expired>   # RFC 1996 3
<ex_notify> ::= <TimerControl:notify_start> <Client:req_notify> <notify_reply> | <TimerControl:notify_start> <Client:req_notify_soa> <notify_reply>   # RFC 1996 3
<ex_notify_extra> ::= <TimerControl:notify_start> <Client:req_notify_extra> <notify_reply>   # RFC 1996 3.9: the extra sections are ignored, the NOTIFY is processed
where forall <e> in <ex_notify_extra>: notify_processed_ok(<e>)   # RFC 1996 3.9
where forall <t> in <notify_start>: <t>..<timer_id> == '1' and <t>..<timer_timeout> == DNS_SILENCE_WAIT   # RFC 1996 3
where forall <t> in <notify_cancel>: <t>..<timer_id> == '1'   # RFC 1996 3
where forall <t> in <notify_expired>: <t>..<timer_id> == '1'   # RFC 1996 3
where forall <r> in <notify_soa_rr>: <r>.<rdlen> == len_bytes(<r>.<rdata_soa_s>)   # RFC 1996 3

# ======================================================================================================================
# ZONE TRANSFER QUERIES over UDP -- RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
# ======================================================================================================================
<ixfr_soa_rr> ::= <pointer_zone> <type_soa> <class_in> <ttl> <rdlen> <rdata_soa_s>         # RFC 1995 3: the client's current SOA in the authority section
<req_ixfr_current> ::= <h_id> <f1_query_op0> <f2_request> <qd_one> <cnt_0> <cnt_1> <cnt_0> <zone_entry_ixfr> <ixfr_soa_rr>     # the client has the current version: RFC 1995 2: single-SOA answer
<req_ixfr_old> ::= <h_id> <f1_query_op0> <f2_request> <qd_one> <cnt_0> <cnt_1> <cnt_0> <zone_entry_ixfr> <ixfr_soa_rr>         # the client's version is older: incremental or full-zone answer
where forall <m> in <req_ixfr_current>: <m>..<soa_serial> == current_serial(<m>)   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
where forall <m> in <req_ixfr_old>: <m>..<soa_serial> == older_serial(<m>)   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
<req_ixfr_newer> ::= <h_id> <f1_query_op0> <f2_request> <qd_one> <cnt_0> <cnt_1> <cnt_0> <zone_entry_ixfr> <ixfr_soa_rr>      # RFC 1995 2: the client's version is newer than the server's: single-SOA answer
<req_ixfr_farnewer> ::= <h_id> <f1_query_op0> <f2_request> <qd_one> <cnt_0> <cnt_1> <cnt_0> <zone_entry_ixfr> <ixfr_soa_rr>   # RFC 1982 2: newer by 2^31 - 1, the largest step
<req_ixfr_wrap> ::= <h_id> <f1_query_op0> <f2_request> <qd_one> <cnt_0> <cnt_1> <cnt_0> <zone_entry_ixfr> <ixfr_soa_rr>      # RFC 1982 2: numerically larger but arithmetically older
where forall <m> in <req_ixfr_newer>: <m>..<soa_serial> == newer_serial(<m>)   # RFC 1982 3.2
where forall <m> in <req_ixfr_farnewer>: <m>..<soa_serial> == far_newer_serial(<m>)   # RFC 1982 3.2
where forall <m> in <req_ixfr_wrap>: <m>..<soa_serial> == wrapped_older_serial(<m>)   # RFC 1982 3.2
<zone_entry_ixfr> ::= <qname_zone> <type_ixfr> <class_in>   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
<ex_ixfr> ::= <Client:req_ixfr_current> <Server:resp_query> | <Client:req_ixfr_old> <Server:resp_query> | <Client:req_ixfr_newer> <Server:resp_query> | <Client:req_ixfr_farnewer> <Server:resp_query> | <Client:req_ixfr_wrap> <Server:resp_query>   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
where forall <r> in <ixfr_soa_rr>: <r>.<rdlen> == len_bytes(<r>.<rdata_soa_s>)   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
<zone_entry_axfr> ::= <qname_zone> <type_axfr> <class_in>   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)
<req_axfr> ::= <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr>   # RFC 5936 2.1: AXFR query (sent over UDP: the test transport)
<ex_axfr_udp> ::= <Client:req_axfr> <Server:resp_query>   # RFC 1995 (IXFR), RFC 5936 (AXFR is TCP only)

# ======================================================================================================================
# DYNAMIC UPDATE -- RFC 2136
# ======================================================================================================================
# TODO: RFC 1035 3.3-3.4, RFC 2782, 3403, 4025, 4255, 4398, 4701, 7477, 7553, 8659, 8976, 9606, nearest <sb_data>: the sent RDATA forms below narrow the shared
#       received forms to bounded, well-formed values: <character-string>s of up to 16 octets (at most 3 per TXT), certificate/key/fingerprint/digest octets of
#       the lengths the RFCs fix or of 1-12 octets, names only from the target lists or as short random label sequences, NAPTR/IPSECKEY only in their
#       registered flag/service/algorithm combinations. Left out are longer strings, RDATA of tens of kilobytes, free NAPTR regexps and flags, algorithm numbers
#       other than 0-2 for IPSECKEY and fingerprint lengths other than SHA-1/SHA-256: the servers refuse such RDATA with FORMERR (BIND: IPSECKEY algorithm 0
#       without key, NAPTR with a malformed regexp) and an UPDATE has to fit the 512-octet UDP datagram.
# --- RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cstr_len_s> ::= rb'[\x00-\x10]'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cstr_s> ::= <cstr_len_s> <byte>{u16(<cstr_len_s>)}      # RFC 1035 3.3: <character-string>
<name_unc_s> ::= <upd_name_target> | <label>{1,3} <root_label>   # a name without compression pointer (RFC 3597 4)
<soa_serial> ::= <u32>                                    # SOA SERIAL (RFC 1035 3.3.13); set per message by the equalities below
<host_name> ::= <label>+ <root_label> := pick_name(DNS_HOSTS)             # a host with address records that is no alias (RFC 2181 10.2, 10.3; RFC 2782; RFC 2230 3)
<rdata_name_s> ::= <upd_name>                                                # CNAME target: any name
<rdata_host_s> ::= <host_name>                                               # NS, PTR, MD, MF, MB, MG, MR: a host name
<rdata_soa_s> ::= <upd_name> <upd_name> <soa_serial> <u32>{4}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_hinfo_s> ::= <cstr_s> <cstr_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_minfo_s> ::= <upd_name> <upd_name>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_mx_s> ::= <u16> <host_name>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_txt_s> ::= <cstr_s>{1,3}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_srv_s> ::= <u16> <u16> <u16> <host_name>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_flags_none> ::= b'\x00'                           # RFC 3403 4.1: FLAGS empty
<naptr_flags_s> ::= b'\x01S'                              # RFC 3403 4.1: S, A, U, P flags
<naptr_flags_a> ::= b'\x01A'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_flags_u> ::= b'\x01U'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_flags_p> ::= b'\x01P'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_flags> ::= <naptr_flags_none> | <naptr_flags_s> | <naptr_flags_a> | <naptr_flags_u> | <naptr_flags_p>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_service_none> ::= b'\x00'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_service_sip> ::= b'\x07E2U+sip'                    # RFC 3403 4.1: SERVICES, "ENUM" style
<naptr_service_d2u> ::= b'\x07SIP+D2U'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_service> ::= <naptr_service_none> | <naptr_service_sip> | <naptr_service_d2u>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<naptr_regexp_none> ::= b'\x00'                           # RFC 3403 4.1: REGEXP empty (then REPLACEMENT is used)
<naptr_regexp_sub> ::= b'\x0e!^.*$!sip:x@y!'              # a substitution expression (then REPLACEMENT is the root ".")
<rdata_naptr_s> ::= <u16> <u16> <naptr_flags> <naptr_service> <naptr_regexp_sub> <root_label> | <u16> <u16> <naptr_flags> <naptr_service> <naptr_regexp_none> <name_unc_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_kx_s> ::= <u16> <host_name>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_dname_s> ::= <name_unc_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_null_s> ::= <byte>{0,8}                            # RFC 1035 3.3.10
<rdata_wks_s> ::= <byte>{4} <byte> <byte>{0,4}            # RFC 1035 3.4.2: address, protocol, bit map (whole octets: a multiple of 8 bits)
<cert_type_pkix> ::= b'\x00\x01'                           # RFC 4398 2.1: CERT types (PKIX, PGP, IPKIX indirect, URI)
<cert_type_pgp> ::= b'\x00\x03'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cert_type_ipkix> ::= b'\x00\x04'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cert_type_uri> ::= b'\x00\xfd'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cert_alg_zero> ::= b'\x00'                               # RFC 4398 2.1: the algorithm is zero when the key is not DNSSEC-applicable
<uri_char> ::= rb'[a-z]'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cert_type_spki> ::= b'\x00\x02'   # RFC 4398 2.1: SPKI certificate
<cert_type_ispki> ::= b'\x00\x05'   # indirect SPKI
<cert_type_ipgp> ::= b'\x00\x06'   # indirect PGP
<cert_type_acpkix> ::= b'\x00\x07'   # attribute certificate
<cert_type_iacpkix> ::= b'\x00\x08'   # indirect attribute certificate
<cert_type_oid> ::= b'\x00\xfe'   # OID-named certificate
<cert_url> ::= b'https://' <uri_char>{4,10}   # RFC 4398 2.1: an absolute URI (scheme and hierarchical part)
<rdata_cert_s> ::= (<cert_type_pkix> | <cert_type_pgp> | <cert_type_spki> | <cert_type_acpkix>) <u16> <cert_alg_zero> <byte>{1,8} | (<cert_type_ipkix> | <cert_type_ispki> | <cert_type_iacpkix>) <u16> <cert_alg_zero> <cert_url> | <cert_type_uri> <u16> <cert_alg_zero> <cert_url> b'\x00' <byte>{0,4} | <cert_type_ipgp> <u16> <cert_alg_zero> b'\x04' <byte>{4} <cert_url> | <cert_type_oid> <u16> <cert_alg_zero> <byte>{2,8}   # binary (not ASCII-armoured) data; an indirect type holds a URL; the URI type begins with a null-terminated URI
<sshfp_alg_rsa> ::= b'\x01'                               # RFC 4255 3.1.1
<sshfp_alg_dsa> ::= b'\x02'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sshfp_alg_ecdsa> ::= b'\x03'                             # RFC 6594 4
<sshfp_alg_ed25519> ::= b'\x04'                           # RFC 7479 3
<sshfp_fp_sha1> ::= b'\x01'                               # RFC 4255 3.1.2: SHA-1, 20 octets
<sshfp_fp_sha256> ::= b'\x02'                             # RFC 6594 3.1.1: SHA-256, 32 octets
<sshfp_alg> ::= <sshfp_alg_rsa> | <sshfp_alg_dsa> | <sshfp_alg_ecdsa> | <sshfp_alg_ed25519>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_sshfp_s> ::= <sshfp_alg> <sshfp_fp_sha1> <byte>{20} | <sshfp_alg> <sshfp_fp_sha256> <byte>{32}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<ipsec_gw_none> ::= b'\x00'                               # RFC 4025 2.5: gateway type 0, no gateway (written ".")
<ipsec_gw_v4> ::= b'\x01'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<ipsec_gw_v6> ::= b'\x02'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<ipsec_gw_name> ::= b'\x03'                               # gateway type 3: a wire-encoded domain name, not compressed (RFC 4025 2.5)
<ipsec_alg_0> ::= b'\x00'                                # RFC 4025 2.4: algorithm 0, no public key present
<ipsec_alg_dsa> ::= b'\x01'                               # algorithm 1 (DSA)
<ipsec_alg_rsa> ::= b'\x02'                               # algorithm 2 (RSA)
<ipsec_key> ::= <byte>{8}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_ipseckey_s> ::= <byte> <ipsec_gw_none> <ipsec_alg_0> | <byte> <ipsec_gw_none> (<ipsec_alg_dsa> | <ipsec_alg_rsa>) <ipsec_key> | <byte> <ipsec_gw_v4> <ipsec_alg_0> <byte>{4} | <byte> <ipsec_gw_v4> (<ipsec_alg_dsa> | <ipsec_alg_rsa>) <byte>{4} <ipsec_key> | <byte> <ipsec_gw_v6> <ipsec_alg_0> <byte>{16} | <byte> <ipsec_gw_v6> (<ipsec_alg_dsa> | <ipsec_alg_rsa>) <byte>{16} <ipsec_key> | <byte> <ipsec_gw_name> <ipsec_alg_0> <name_unc_s> | <byte> <ipsec_gw_name> (<ipsec_alg_dsa> | <ipsec_alg_rsa>) <name_unc_s> <ipsec_key>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<dhcid_id_0> ::= b'\x00\x00'                              # RFC 4701 3.3: identifier type 0x0000 (link-layer address)
<dhcid_id_1> ::= b'\x00\x01'                              # 0x0001 (DHCPv4 client identifier)
<dhcid_id_2> ::= b'\x00\x02'                              # 0x0002 (DHCPv6 DUID)
<dhcid_digest_sha256> ::= b'\x01'                         # digest type 1: SHA-256
<rdata_dhcid_s> ::= (<dhcid_id_0> | <dhcid_id_1> | <dhcid_id_2>) <dhcid_digest_sha256> <byte>{32}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<csync_flags> ::= b'\x00\x00' | b'\x00\x01' | b'\x00\x02' | b'\x00\x03'      # RFC 7477 2.1.1.2: immediate, soaminimum; undefined flags are zero
<rdata_csync_s> ::= <u32> <csync_flags> (b'\x00\x01' rb'[\x01-\xff]' | b'\x00\x02' rb'[\x01-\xff]' <byte>)   # RFC 7477 2.1.1: SOA serial, flags, type bit map (window 0)
<zonemd_scheme_simple> ::= b'\x01'                        # RFC 8976 2.2.2: SIMPLE
<zonemd_hash_sha384> ::= b'\x01'                          # RFC 8976 2.2.3: SHA384 (48 octets)
<zonemd_hash_sha512> ::= b'\x02'                          # SHA512 (64 octets)
<rdata_zonemd_s> ::= <u32> <zonemd_scheme_simple> <zonemd_hash_sha384> <byte>{48} | <u32> <zonemd_scheme_simple> <zonemd_hash_sha512> <byte>{64}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_uri_s> ::= <u16> <u16> <byte>{1,12}                # RFC 7553 4: priority, weight, non-empty target
<caa_flags_0> ::= b'\x00'                                 # RFC 8659 4.1.1: reserved bits zero
<caa_flags_critical> ::= b'\x80'                          # RFC 8659 4.1: Issuer Critical flag
<caa_tag_issue> ::= b'\x05issue'                          # RFC 8659 4.2
<caa_tag_issuewild> ::= b'\x09issuewild'                  # RFC 8659 4.3
<caa_tag_iodef> ::= b'\x05iodef'                          # RFC 8659 4.4
<alnum> ::= rb'[A-Za-z0-9]'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<caa_tag_other> ::= b'\x03' <alnum>{3}                      # RFC 8659 4.1.1: a tag of ASCII letters and digits (length >= 1)
<caa_flags> ::= <caa_flags_0> | <caa_flags_critical>   # RFC 8659 4.1.1
<caa_ldh> ::= <alnum> | <alnum>{2,5} | <alnum> b'-' <alnum>   # RFC 8659 4.2: an LDH label
<caa_issuer_name> ::= <caa_ldh> b'.' <caa_ldh> | <caa_ldh> b'.' <caa_ldh> b'.' <caa_ldh>   # RFC 8659 4.2: issuer-domain-name
<caa_param> ::= <caa_ldh> b'=' <alnum>{1,6}   # RFC 8659 4.2: parameter = tag "=" value
<caa_val_issue> ::= <caa_issuer_name> | b';' | <caa_issuer_name> b';' | <caa_issuer_name> b'; ' <caa_param> | <caa_issuer_name> b'; ' <caa_param> b'; ' <caa_param> | b' ' <caa_issuer_name> b' '   # RFC 8659 4.2, 4.3: issue-value (the empty value is the RDATA without value)
<caa_val_iodef> ::= b'mailto:' <alnum>{1,6} b'@' <caa_issuer_name> | b'https://' <caa_issuer_name> b'/' | b'http://' <caa_issuer_name> b'/iodef'   # RFC 8659 4.4: a URL (mailto:, http, https)
<rdata_caa_s> ::= <caa_flags> <caa_tag_issue> | <caa_flags> <caa_tag_issue> <caa_val_issue> | <caa_flags> <caa_tag_issuewild> | <caa_flags> <caa_tag_issuewild> <caa_val_issue> | <caa_flags> <caa_tag_iodef> <caa_val_iodef> | <caa_flags> <caa_tag_other> <byte>{0,12}   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<rdata_resinfo_s> ::= <cstr_qnamemin> | <cstr_exterr> | <cstr_infourl> | <cstr_qnamemin> <cstr_exterr> <cstr_infourl> | <cstr_exterr> <cstr_infourl> | <cstr_temp>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<cstr_qnamemin> ::= b'\x08qnamemin'                       # RFC 9606 5.1: qnamemin key
<cstr_exterr> ::= b'\x09exterr=15' | b'\x0cexterr=15-17' | b'\x0fexterr=15,17,20' | b'\x10exterr=1-3,15-17'   # exterr key: EDE codes, a range with "-", a comma separated list (RFC 9606 5.3)
<cstr_temp> ::= b'\x0atemp-x=abc'   # RFC 9606 5.1: private keys begin with temp-
<cstr_infourl> ::= b'\x1cinfourl=https://example.com/' | b'\x24infourl=https://resolver.example.org' | b'\x2einfourl=https://example.net/resolver-info.html'   # infourl key: a URL (RFC 9606 5.2)

# --- sent RR bodies: TYPE CLASS TTL RDLENGTH RDATA (class/ttl/RDLENGTH are tied below) ---
<sb_a> ::= <type_a> <rr_class> <ttl> <rdlen> <rdata_a>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_plain> ::= <type_a> <class_in> <ttl> <cnt_4> <rdata_a>             # an address record whose RDLENGTH is fixed (the RDATA has a fixed length)
<sb_ns> ::= <type_ns> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_md> ::= <type_md> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_mf> ::= <type_mf> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_cname> ::= <type_cname> <rr_class> <ttl> <rdlen> <rdata_name_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_soa> ::= <type_soa> <rr_class> <ttl> <rdlen> <rdata_soa_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_mb> ::= <type_mb> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_mg> ::= <type_mg> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_mr> ::= <type_mr> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_null> ::= <type_null> <rr_class> <ttl> <rdlen> <rdata_null_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_wks> ::= <type_wks> <rr_class> <ttl> <rdlen> <rdata_wks_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_ptr> ::= <type_ptr> <rr_class> <ttl> <rdlen> <rdata_host_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_hinfo> ::= <type_hinfo> <rr_class> <ttl> <rdlen> <rdata_hinfo_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_minfo> ::= <type_minfo> <rr_class> <ttl> <rdlen> <rdata_minfo_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_mx> ::= <type_mx> <rr_class> <ttl> <rdlen> <rdata_mx_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_txt> ::= <type_txt> <rr_class> <ttl> <rdlen> <rdata_txt_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_aaaa> ::= <type_aaaa> <rr_class> <ttl> <rdlen> <rdata_aaaa>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_srv> ::= <type_srv> <rr_class> <ttl> <rdlen> <rdata_srv_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_naptr> ::= <type_naptr> <rr_class> <ttl> <rdlen> <rdata_naptr_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_kx> ::= <type_kx> <rr_class> <ttl> <rdlen> <rdata_kx_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_cert> ::= <type_cert> <rr_class> <ttl> <rdlen> <rdata_cert_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_dname> ::= <type_dname> <rr_class> <ttl> <rdlen> <rdata_dname_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_sshfp> ::= <type_sshfp> <rr_class> <ttl> <rdlen> <rdata_sshfp_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_ipseckey> ::= <type_ipseckey> <rr_class> <ttl> <rdlen> <rdata_ipseckey_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_dhcid> ::= <type_dhcid> <rr_class> <ttl> <rdlen> <rdata_dhcid_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_csync> ::= <type_csync> <rr_class> <ttl> <rdlen> <rdata_csync_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_zonemd> ::= <type_zonemd> <rr_class> <ttl> <rdlen> <rdata_zonemd_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_eui48> ::= <type_eui48> <rr_class> <ttl> <rdlen> <rdata_eui48>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_eui64> ::= <type_eui64> <rr_class> <ttl> <rdlen> <rdata_eui64>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_uri> ::= <type_uri> <rr_class> <ttl> <rdlen> <rdata_uri_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_caa> ::= <type_caa> <rr_class> <ttl> <rdlen> <rdata_caa_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_resinfo> ::= <type_resinfo> <rr_class> <ttl> <rdlen> <rdata_resinfo_s>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_unknown> ::= <type_unknown_data> <rr_class> <ttl> <rdlen> <rdata_null_s>   # RFC 3597 5: RDATA of an unknown type is opaque
<sb> ::= <sb_a> | <sb_ns> | <sb_md> | <sb_mf> | <sb_cname> | <sb_mb> | <sb_mg> | <sb_mr> | <sb_null> | <sb_wks> | <sb_ptr> | <sb_hinfo> | <sb_minfo> | <sb_mx> | <sb_txt> | <sb_aaaa> | <sb_srv> | <sb_naptr> | <sb_kx> | <sb_cert> | <sb_dname> | <sb_sshfp> | <sb_ipseckey> | <sb_dhcid> | <sb_csync> | <sb_zonemd> | <sb_eui48> | <sb_eui64> | <sb_uri> | <sb_caa> | <sb_resinfo> | <sb_unknown>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<sb_dns> ::= <sb_a> | <sb_ns> | <sb_md> | <sb_mf> | <sb_mb> | <sb_mg> | <sb_mr> | <sb_null> | <sb_wks> | <sb_ptr> | <sb_hinfo> | <sb_minfo> | <sb_mx> | <sb_txt> | <sb_aaaa> | <sb_srv> | <sb_naptr> | <sb_kx> | <sb_eui48> | <sb_eui64> | <sb_unknown>   # RR bodies of the DNS core types (RFC 1035 3.3, 3.4 and the RFCs of the types)
<sb_security> ::= <sb_cert> | <sb_sshfp> | <sb_ipseckey> | <sb_dhcid> | <sb_uri> | <sb_caa>   # RR bodies of the key/fingerprint/policy types (RFC 4255, 8659, 4398, 4025, 4701, 7553); RESINFO (RFC 9606 3: exactly one record per RRset) is published only by <req_update_resinfo>, which replaces the RRset
<sb_data> ::= <sb_dns> | <sb_security>   # RR bodies we add to a name: no alias types (RFC 2181 10.1, RFC 6672 2.3-2.4), no apex-only types
<sb_alias> ::= <sb_cname> | <sb_dname>                                      # alias RRs: only added at new names
<rrtype_data> ::= <type_a> | <type_ns> | <type_cname> | <type_soa> | <type_ptr> | <type_hinfo> | <type_mx> | <type_txt> | <type_aaaa> | <type_srv> | <type_naptr> | <type_kx> | <type_cert> | <type_dname> | <type_sshfp> | <type_ipseckey> | <type_dhcid> | <type_csync> | <type_zonemd> | <type_eui48> | <type_eui64> | <type_uri> | <type_caa> | <type_resinfo> | <type_unknown_data>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<type_unknown_data> ::= <type_private>                          # RFC 3597: an unknown TYPE that no server knows (private use 65280-65534)
<type_private> ::= rb'[\xff]' rb'[\x00-\xfe]'                           # RFC 6895-style private-use TYPE 65280-65534: never added by this grammar

# --- prerequisite section (RFC 2136 2.4) ---
<pr_rrset_exists> ::= <upd_name> <rrtype_data> <class_any> <ttl_zero> <cnt_0>             # 2.4.1: RRset exists (value independent)
<pr_rrset_exists_value> ::= <upd_name> <sb>                                               # 2.4.2: RRset exists (value dependent): ZCLASS, TTL 0
<pr_rrset_absent> ::= <upd_name> <rrtype_data> <class_none> <ttl_zero> <cnt_0>            # 2.4.3: RRset does not exist
<pr_name_in_use> ::= <upd_name> <type_any> <class_any> <ttl_zero> <cnt_0>                 # 2.4.4: name is in use
<pr_name_not_in_use> ::= <upd_name> <type_any> <class_none> <ttl_zero> <cnt_0>            # 2.4.5: name is not in use
<prereq> ::= <pr_rrset_exists> | <pr_rrset_exists_value> | <pr_rrset_absent> | <pr_name_in_use> | <pr_name_not_in_use>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
# --- update section (RFC 2136 2.5) ---
<up_add> ::= <upd_name_data> <sb_data> | <upd_name_new> <sb_alias>                       # 2.5.1: add to an RRset (ZCLASS)
<up_del_rrset> ::= <upd_name> <rrtype_data> <class_any> <ttl_zero> <cnt_0>                # 2.5.2: delete an RRset
<up_del_name> ::= <upd_name> <type_any> <class_any> <ttl_zero> <cnt_0>                    # 2.5.3: delete all RRsets from a name
<up_del_rr> ::= <upd_name> <sb>                                                           # 2.5.4: delete an RR from an RRset (NONE, TTL 0)
<up_add_soa> ::= <upd_name_zone> <sb_soa>                                                 # RFC 2136 3.4.2.2: SOA update at the apex (increased, nonzero serial)
<upd_name_data_target> ::= <label>+ <root_label> := pick_name(DNS_DATA_NAMES)   # an owner name of data (target resource)
<upd_name_data> ::= <upd_name_data_target> | <upd_name_zone>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<up_del> ::= <up_del_rrset> | <up_del_name> | <up_del_rr>   # RFC 2136 2.5.2-2.5.4: the delete operations
<update_op> ::= <up_add> | <up_del>   # RFC 2136 2.5: the update section holds additions and deletions (the SOA update is <ex_update_soa>)
<upd_additional> ::= <upd_name> <sb_plain>                                                    # 2.6: additional data section (an address record)
# classes/TTLs required by the sections (RFC 2136 2.4.2, 2.5.1, 2.5.4): equalities set the fields
where forall <p> in <pr_rrset_exists_value>: <p>..<rr_class> == b'\x00\x01'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <pr_rrset_exists_value>: <p>..<ttl> == b'\x00\x00\x00\x00'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add>: <p>..<rr_class> == b'\x00\x01'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_soa>: <p>..<rr_class> == b'\x00\x01'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_soa>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_del_rr>: <p>..<rr_class> == b'\x00\xfe'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_del_rr>: <p>..<ttl> == b'\x00\x00\x00\x00'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
# RDLENGTH of every RR we send equals the length of its RDATA (RFC 1035 4.1.3)
where forall <p> in <sb>: <p>..<rdlen> == sb_rdlen(<p>)   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <sb_data>: <p>..<rdlen> == sb_rdlen(<p>)   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <sb_alias>: <p>..<rdlen> == sb_rdlen(<p>)   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_soa>: <p>..<soa_serial> == next_serial(<p>)                     # RFC 2136 4.2: the serial increases (RFC 1982), never zero

# --- RRset operations: value-dependent prerequisites of several RRs, duplicates, exact-match deletes (RFC 2136 2.4.2, 2.5.1, 2.5.4) ---
<pr_a_apex> ::= <pointer_zone> <type_a> <class_in> <ttl_zero> <cnt_4> <rdata_a>   # RFC 2136 2.4.2: one RR of the value-dependent prerequisite RRset (ZCLASS, TTL 0)
<pr_ns1> ::= <pointer_zone> <type_ns> <class_in> <ttl_zero> <cnt_6> b'\x03ns1' <pointer_zone>   # RFC 2136 2.4.2: a member of the apex NS RRset of the test zone
<pr_ns2> ::= <pointer_zone> <type_ns> <class_in> <ttl_zero> <cnt_6> b'\x03ns2' <pointer_zone>   # RFC 2136 2.4.2: the other member
<up_txt_x> ::= <pointer_zone> <type_txt> <class_in> <ttl> <cnt_2> b'\x01x'   # RFC 2136 2.5.1: add a TXT RR
<up_txt_x_del> ::= <pointer_zone> <type_txt> <class_none> <ttl_zero> <cnt_2> b'\x01x'   # RFC 2136 2.5.4: delete exactly that RR
<up_ns1_del> ::= <pointer_zone> <type_ns> <class_none> <ttl_zero> <cnt_6> b'\x03ns1' <pointer_zone>   # RFC 2136 2.5.4: delete a member of the apex NS RRset
<up_ns2_del> ::= <pointer_zone> <type_ns> <class_none> <ttl_zero> <cnt_6> b'\x03ns2' <pointer_zone>
<req_update_prereq_set_a> ::= <hdr_update> <cnt_1> <cnt_2> <cnt_1> <cnt_0> <zone_entry> <pr_a_apex> <pr_a_apex> <update_op>   # RFC 2136 2.4.2: a value-dependent prerequisite RRset of two RRs
<req_update_prereq_set_ns> ::= <hdr_update> <cnt_1> <cnt_2> <cnt_1> <cnt_0> <zone_entry> <pr_ns1> <pr_ns2> <update_op>   # RFC 2136 3.2.3: the whole RRset (same members, no more, no less)
<req_update_prereq_set_ns_part> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_0> <zone_entry> <pr_ns1> <update_op>   # RFC 2136 3.2.3: a subset is not the RRset: NXRRSET
<req_update_dup_add> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_txt_x> <up_txt_x>   # RFC 2136 3.4.2.2: adding an RR that exists replaces it (the TTL may differ)
<req_update_del_exact> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_txt_x> <up_txt_x_del>   # RFC 2136 3.4.2.4: the RR with equal NAME, TYPE and RDATA is deleted
<req_update_del_ns> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_ns1_del>   # RFC 2136 3.4.2.4: an apex NS RR is deleted while others remain
<req_update_del_ns_all> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_ns1_del> <up_ns2_del>   # RFC 2136 3.4.2.4: the last apex NS RR is not deleted
<req_update_prereq_exists> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_0> <zone_entry> <pr_rrset_exists> <update_op>   # RFC 2136 2.4.1: RRset exists (value independent)
<req_update_prereq_absent> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_0> <zone_entry> <pr_rrset_absent> <update_op>   # RFC 2136 2.4.3: RRset does not exist
<req_update_prereq_inuse> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_0> <zone_entry> <pr_name_in_use> <update_op>   # RFC 2136 2.4.4: name is in use
<req_update_prereq_notinuse> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_0> <zone_entry> <pr_name_not_in_use> <update_op>   # RFC 2136 2.4.5: name is not in use
<req_update_additional> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_1> <zone_entry> <update_op> <upd_additional>   # RFC 2136 2.6: additional data section
<ex_update_rrset_ops> ::= <Client:req_update_prereq_set_a> <Server:resp_update> | <Client:req_update_prereq_set_ns> <Server:resp_update> | <Client:req_update_prereq_set_ns_part> <Server:resp_update> | <Client:req_update_dup_add> <Server:resp_update> | <Client:req_update_del_exact> <Server:resp_update> | <Client:req_update_del_ns> <Server:resp_update> | <Client:req_update_del_ns_all> <Server:resp_update> | <Client:req_update_prereq_exists> <Server:resp_update> | <Client:req_update_prereq_absent> <Server:resp_update> | <Client:req_update_prereq_inuse> <Server:resp_update> | <Client:req_update_prereq_notinuse> <Server:resp_update> | <Client:req_update_additional> <Server:resp_update> | <Client:req_update_dup_wks> <Server:resp_update> | <Client:req_update_cname_replace> <Server:resp_update> | <Client:req_update_del_soa> <Server:resp_update> | <Client:req_update_prereq_sets> <Server:resp_update>   # RFC 2136 2.4.1-2.4.5, 2.5.1, 2.5.4, 2.6

# --- RRsets that may exist only once per zone: replaced (delete, then add) at the apex in one update ---------------------
<up_del_csync> ::= <pointer_zone> <type_csync> <class_any> <ttl_zero> <cnt_0>              # RFC 7477 2.1: at most one CSYNC RR, published at the apex
<up_add_csync> ::= <pointer_zone> <sb_csync>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<up_del_zonemd> ::= <pointer_zone> <type_zonemd> <class_any> <ttl_zero> <cnt_0>            # RFC 8976 2.5: unique (Scheme, Hash Algorithm) per zone
<up_add_zonemd> ::= <pointer_zone> <sb_zonemd>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<req_update_csync> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_del_csync> <up_add_csync>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<req_update_zonemd> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_del_zonemd> <up_add_zonemd>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
<up_del_resinfo> ::= <pointer_zone> <type_resinfo> <class_any> <ttl_zero> <cnt_0>              # RFC 9606 3: the RRset has exactly one record: delete the RRset, then add one RR
<up_add_resinfo> ::= <pointer_zone> <sb_resinfo>   # RFC 9606 3, 5: one RESINFO RR (qnamemin, exterr, infourl, temp- keys)
<req_update_resinfo> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_del_resinfo> <up_add_resinfo>   # RFC 9606 3: the RESINFO RRset is replaced by a single record
<ex_update_apex_rrset> ::= <Client:req_update_csync> <Server:resp_update> | <Client:req_update_zonemd> <Server:resp_update> | <Client:req_update_resinfo> <Server:resp_update>   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_resinfo>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_add_resinfo>: <p>..<rdlen> == last_len(<p>.<sb_resinfo>)   # RFC 1035 4.1.3
where forall <p> in <up_add_csync>: <p>..<rr_class> == b'\x00\x01'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_csync>: <p>..<rdlen> == last_len(<p>.<sb_csync>)   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_zonemd>: <p>..<rr_class> == b'\x00\x01'   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---
where forall <p> in <up_add_zonemd>: <p>..<rdlen> == last_len(<p>.<sb_zonemd>)   # - RDATA of the RRs a client sends (sent forms; the lengths follow from the content) ---

# ======================================================================================================================
# TSIG -- RFC 8945 (transaction authentication), RFC 3007 (secure update)
# The valid-key request needs the current time (Time Signed) and the key's secret for the MAC; the grammar can read neither
# a clock nor compute a MAC that a server accepts at an arbitrary time, so only requests with a wrong value are sent.
# TODO: RFC 8945 4.3, 5.1, 5.2.3, 5.3, 5.3.1, 5.4: the request signed with the configured key and the current time (Time Signed, MAC),
# the signed responses and their MAC verification, BADTIME/BADTRUNC and TSIG on multi-message responses: Constraints, generators and
# converters never read the time, and no MAC this test setup could verify exists without it (todo 6), nearest <tsig_rr_wrong_mac>.
# ======================================================================================================================
<type_tsig> ::= b'\x00\xfa'                               # RFC 8945 4.2: TYPE 250 (TSIG)
<tsig_fixed> ::= <type_tsig> <class_any> <ttl_zero>       # RFC 8945 4.2: TYPE TSIG, CLASS ANY, TTL 0
<tsig_name_known> ::= <label>+ <root_label> := pick_name(DNS_TSIG_KEYS)      # a key name configured in the servers (target resource)
<tsig_name_unknown> ::= <label>{1,3} <root_label>                           # a key name no server has configured
<tsig_alg_sha256> ::= b'\x0bhmac-sha256\x00'              # RFC 8945 6: algorithm names, never compressed (RFC 8945 4.2)
<tsig_alg_sha1> ::= b'\x09hmac-sha1\x00'   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_alg_sha224> ::= b'\x0bhmac-sha224\x00'   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_alg_sha384> ::= b'\x0bhmac-sha384\x00'   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_alg_sha512> ::= b'\x0bhmac-sha512\x00'   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_alg_md5> ::= b'\x08hmac-md5\x07sig-alg\x03reg\x03int\x00'   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_alg_gss> ::= b'\x08gss-tsig\x00'   # RFC 8945 6: gss-tsig
<tsig_alg_sha256_128> ::= b'\x0fhmac-sha256-128\x00'   # RFC 8945 6: truncated to 128 bits
<tsig_alg_sha384_192> ::= b'\x0fhmac-sha384-192\x00'   # RFC 8945 6: truncated to 192 bits
<tsig_alg_sha512_256> ::= b'\x0fhmac-sha512-256\x00'   # RFC 8945 6: truncated to 256 bits
<tsig_mac_24> ::= b'\x00\x18' <byte>{24}   # RFC 8945 5.2.2.1: a truncated MAC (192 bits)
<tsig_alg_unknown> ::= <label>{1,2} <root_label>                            # an algorithm name that is not registered
<tsig_time> ::= <byte>{6}                                 # RFC 8945 4.2: Time Signed (48 bits); no valid time is available to the grammar
<tsig_fudge> ::= b'\x01\x2c'                              # Fudge 300 (RFC 8945 5.2.3)
<tsig_orig_id> ::= <u16>                                  # RFC 8945 4.2: Original ID (tied to the message ID below)
<tsig_error_zero> ::= <cnt_0>                             # RFC 8945 4.2: Error is zero in requests
<tsig_error_nonzero> ::= rb'[\x00-\xff]' rb'[\x01-\xff]'   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_other_none> ::= <cnt_0>                             # Other Len 0
<tsig_mac_32> ::= b'\x00\x20' <byte>{32}                  # MAC Size 32 (full HMAC-SHA256 output)
<tsig_mac_33> ::= b'\x00\x21' <byte>{33}                  # MAC Size 33 > hash length (RFC 8945 5.2.2.1)
<tsig_mac_4> ::= b'\x00\x04' <byte>{4}                    # MAC Size 4 < max(10, hash length/2) (RFC 8945 5.2.2.1)
<tsig_mac_16> ::= b'\x00\x10' <byte>{16}                  # MAC sizes equal to the hash length of each algorithm
<tsig_mac_20> ::= b'\x00\x14' <byte>{20}   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_mac_28> ::= b'\x00\x1c' <byte>{28}   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_mac_48> ::= b'\x00\x30' <byte>{48}   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_mac_64> ::= b'\x00\x40' <byte>{64}   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_tail> ::= <tsig_orig_id> <tsig_error_zero> <tsig_other_none>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rd_wrong_mac> ::= <cnt_61> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_tail> | <cnt_47> <tsig_alg_sha1> <tsig_time> <tsig_fudge> <tsig_mac_20> <tsig_tail> | <cnt_57> <tsig_alg_sha224> <tsig_time> <tsig_fudge> <tsig_mac_28> <tsig_tail> | <cnt_77> <tsig_alg_sha384> <tsig_time> <tsig_fudge> <tsig_mac_48> <tsig_tail> | <cnt_93> <tsig_alg_sha512> <tsig_time> <tsig_fudge> <tsig_mac_64> <tsig_tail> | <cnt_58> <tsig_alg_md5> <tsig_time> <tsig_fudge> <tsig_mac_16> <tsig_tail> | <cnt_58> <tsig_alg_gss> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_tail> | <cnt_49> <tsig_alg_sha256_128> <tsig_time> <tsig_fudge> <tsig_mac_16> <tsig_tail> | <cnt_57> <tsig_alg_sha384_192> <tsig_time> <tsig_fudge> <tsig_mac_24> <tsig_tail> | <cnt_65> <tsig_alg_sha512_256> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_tail> | <cnt_45> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_16> <tsig_tail> | <cnt_53> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_24> <tsig_tail>   # RFC 8945 5.2.2.1, 6: every registered algorithm identifier, with full and truncated MAC sizes   # RDLENGTH first (fixed per algorithm)
<tsig_rd_sha256> ::= <cnt_61> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_tail>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rd_unknown_alg> ::= <rdlen> <tsig_alg_unknown> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_orig_id> <tsig_error_zero> <tsig_other_none>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rd_mac_long> ::= <cnt_62> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_33> <tsig_orig_id> <tsig_error_zero> <tsig_other_none>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rd_mac_short> ::= <cnt_33> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_4> <tsig_orig_id> <tsig_error_zero> <tsig_other_none>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rd_error_set> ::= <cnt_61> <tsig_alg_sha256> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_orig_id> <tsig_error_nonzero> <tsig_other_none>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rd_alg_compressed> ::= <cnt_50> <pointer_zone> <tsig_time> <tsig_fudge> <tsig_mac_32> <tsig_orig_id> <tsig_error_zero> <tsig_other_none>   # RFC 8945 4.2: the Algorithm Name is not compressed (broken here)
<tsig_rr_alg_compressed> ::= <tsig_name_known> <tsig_fixed> <tsig_rd_alg_compressed>   # RFC 8945 4.2
<tsig_time_far> ::= b'\x00\x00\x00\x00\x00\x00' | b'\xff\xff\xff\xff\xff\xff'   # RFC 8945 5.2.3: a Time Signed far outside every Fudge window (no clock needed)
<tsig_mac_head_32> ::= b'\x00\x20'   # MAC Size 32
<tsig_mac_head_16> ::= b'\x00\x10'   # MAC Size 16: a truncated MAC (RFC 8945 5.2.2.1: at least max(10, hash length / 2))
<tsig_mac_val_32> ::= <byte>{32}   # the MAC itself (set by the equality below)
<tsig_mac_val_16> ::= <byte>{16}   # the truncated MAC
<tsig_rr_badtime> ::= <tsig_name_known> <tsig_fixed> <cnt_61> <tsig_alg_sha256> <tsig_time_far> <tsig_fudge> <tsig_mac_head_32> <tsig_mac_val_32> <tsig_tail>   # RFC 8945 5.2.3: valid key, valid MAC, Time Signed out of the window
<tsig_rr_trunc> ::= <tsig_name_known> <tsig_fixed> <cnt_45> <tsig_alg_sha256> <tsig_time_far> <tsig_fudge> <tsig_mac_head_16> <tsig_mac_val_16> <tsig_tail>   # RFC 8945 5.2.2.1: a permitted truncated MAC
<tsig_rr_unknown_key> ::= <tsig_name_unknown> <tsig_fixed> <tsig_rd_sha256>      # RFC 8945 5.2.1: unknown key -> NOTAUTH + BADKEY
<tsig_rr_unknown_alg> ::= <tsig_name_known> <tsig_fixed> <tsig_rd_unknown_alg>      # RFC 8945 5.2.1: unknown algorithm -> NOTAUTH + BADKEY
<tsig_rr_wrong_mac> ::= <tsig_name_known> <tsig_fixed> <tsig_rd_wrong_mac>          # RFC 8945 5.2.2: MAC does not verify -> NOTAUTH + BADSIG
<tsig_rr_mac_long> ::= <tsig_name_known> <tsig_fixed> <tsig_rd_mac_long>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rr_mac_short> ::= <tsig_name_known> <tsig_fixed> <tsig_rd_mac_short>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rr_error_set> ::= <tsig_name_known> <tsig_fixed> <tsig_rd_error_set>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<tsig_rr_class_in> ::= <tsig_name_known> <type_tsig> <class_in> <ttl_zero> <tsig_rd_sha256>   # RFC 8945 4.2: CLASS must be ANY
<tsig_rr_ttl_set> ::= <tsig_name_known> <type_tsig> <class_any> <ttl_nonzero> <tsig_rd_sha256>  # RFC 8945 4.2: TTL must be 0
<tsig_rr_truncated> ::= <tsig_name_known> <tsig_fixed> <cnt_4> <byte>{4}                 # RFC 8945 5.2: a TSIG RR that cannot be interpreted -> FORMERR
# RFC 1035 4.1.3: RDLENGTH of every TSIG RR we send is the length of its RDATA
where forall <t> in <tsig_rd_unknown_alg>: <t>.<rdlen> == rest_len(<t>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)

# --- requests (RFC 8945 5.1: a TSIG-signed request has exactly one TSIG RR, last in the additional section) ---
<hdr_q> ::= <h_id> <flags_query>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_unknown_key> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_unknown_key>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_unknown_alg> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_unknown_alg>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_wrong_mac> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_wrong_mac>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_update_tsig_unknown_key> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_1> <zone_entry> <upd_name_target> <sb_plain> <tsig_rr_unknown_key>      # RFC 3007 2: a secure update carries TSIG
<req_tsig_mac_long> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_mac_long>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_mac_short> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_mac_short>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_two> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_2> <question_plain> <tsig_rr_wrong_mac> <tsig_rr_wrong_mac>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_not_last> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_2> <question_plain> <tsig_rr_wrong_mac> <opt_head> <opt_body_none>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_error_set> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_error_set>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_class_in> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_class_in>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_truncated> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_truncated>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<req_tsig_alg_compressed> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_alg_compressed>   # RFC 8945 4.2: Algorithm Name compressed
<req_tsig_badtime> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_badtime>   # RFC 8945 5.2.3: BADTIME request
<req_tsig_trunc> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_trunc>   # RFC 8945 5.2.2.1: truncated MAC
<req_tsig_ttl_set> ::= <hdr_q> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <tsig_rr_ttl_set>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
# RFC 8945 4.2: Original ID is the ID of the request
where forall <m> in <req_tsig_unknown_key>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_unknown_alg>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_wrong_mac>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_mac_long>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_mac_short>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_two>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_not_last>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_error_set>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_class_in>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_tsig_alg_compressed>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 4.2
where forall <m> in <req_tsig_badtime>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 4.2
where forall <m> in <req_tsig_trunc>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 4.2
where forall <m> in <req_tsig_badtime>: <m>..<tsig_mac_val_32> == tsig_mac(<m>)   # RFC 8945 4.3.3, 5.1: the MAC over the message and the TSIG variables, with the configured secret
where forall <m> in <req_tsig_trunc>: <m>..<tsig_mac_val_16> == tsig_mac(<m>)   # RFC 8945 5.2.2.1
where forall <m> in <req_tsig_ttl_set>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
where forall <m> in <req_update_tsig_unknown_key>: <m>..<tsig_orig_id> == message_id(<m>)   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<ex_tsig_unknown_key> ::= <Client:req_tsig_unknown_key> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_unknown_alg> ::= <Client:req_tsig_unknown_alg> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_wrong_mac> ::= <Client:req_tsig_wrong_mac> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_update_tsig_unknown_key> ::= <Client:req_update_tsig_unknown_key> <update_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_mac_long> ::= <Client:req_tsig_mac_long> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_mac_short> ::= <Client:req_tsig_mac_short> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_two> ::= <Client:req_tsig_two> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_not_last> ::= <Client:req_tsig_not_last> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_error_set> ::= <Client:req_tsig_error_set> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_class_in> ::= <Client:req_tsig_class_in> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_truncated> ::= <Client:req_tsig_truncated> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_ttl_set> ::= <Client:req_tsig_ttl_set> <query_or_silence>   # RFC 8945 5.2: a server that implements TSIG answers (checked once TSIG support was shown); until then every reply and silence is accepted
<ex_tsig_alg_compressed> ::= <Client:req_tsig_alg_compressed> <query_or_silence>   # RFC 8945 4.2: no reaction is mandatory
<ex_tsig_badtime> ::= <Client:req_tsig_badtime> <query_or_silence>   # RFC 8945 5.2.3
<ex_tsig_trunc> ::= <Client:req_tsig_trunc> <query_or_silence>   # RFC 8945 5.2.2.1
<exchange_tsig> ::= <ex_tsig_unknown_key> | <ex_tsig_unknown_alg> | <ex_tsig_wrong_mac> | <ex_update_tsig_unknown_key> | <ex_tsig_badtime> | <ex_tsig_trunc>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
<exchange_tsig_violation> ::= <ex_tsig_truncated> | <ex_tsig_mac_long> | <ex_tsig_mac_short> | <ex_tsig_two> | <ex_tsig_not_last> | <ex_tsig_error_set> | <ex_tsig_class_in> | <ex_tsig_ttl_set> | <ex_tsig_alg_compressed>   # RFC 8945 (transaction authentication), RFC 3007 (secure update)
# What a server that implements TSIG MUST answer (RFC 8945 5.2, 5.2.1, 5.2.2, 5.2.2.1, 5.3.2): checked once the session showed TSIG support.
# BADKEY (17) is the answer whenever the request's algorithm is not the one the key is configured with (the setup names only the keys).
where forall <e> in <ex_tsig_unknown_key>: tsig_notauth_ok(<e>, (17,))   # RFC 8945 5.2.1
where forall <e> in <ex_tsig_unknown_alg>: tsig_notauth_ok(<e>, (17,))   # RFC 8945 5.2.1
where forall <e> in <ex_tsig_wrong_mac>: tsig_notauth_ok(<e>, (16, 17, 22))   # RFC 8945 5.2.1, 5.2.2, 5.2.2.1: BADSIG, BADKEY, or BADTRUNC when the truncated MAC is too short for the policy
where forall <e> in <ex_update_tsig_unknown_key>: tsig_notauth_ok(<e>, (17,))   # RFC 8945 5.2.1
where forall <e> in <ex_tsig_badtime>: tsig_badtime_ok(<e>, (18,))   # RFC 8945 5.2.3
where forall <e> in <ex_tsig_trunc>: tsig_badtime_ok(<e>, (18, 22))   # RFC 8945 5.2.2.1, 5.2.3, 5.2.4
where forall <e> in <ex_tsig_truncated>: tsig_formerr_ok(<e>)   # RFC 8945 5.2
where forall <e> in <ex_tsig_mac_long>: tsig_formerr_ok(<e>, True)   # RFC 8945 5.2.2.1
where forall <e> in <ex_tsig_mac_short>: tsig_formerr_ok(<e>, True)   # RFC 8945 5.2.2.1
where forall <e> in <ex_tsig_two>: tsig_formerr_ok(<e>)   # RFC 8945 5.2
where forall <e> in <ex_tsig_not_last>: tsig_formerr_ok(<e>)   # RFC 8945 5.2

# ======================================================================================================================
# CATALOG ZONES -- RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
# Every property is replaced (RRset deleted, then added) so that the single-RR requirements of the RFC hold.
# ======================================================================================================================
<qname_catalog> ::= <label>+ <root_label> := pick_name(DNS_CATALOG_ZONES)            # the catalog zone (target resource)
<zone_entry_catalog> ::= <qname_catalog> <type_soa> <class_in>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_label_version> ::= b'\x07version'                    # RFC 9432 4.2.1: version.$CATZ
<cat_label_zones> ::= b'\x05zones'                        # RFC 9432 4.1: <unique-N>.zones.$CATZ
<cat_label_coo> ::= b'\x03coo'                            # RFC 9432 4.3.1: coo.<unique-N>.zones.$CATZ
<cat_label_group> ::= b'\x05group'                        # RFC 9432 4.3.2: group.<unique-N>.zones.$CATZ
<cat_label_ext> ::= b'\x03ext'                            # RFC 9432 4.4: custom properties below "ext"
<cat_id> ::= <label> := pick_label(DNS_CATALOG_IDS)       # the unique label of a member zone (target resource)
<cat_id_first> ::= <label> := pick_label(DNS_CATALOG_IDS[:1])   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_id_second> ::= <label> := pick_label(DNS_CATALOG_IDS[1:2])   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_zone_label> ::= <label>{1,2}                              # RFC 9432 4.4: a property prefix of one or more labels   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_version> ::= <cat_label_version> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_member> ::= <cat_id> <cat_label_zones> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_first> ::= <cat_id_first> <cat_label_zones> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_second> ::= <cat_id_second> <cat_label_zones> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_coo_first> ::= <cat_label_coo> <cat_id_first> <cat_label_zones> <pointer_zone>
<cat_name_coo_second> ::= <cat_label_coo> <cat_id_second> <cat_label_zones> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_group> ::= <cat_label_group> <cat_id> <cat_label_zones> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_name_ext> ::= <cat_zone_label> <cat_label_ext> <pointer_zone> | <cat_zone_label> <cat_label_ext> <cat_id> <cat_label_zones> <pointer_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_member_zone> ::= <label>{1,2} <root_label>           # a member zone name
<cat_clash_zone> ::= <label>+ <root_label> := pick_name(DNS_CATALOG_CLASH)   # one name two members use (RFC 9432 5.2)
<cat_txt_2> ::= b'\x012'                                  # RFC 9432 4.2.1: the version TXT value is "2"
<cat_del_version> ::= <cat_name_version> <type_txt> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_version> ::= <cat_name_version> <type_txt> <class_in> <ttl> <cnt_2> <cat_txt_2>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_del_member> ::= <cat_name_member> <type_ptr> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_member_first> ::= <cat_name_first> <type_ptr> <class_in> <ttl> <rdlen> <cat_member_zone>      # RFC 9432 4.1: a single PTR per member (the name the delete before it names)
<cat_add_member_second> ::= <cat_name_second> <type_ptr> <class_in> <ttl> <rdlen> <cat_member_zone>      # RFC 9432 4.1: a single PTR per member (the name the delete before it names)
<cat_del_first> ::= <cat_name_first> <type_ptr> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_first> ::= <cat_name_first> <type_ptr> <class_in> <ttl> <rdlen> <cat_clash_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_del_second> ::= <cat_name_second> <type_ptr> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_second> ::= <cat_name_second> <type_ptr> <class_in> <ttl> <rdlen> <cat_clash_zone>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_del_coo_first> ::= <cat_name_coo_first> <type_ptr> <class_any> <ttl_zero> <cnt_0>
<cat_del_coo_second> ::= <cat_name_coo_second> <type_ptr> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_coo_first> ::= <cat_name_coo_first> <type_ptr> <class_in> <ttl> <rdlen> <cat_member_zone>            # RFC 9432 4.3.1: single PTR
<cat_add_coo_second> ::= <cat_name_coo_second> <type_ptr> <class_in> <ttl> <rdlen> <cat_member_zone>            # RFC 9432 4.3.1: single PTR
<cat_del_group> ::= <cat_name_group> <type_txt> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_group> ::= <cat_name_group> <type_txt> <class_in> <ttl> <rdlen> <rdata_txt_s>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_del_ext> ::= <cat_name_ext> <type_txt> <class_any> <ttl_zero> <cnt_0>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<cat_add_ext> ::= <cat_name_ext> <type_txt> <class_in> <ttl> <rdlen> <rdata_txt_s>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
where forall <p> in <cat_add_member_first>: <p>.<rdlen> == last_len(<p>)
where forall <p> in <cat_add_member_second>: <p>.<rdlen> == last_len(<p>)   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
where forall <p> in <cat_add_first>: <p>.<rdlen> == last_len(<p>)   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
where forall <p> in <cat_add_second>: <p>.<rdlen> == last_len(<p>)   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
where forall <p> in <cat_add_coo_first>: <p>.<rdlen> == last_len(<p>)
where forall <p> in <cat_add_coo_second>: <p>.<rdlen> == last_len(<p>)   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
where forall <p> in <cat_add_group>: <p>.<rdlen> == last_len(<p>)   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
where forall <p> in <cat_add_ext>: <p>.<rdlen> == last_len(<p>)   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<req_update_cat_version> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_version> <cat_add_version>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<req_update_cat_member> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_first> <cat_add_member_first> | <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_second> <cat_add_member_second>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<req_update_cat_remove> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_catalog> <cat_del_member>              # RFC 9432 5.3: member zone removal
<req_update_cat_clash> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_4> <cnt_0> <zone_entry_catalog> <cat_del_first> <cat_add_first> <cat_del_second> <cat_add_second>   # RFC 9432 5.2: name clash
<req_update_cat_rename> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_3> <cnt_0> <zone_entry_catalog> <cat_del_first> <cat_del_second> <cat_add_second>   # RFC 9432 5.4: member node name change
<req_update_cat_coo> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_coo_first> <cat_add_coo_first> | <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_coo_second> <cat_add_coo_second>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<req_update_cat_group> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_group> <cat_add_group>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<req_update_cat_group_more> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_catalog> <cat_add_group>   # RFC 9432 4.3.2: a member has more than one group property (an RRset of several TXT RRs)
<req_update_cat_ext> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry_catalog> <cat_del_ext> <cat_add_ext>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
<ex_update_catalog> ::= <Client:req_update_cat_version> <Server:resp_update> | <Client:req_update_cat_member> <Server:resp_update> | <Client:req_update_cat_remove> <Server:resp_update> | <Client:req_update_cat_clash> <Server:resp_update> | <Client:req_update_cat_rename> <Server:resp_update> | <Client:req_update_cat_coo> <Server:resp_update> | <Client:req_update_cat_group> <Server:resp_update> | <Client:req_update_cat_ext> <Server:resp_update> | <Client:req_update_cat_group_more> <Server:resp_update>   # RFC 9432: the catalog zone is built by UPDATE (a catalog producer's zone content)
# ======================================================================================================================
# MORE REQUESTS THAT BREAK A MANDATORY REQUIREMENT -- generated by tools/gen_viol.py, one nonterminal each.
# Where the spec defines no reaction, every reply is accepted, and the silence too (timer <wait_start>); the session goes on in <idle>.
# ======================================================================================================================
<hdr_axfr> ::= <h_id> <f1_query_rd0> <f2_request>   # RFC 5936 2.1.1: header values of an AXFR query
<axfr_rr_junk> ::= <pointer_zone> <type_a> <class_in> <ttl_zero> <cnt_4> <rdata_a>   # an RR where an AXFR query has none
<zone_entry_axfr_bad> ::= <qname_random> <type_axfr> <class_in> | <qname_zone> <type_axfr> <class_ch>   # RFC 5936 2.1.2: QNAME is the zone, QCLASS the zone's class
<f1_axfr_opcode> ::= <f1_query_op1> | <f1_query_op2> | <f1_query_op3> | <f1_query_op4> | <f1_query_op5>   # RFC 5936 2.1.1: OPCODE of an AXFR query is zero
<f2_axfr_rcode> ::= rb'[\x01-\x0f]'   # RFC 5936 2.1.1: RCODE of an AXFR query is zero
<req_axfr_qr1> ::= <h_id> b'\x80' <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr>   # RFC 5936 2.1.1: QR of an AXFR query is 0
<ex_axfr_qr1> ::= <Client:req_axfr_qr1> <query_or_silence>   # RFC 5936 2.1.1: QR of an AXFR query is 0: no reaction is mandatory, any reply or silence
<req_axfr_opcode> ::= <h_id> <f1_axfr_opcode> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr>   # RFC 5936 2.1.1: OPCODE of an AXFR query is 0
<ex_axfr_opcode> ::= <Client:req_axfr_opcode> <opany_or_silence>   # RFC 5936 2.1.1: no reaction is mandatory: any reply (with the OPCODE it was sent with), or silence
<opany_or_silence> ::= <Server:resp_op_any> | <TimerControl:wait_start> <opany_late>   # RFC 1035 4.2.1
<opany_late> ::= <Server:resp_op_any> <TimerControl:wait_cancel> | <TimerEvent:wait_expired>   # RFC 1035 4.2.1
<req_axfr_rcode> ::= <h_id> <f1_query_rd0> <f2_axfr_rcode> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr>   # RFC 5936 2.1.1: RCODE of an AXFR query is 0
<ex_axfr_rcode> ::= <Client:req_axfr_rcode> <query_or_silence>   # RFC 5936 2.1.1: RCODE of an AXFR query is 0: no reaction is mandatory, any reply or silence
<req_axfr_qd_two> ::= <hdr_axfr> <cnt_2> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr> <zone_entry_axfr>   # RFC 5936 2.1.1: QDCOUNT of an AXFR query is 1
<ex_axfr_qd_two> ::= <Client:req_axfr_qd_two> <query_or_silence>   # RFC 5936 2.1.1: QDCOUNT of an AXFR query is 1: no reaction is mandatory, any reply or silence
<req_axfr_answer> ::= <hdr_axfr> <qd_one> <cnt_1> <cnt_0> <cnt_0> <zone_entry_axfr> <axfr_rr_junk>   # RFC 5936 2.1.1, 2.1.3: ANCOUNT is 0, the Answer section is empty
<ex_axfr_answer> ::= <Client:req_axfr_answer> <query_or_silence>   # RFC 5936 2.1.1, 2.1.3: ANCOUNT is 0, the Answer section is empty: no reaction is mandatory, any reply or silence
<req_axfr_authority> ::= <hdr_axfr> <qd_one> <cnt_0> <cnt_1> <cnt_0> <zone_entry_axfr> <axfr_rr_junk>   # RFC 5936 2.1.1, 2.1.4: NSCOUNT is 0, the Authority section is empty
<ex_axfr_authority> ::= <Client:req_axfr_authority> <query_or_silence>   # RFC 5936 2.1.1, 2.1.4: NSCOUNT is 0, the Authority section is empty: no reaction is mandatory, any reply or silence
<req_axfr_z> ::= <h_id> <f1_query_rd0> <f2_request_z> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr>   # RFC 5936 2.1.1: the Z bit of an AXFR query is 0
<ex_axfr_z> ::= <Client:req_axfr_z> <query_or_silence>   # RFC 5936 2.1.1: the Z bit of an AXFR query is 0: no reaction is mandatory, any reply or silence
<req_axfr_arcount> ::= <hdr_axfr> <qd_one> <cnt_0> <cnt_0> <cnt_1> <zone_entry_axfr>   # RFC 5936 2.1.1: ARCOUNT is the number of RRs in the Additional section
<ex_axfr_arcount> ::= <Client:req_axfr_arcount> <query_or_silence>   # RFC 5936 2.1.1: ARCOUNT is the number of RRs in the Additional section: no reaction is mandatory, any reply or silence
<req_axfr_question> ::= <hdr_axfr> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_axfr_bad>   # RFC 5936 2.1.2: the Question names the zone, AXFR and the zone's class
<ex_axfr_question> ::= <Client:req_axfr_question> <query_or_silence>   # RFC 5936 2.1.2: the Question names the zone, AXFR and the zone's class: no reaction is mandatory, any reply or silence
<req_axfr_opt_retry> ::= <hdr_axfr> <qd_one> <cnt_0> <cnt_0> <cnt_1> <zone_entry_axfr> <opt_head> <opt_body_none>   # RFC 5936 2.1.5: a retried AXFR query omits the OPT RR once the server showed it has no EDNS0 (the request is a violation only then)
<ex_axfr_opt_retry> ::= <Client:req_axfr_opt_retry> <query_or_silence>   # RFC 5936 2.1.5: a retried AXFR query omits the OPT RR once the server showed it has no EDNS0 (the request is a violation only then): no reaction is mandatory, any reply or silence
<ptr_bad> ::= b'\xc0\x0c' | b'\xc0\xff' | b'\xc3\xff'   # RFC 1035 4.1.4: a pointer to itself, forward, beyond the message (a pointer points to a prior occurrence)
<req_bad_pointer> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_0> <ptr_bad> <qtype_query> <qclass>   # RFC 1035 4.1.4: a compression pointer points to a prior occurrence of a name
<ex_bad_pointer> ::= <Client:req_bad_pointer> <query_or_silence>   # RFC 1035 4.1.4: a compression pointer points to a prior occurrence of a name: no reaction is mandatory, any reply or silence
<byte_nibble_bad> ::= rb'[\x01-\x0f\x11-\x1f\x21-\x2f\x31-\x3f\x41-\x4f\x51-\x5f\x61-\x6f\x71-\x7f\x81-\x8f\x91-\x9f\xa1-\xaf\xb1-\xbf\xc1-\xcf\xd1-\xdf\xe1-\xef\xf1-\xff]'   # last ADDRESS octet of a /20 with bits set beyond the prefix
<ecs_opt_bad> ::= <cnt_12> <code_ecs> <cnt_8> <ecs_fam_v4> <pfx_24> <pfx_0> <byte>{4} | <cnt_10> <code_ecs> <cnt_6> <ecs_fam_v4> <pfx_24> <pfx_0> <byte>{2} | <cnt_11> <code_ecs> <cnt_7> <ecs_fam_v4> <pfx_20> <pfx_0> <byte> <byte> <byte_nibble_bad>   # RFC 7871 6: ADDRESS with too many octets, too few, or bits beyond SOURCE PREFIX-LENGTH
<req_ecs_bad_addr> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <ecs_opt_bad>   # RFC 7871 6: ADDRESS is truncated to SOURCE PREFIX-LENGTH bits and zero-padded (the server SHOULD answer FORMERR)
<ex_ecs_bad_addr> ::= <Client:req_ecs_bad_addr> <query_or_silence>   # RFC 7871 6: ADDRESS is truncated to SOURCE PREFIX-LENGTH bits and zero-padded (the server SHOULD answer FORMERR): no reaction is mandatory, any reply or silence
<opt_body_padding_two> ::= <cnt_8> <code_padding> <cnt_0> <code_padding> <cnt_0>   # RFC 7830 3: two Padding options
<req_edns_padding_two> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <opt_body_padding_two>   # RFC 7830 3: Padding occurs at most once per OPT RR
<ex_edns_padding_two> ::= <Client:req_edns_padding_two> <query_or_silence>   # RFC 7830 3: Padding occurs at most once per OPT RR: no reaction is mandatory, any reply or silence
<req_query_resinfo_rd1> ::= <h_id> <f1_query_rd1> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_resinfo> <type_resinfo> <class_in>   # RFC 9606 5: a RESINFO query has RD=0 (broken)
<ex_query_resinfo_rd1> ::= <Client:req_query_resinfo_rd1> <query_or_silence>   # RFC 9606 5: no reaction is mandatory
<ttl_top_bit> ::= rb'[\x80-\xff]' <byte>{3}   # RFC 2181 8: a TTL with the most significant bit set
<host_bad> ::= <label>+ <root_label> := pick_name(DNS_BAD_TARGETS)   # an alias or a name without address records (target resource)
<host_noaddr> ::= <label>+ <root_label> := pick_name(DNS_NOADDR_NAMES)   # a name without address records (target resource)
<dname_owner> ::= <label>+ <root_label> := pick_name(DNS_DNAME_OWNERS)   # the owner of a DNAME RR (target resource)
<deleg_owner> ::= <label>+ <root_label> := pick_name(DNS_DELEGATIONS)   # a delegation point: owner of NS RRs below the apex (target resource)
<alias_owner> ::= <label>+ <root_label> := pick_name(DNS_ALIAS_NAMES)   # a CNAME owner (target resource)
<sb_a_ttl_top> ::= <type_a> <class_in> <ttl_top_bit> <cnt_4> <rdata_a>   # RFC 2181 8: TTL with the sign bit set
<req_update_ttl_top> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_a_ttl_top>   # RFC 2181 8: the most significant bit of the TTL is zero
<ex_update_ttl_top> ::= <Client:req_update_ttl_top> <update_or_silence>   # RFC 2181 8: the most significant bit of the TTL is zero: no reaction is mandatory, any reply or silence
<sb_a_rdlen_bad> ::= <type_a> <class_in> <ttl> <cnt_3> <rdata_a>   # RFC 1035 4.1.3: RDLENGTH differs from the length of the RDATA
<req_update_rdlen_bad> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_a_rdlen_bad>   # RFC 1035 4.1.3: RDLENGTH is the length of the RDATA
<ex_update_rdlen_bad> ::= <Client:req_update_rdlen_bad> <update_or_silence>   # RFC 1035 4.1.3: RDLENGTH is the length of the RDATA: no reaction is mandatory, any reply or silence
<rdata_ptr_bad> ::= <host_bad>
<rdata_ns_bad> ::= <host_bad>
<rdata_mx_bad> ::= <u16> <host_bad>
<rdata_srv_bad> ::= <u16> <u16> <u16> <host_bad>
<rdata_kx_bad> ::= <u16> <host_noaddr>
<rdata_kx_compressed> ::= <u16> <pointer_zone>   # RFC 2230 3.1: the KX RDATA is compressed (broken)
<rdata_ipseckey_compressed> ::= <byte> <ipsec_gw_name> <ipsec_alg_0> <pointer_zone>   # RFC 4025 2.5: the gateway name is compressed (broken)
<rdata_dname_compressed> ::= <pointer_zone>   # RFC 6672 2.5: the DNAME target is compressed (broken)
<sb_ptr_bad> ::= <type_ptr> <class_in> <ttl> <rdlen> <rdata_ptr_bad>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_ptr_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_ns_bad> ::= <type_ns> <class_in> <ttl> <rdlen> <rdata_ns_bad>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_ns_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_mx_bad> ::= <type_mx> <class_in> <ttl> <rdlen> <rdata_mx_bad>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_mx_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_srv_bad> ::= <type_srv> <class_in> <ttl> <rdlen> <rdata_srv_bad>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_srv_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_kx_bad> ::= <type_kx> <class_in> <ttl> <rdlen> <rdata_kx_bad>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_kx_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_kx_compressed> ::= <type_kx> <class_in> <ttl> <rdlen> <rdata_kx_compressed>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_kx_compressed>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_ipseckey_compressed> ::= <type_ipseckey> <class_in> <ttl> <rdlen> <rdata_ipseckey_compressed>   # RFC 1035 3.3, RFC 2181 10, RFC 2782, RFC 2230, RFC 4025
where forall <p> in <sb_ipseckey_compressed>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_dname_compressed> ::= <type_dname> <class_in> <ttl> <rdlen> <rdata_dname_compressed>   # RFC 6672 2.5
where forall <p> in <sb_dname_compressed>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_ptr_alias> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_ptr_bad>   # RFC 2181 10.2: the PTR target is no alias
<ex_update_ptr_alias> ::= <Client:req_update_ptr_alias> <update_or_silence>   # RFC 2181 10.2: the PTR target is no alias: no reaction is mandatory, any reply or silence
<req_update_ns_alias> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_ns_bad>   # RFC 2181 10.3: the NS target is no alias and has address records
<ex_update_ns_alias> ::= <Client:req_update_ns_alias> <update_or_silence>   # RFC 2181 10.3: the NS target is no alias and has address records: no reaction is mandatory, any reply or silence
<req_update_mx_alias> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_mx_bad>   # RFC 2181 10.3: the MX exchange is no alias
<ex_update_mx_alias> ::= <Client:req_update_mx_alias> <update_or_silence>   # RFC 2181 10.3: the MX exchange is no alias: no reaction is mandatory, any reply or silence
<req_update_srv_target> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_srv_bad>   # RFC 2782: the SRV target has address records and is no alias
<ex_update_srv_target> ::= <Client:req_update_srv_target> <update_or_silence>   # RFC 2782: the SRV target has address records and is no alias: no reaction is mandatory, any reply or silence
<req_update_kx_noaddr> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_kx_bad>   # RFC 2230 3: the KX exchanger has a CNAME, A or AAAA record
<ex_update_kx_noaddr> ::= <Client:req_update_kx_noaddr> <update_or_silence>   # RFC 2230 3: the KX exchanger has a CNAME, A or AAAA record: no reaction is mandatory, any reply or silence
<req_update_kx_compressed> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_kx_compressed>   # RFC 2230 3.1: the KX RDATA is not compressed
<ex_update_kx_compressed> ::= <Client:req_update_kx_compressed> <update_or_silence>   # RFC 2230 3.1: the KX RDATA is not compressed: no reaction is mandatory, any reply or silence
<req_update_dname_compressed> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_new> <sb_dname_compressed>   # RFC 6672 2.5: the DNAME target is not compressed
<ex_update_dname_compressed> ::= <Client:req_update_dname_compressed> <update_or_silence>   # RFC 6672 2.5: the DNAME target is not compressed: no reaction is mandatory, any reply or silence
<req_update_ipseckey_compressed> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_ipseckey_compressed>   # RFC 4025 2.5: the IPSECKEY gateway name is not compressed
<ex_update_ipseckey_compressed> ::= <Client:req_update_ipseckey_compressed> <update_or_silence>   # RFC 4025 2.5: the IPSECKEY gateway name is not compressed: no reaction is mandatory, any reply or silence
<up_dname_ns> ::= <deleg_owner> <sb_dname>   # RFC 6672 2.3: a DNAME at the owner of NS RRs below the apex (broken)
where forall <p> in <up_dname_ns>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_dname_ns>: <p>..<rdlen> == last_len(<p>.<sb_dname>)   # RFC 1035 4.1.3
<req_update_dname_at_ns> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_dname_ns>   # RFC 6672 2.3: DNAME does not coexist with NS below the apex
<ex_update_dname_at_ns> ::= <Client:req_update_dname_at_ns> <update_or_silence>   # RFC 6672 2.3: DNAME does not coexist with NS below the apex: no reaction is mandatory, any reply or silence
<up_below_dname> ::= <label> <dname_owner> <sb_plain>   # RFC 6672 2.4: an RR below a DNAME owner (broken)
where forall <p> in <up_below_dname>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
<req_update_below_dname> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_below_dname>   # RFC 6672 2.4: no RRs exist below the owner of a DNAME
<ex_update_below_dname> ::= <Client:req_update_below_dname> <update_or_silence>   # RFC 6672 2.4: no RRs exist below the owner of a DNAME: no reaction is mandatory, any reply or silence
<up_csync_nonapex> ::= <upd_name_new> <sb_csync>   # RFC 7477 3: CSYNC at a name that is no zone apex (broken)
where forall <p> in <up_csync_nonapex>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_csync_nonapex>: <p>..<rdlen> == last_len(<p>.<sb_csync>)   # RFC 1035 4.1.3
<req_update_csync_nonapex> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_csync_nonapex>   # RFC 7477 3: a CSYNC RR is published at the child zone apex
<ex_update_csync_nonapex> ::= <Client:req_update_csync_nonapex> <update_or_silence>   # RFC 7477 3: a CSYNC RR is published at the child zone apex: no reaction is mandatory, any reply or silence
<rdata_csync_badflags> ::= <u32> b'\x00' rb'[\x04-\xff]' b'\x00\x01' rb'[\x01-\xff]'   # RFC 7477 2.1.1.2: undefined flag bits set (broken)
<sb_csync_badflags> ::= <type_csync> <class_in> <ttl> <rdlen> <rdata_csync_badflags>   # RFC 7477 2.1.1.2
where forall <p> in <sb_csync_badflags>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_csync_flags> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_zone> <sb_csync_badflags>   # RFC 7477 2.1.1.2: undefined CSYNC flag bits are zero
<ex_update_csync_flags> ::= <Client:req_update_csync_flags> <update_or_silence>   # RFC 7477 2.1.1.2: undefined CSYNC flag bits are zero: no reaction is mandatory, any reply or silence
<rdata_uri_empty> ::= <u16> <u16>   # RFC 7553 4.4: empty Target (broken)
<sb_uri_empty> ::= <type_uri> <class_in> <ttl> <cnt_4> <rdata_uri_empty>   # RFC 7553 4.5
<req_update_uri_empty> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_uri_empty>   # RFC 7553 4.4, 4.5: the URI Target is not empty
<ex_update_uri_empty> ::= <Client:req_update_uri_empty> <update_or_silence>   # RFC 7553 4.4, 4.5: the URI Target is not empty: no reaction is mandatory, any reply or silence
<rdata_caa_flags_bad> ::= rb'[\x01-\x7f]' <caa_tag_issue> <byte>{0,6}   # RFC 8659 4.1.1: reserved flag bits set (broken)
<rdata_caa_taglen0> ::= b'\x00\x00' <byte>{0,6}   # RFC 8659 4.1.1: tag length 0 (broken)
<rdata_caa_tagchars> ::= b'\x00\x03' rb'[\x00-\x2f\x3a-\x40\x5b-\x60\x7b-\xff]' <alnum>{2} <byte>{0,6}   # RFC 8659 4.1.1: a tag character that is no letter or digit (broken)
<sb_caa_flags_bad> ::= <type_caa> <class_in> <ttl> <rdlen> <rdata_caa_flags_bad>   # RFC 8659 4.1
where forall <p> in <sb_caa_flags_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_caa_taglen0> ::= <type_caa> <class_in> <ttl> <rdlen> <rdata_caa_taglen0>   # RFC 8659 4.1
where forall <p> in <sb_caa_taglen0>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_caa_tagchars> ::= <type_caa> <class_in> <ttl> <rdlen> <rdata_caa_tagchars>   # RFC 8659 4.1
where forall <p> in <sb_caa_tagchars>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_caa_flags> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_caa_flags_bad>   # RFC 8659 4.1.1: reserved CAA flag bits are cleared
<ex_update_caa_flags> ::= <Client:req_update_caa_flags> <update_or_silence>   # RFC 8659 4.1.1: reserved CAA flag bits are cleared: no reaction is mandatory, any reply or silence
<req_update_caa_taglen0> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_caa_taglen0>   # RFC 8659 4.1.1: the CAA tag length is at least 1
<ex_update_caa_taglen0> ::= <Client:req_update_caa_taglen0> <update_or_silence>   # RFC 8659 4.1.1: the CAA tag length is at least 1: no reaction is mandatory, any reply or silence
<req_update_caa_tagchars> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_caa_tagchars>   # RFC 8659 4.1.1: a CAA tag has only ASCII letters and digits
<ex_update_caa_tagchars> ::= <Client:req_update_caa_tagchars> <update_or_silence>   # RFC 8659 4.1.1: a CAA tag has only ASCII letters and digits: no reaction is mandatory, any reply or silence
<rdata_zonemd_trunc> ::= <u32> <zonemd_scheme_simple> <zonemd_hash_sha384> <byte>{12,47} | <u32> <zonemd_scheme_simple> <zonemd_hash_sha512> <byte>{12,63}   # RFC 8976 2.2.3: a truncated digest (broken)
<rdata_zonemd_short> ::= <u32> <zonemd_scheme_simple> <zonemd_hash_sha384> <byte>{0,11}   # RFC 8976 2.2.4: a Digest shorter than 12 octets (broken)
<sb_zonemd_trunc> ::= <type_zonemd> <class_in> <ttl> <rdlen> <rdata_zonemd_trunc>   # RFC 8976 2.2
where forall <p> in <sb_zonemd_trunc>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<sb_zonemd_short> ::= <type_zonemd> <class_in> <ttl> <rdlen> <rdata_zonemd_short>   # RFC 8976 2.2
where forall <p> in <sb_zonemd_short>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_zonemd_trunc> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_zone> <sb_zonemd_trunc>   # RFC 8976 2.2.3: SHA384/SHA512 digests are not truncated
<ex_update_zonemd_trunc> ::= <Client:req_update_zonemd_trunc> <update_or_silence>   # RFC 8976 2.2.3: SHA384/SHA512 digests are not truncated: no reaction is mandatory, any reply or silence
<req_update_zonemd_short> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_zone> <sb_zonemd_short>   # RFC 8976 2.2.4: the Digest is at least 12 octets
<ex_update_zonemd_short> ::= <Client:req_update_zonemd_short> <update_or_silence>   # RFC 8976 2.2.4: the Digest is at least 12 octets: no reaction is mandatory, any reply or silence
<type_nxt> ::= b'\x00\x1e'   # RFC 3007 3.1.1: NXT (type 30)
<sb_nxt> ::= <type_nxt> <class_in> <ttl> <rdlen> <rdata_null_s>   # RFC 3007 3.1.1
where forall <p> in <sb_nxt>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_nxt_add> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_nxt>   # RFC 3007 3.1.1: NXT RRs are not created by dynamic update
<ex_update_nxt_add> ::= <Client:req_update_nxt_add> <update_or_silence>   # RFC 3007 3.1.1: NXT RRs are not created by dynamic update: no reaction is mandatory, any reply or silence
<req_update_nxt_delete> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_target> <type_nxt> <class_any> <ttl_zero> <cnt_0>   # RFC 3007 3.1.1: NXT RRs are not deleted by dynamic update
<ex_update_nxt_delete> ::= <Client:req_update_nxt_delete> <update_or_silence>   # RFC 3007 3.1.1: NXT RRs are not deleted by dynamic update: no reaction is mandatory, any reply or silence
<up_add_soa_old> ::= <upd_name_zone> <sb_soa>   # RFC 2136 4.2: the serial does not increase (broken)
<up_add_soa_zero> ::= <upd_name_zone> <sb_soa>   # RFC 2136 4.2: the serial is zero (broken)
where forall <p> in <up_add_soa_old>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_add_soa_old>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # RFC 1035 4.1.3
where forall <p> in <up_add_soa_old>: <p>..<soa_serial> == older_update_serial(<p>)   # RFC 2136 4.2
where forall <p> in <up_add_soa_zero>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_add_soa_zero>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # RFC 1035 4.1.3
where forall <p> in <up_add_soa_zero>: <p>..<soa_serial> == zero_serial(<p>)   # RFC 2136 4.2
<req_update_soa_old> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_dep> <up_add_soa_old>   # RFC 2136 4.2: the SOA SERIAL changes in a positive direction
<ex_update_soa_old> ::= <Client:req_update_soa_old> <update_or_silence>   # RFC 2136 4.2: the SOA SERIAL changes in a positive direction: no reaction is mandatory, any reply or silence
<req_update_soa_zero> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_add_soa_zero>   # RFC 2136 4.2: the requestor never sets the SOA SERIAL to zero
<ex_update_soa_zero> ::= <Client:req_update_soa_zero> <update_or_silence>   # RFC 2136 4.2: the requestor never sets the SOA SERIAL to zero: no reaction is mandatory, any reply or silence
<req_update_zclass> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <qname_zone_update> <type_soa> <class_ch> <upd_name_zone> <sb_plain>   # RFC 2136 2.3: ZCLASS is the class of the zone
<ex_update_zclass> ::= <Client:req_update_zclass> <update_or_silence>   # RFC 2136 2.3: ZCLASS is the class of the zone: NOTAUTH is mandatory for a server that processes UPDATE (update_reaction_ok), until then any reply or silence
where forall <e> in <ex_update_zclass>: update_reaction_ok(<e>, 9, 'zclass')   # RFC 2136 3.1.1: ZNAME and ZCLASS are checked against the authority zones: NOTAUTH once the server showed it processes UPDATE
<up_cname_over_data> ::= <upd_name_data_target> <sb_cname>   # RFC 2181 10.1: a CNAME at a name that owns other data (broken)
<up_data_over_cname> ::= <alias_owner> <sb_plain>   # RFC 2181 10.1: other data at a CNAME owner (broken)
where forall <p> in <up_cname_over_data>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_data_over_cname>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_cname_over_data>: <p>..<rdlen> == last_len(<p>.<sb_cname>)   # RFC 1035 4.1.3
<req_update_cname_over_data> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_cname_over_data>   # RFC 2181 10.1: an alias has no other data
<ex_update_cname_over_data> ::= <Client:req_update_cname_over_data> <update_or_silence>   # RFC 2181 10.1: an alias has no other data: no reaction is mandatory, any reply or silence
<req_update_data_over_cname> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_data_over_cname>   # RFC 2181 10.1: a name that owns a CNAME has no other data
<ex_update_data_over_cname> ::= <Client:req_update_data_over_cname> <update_or_silence>   # RFC 2181 10.1: a name that owns a CNAME has no other data: no reaction is mandatory, any reply or silence
<pr_any_rdlen> ::= <upd_name_target> (<rrtype_data> | <type_any>) <class_any> <ttl_zero> <cnt_4> <rdata_a>   # RFC 2136 2.4.1, 2.4.4: ANY-class prerequisite with RDLENGTH != 0 (broken)
<pr_none_rdlen> ::= <upd_name_target> (<rrtype_data> | <type_any>) <class_none> <ttl_zero> <cnt_4> <rdata_a>   # RFC 2136 2.4.3, 2.4.5: NONE-class prerequisite with RDLENGTH != 0 (broken)
<up_none_ttl> ::= <upd_name_target> <type_a> <class_none> <ttl_nonzero> <cnt_4> <rdata_a>   # RFC 2136 2.5.4: NONE-class update RR with TTL != 0 (broken)
<req_update_prereq_any_rdlen> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <pr_any_rdlen>   # RFC 2136 3.2.1: ANY-class prerequisite with RDLENGTH != 0 -> FORMERR
<ex_update_prereq_any_rdlen> ::= <Client:req_update_prereq_any_rdlen> <update_or_silence>   # RFC 2136 3.2.1: ANY-class prerequisite with RDLENGTH != 0 -> FORMERR; mandatory for a server that implements UPDATE (update_reaction_ok)
where forall <e> in <ex_update_prereq_any_rdlen>: update_reaction_ok(<e>, 1, 'prereq_any_rdlen')   # RFC 2136 3.2
<req_update_prereq_none_rdlen> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <pr_none_rdlen>   # RFC 2136 3.2.2: NONE-class prerequisite with RDLENGTH != 0 -> FORMERR
<ex_update_prereq_none_rdlen> ::= <Client:req_update_prereq_none_rdlen> <update_or_silence>   # RFC 2136 3.2.2: NONE-class prerequisite with RDLENGTH != 0 -> FORMERR; mandatory for a server that implements UPDATE (update_reaction_ok)
where forall <e> in <ex_update_prereq_none_rdlen>: update_reaction_ok(<e>, 1, 'prereq_none_rdlen')   # RFC 2136 3.2
<req_update_update_none_ttl> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_none_ttl>   # RFC 2136 3.4.1: NONE-class update RR with TTL != 0 -> FORMERR
<ex_update_update_none_ttl> ::= <Client:req_update_update_none_ttl> <update_or_silence>   # RFC 2136 3.4.1: NONE-class update RR with TTL != 0 -> FORMERR; mandatory for a server that implements UPDATE (update_reaction_ok)
where forall <e> in <ex_update_update_none_ttl>: update_reaction_ok(<e>, 1, 'update_none_ttl')   # RFC 2136 3.2
<rdata_dhcid_bad> ::= <dhcid_id_0> b'\x00' <byte>{32} | <dhcid_id_1> <dhcid_digest_sha256> <byte>{20} | b'\xff\xff' <dhcid_digest_sha256> <byte>{32}   # RFC 4701 3.5: digest type 0 (reserved), a SHA-256 digest of 20 octets, the reserved identifier type 0xffff (broken)
<sb_dhcid_bad> ::= <type_dhcid> <class_in> <ttl> <rdlen> <rdata_dhcid_bad>   # RFC 4701 3
where forall <p> in <sb_dhcid_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_dhcid_bad> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_dhcid_bad>   # RFC 4701 3.5: the DHCID identifier type, digest type and digest length
<ex_update_dhcid_bad> ::= <Client:req_update_dhcid_bad> <update_or_silence>   # RFC 4701 3.5: the DHCID identifier type, digest type and digest length: no reaction is mandatory, any reply or silence
<up_zonemd_384> ::= <pointer_zone> <type_zonemd> <class_in> <ttl> <cnt_54> <u32> <zonemd_scheme_simple> <zonemd_hash_sha384> <byte>{48}   # RFC 8976 2.2: one ZONEMD RR (SIMPLE, SHA384)
<req_update_zonemd_dup> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_zonemd_384> <up_zonemd_384>   # RFC 8976 2.5: each ZONEMD RR of the RRset has a unique (Scheme, Hash Algorithm) tuple
<ex_update_zonemd_dup> ::= <Client:req_update_zonemd_dup> <update_or_silence>   # RFC 8976 2.5: each ZONEMD RR of the RRset has a unique (Scheme, Hash Algorithm) tuple: no reaction is mandatory, any reply or silence
<rdata_resinfo_bad_key> ::= b'\x07bogus=1' | b'\x06noturl' | b'\x0eexterr-bad=x1y'   # RFC 9606 5.1: a key that is neither registered nor begins with temp- (broken)
<sb_resinfo_bad_key> ::= <type_resinfo> <class_in> <ttl> <rdlen> <rdata_resinfo_bad_key>   # RFC 9606 5
where forall <p> in <sb_resinfo_bad_key>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_resinfo_key> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_resinfo_bad_key>   # RFC 9606 5.1: RESINFO keys are IANA-registered or begin with temp-
<ex_update_resinfo_key> ::= <Client:req_update_resinfo_key> <update_or_silence>   # RFC 9606 5.1: RESINFO keys are IANA-registered or begin with temp-: no reaction is mandatory, any reply or silence
<up_comp_mx> ::= <upd_name_data> <type_mx> <class_in> <ttl> <cnt_4> <u16> <pointer_zone>   # RFC 3597 4: MX with a compressed EXCHANGE (a well-known type)
<up_comp_ns> ::= <upd_name_data> <type_ns> <class_in> <ttl> <cnt_2> <pointer_zone>   # RFC 3597 4: NS with a compressed name
<up_comp_ptr> ::= <upd_name_data> <type_ptr> <class_in> <ttl> <cnt_2> <pointer_zone>   # RFC 3597 4: PTR with a compressed name
<req_update_compressed> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_comp_mx> | <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_comp_ns> | <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_comp_ptr> | <req_update_ptr_forms>   # RFC 3597 4: compressed names in the RDATA of well-known types are accepted and decompressed
<ex_update_compressed> ::= <Client:req_update_compressed> <Server:resp_update>   # RFC 3597 4
where forall <e> in <ex_update_compressed>: update_not_formerr_ok(<e>)   # RFC 3597 4
<qname_added> ::= <name_uncompressed>   # the owner of the last RR an UPDATE of the session added
<qtype_added> ::= <u16>   # its type
<req_query_added> ::= <h_id> <f1_query_rd0> <f2_request> <qd_one> <cnt_0> <cnt_0> <cnt_0> <qname_added> <qtype_added> <class_in>   # RFC 3597 3: asks for the RR an earlier UPDATE of the session added
where forall <q> in <req_query_added>: <q>.<qname_added> == added_name(<q>)   # RFC 3597 3
where forall <q> in <req_query_added>: <q>.<qtype_added> == added_type(<q>)   # RFC 3597 3
<ex_query_added> ::= <Client:req_query_added> <Server:resp_query>   # RFC 3597 3: RDATA is stored and returned unchanged
where forall <e> in <ex_query_added>: rdata_preserved_ok(<e>)   # RFC 3597 3
where forall <e> in <ex_query_added>: added_lookup_ok(<e>)   # RFC 4343 3: the name is found in any case
<f1_resp_any> ::= <f1_resp_op0> | <f1_resp_op1> | <f1_resp_op2> | <f1_resp_op3> | <f1_resp_op4> | <f1_resp_op5> | <f1_resp_opx>   # RFC 1035 4.1.1: a response with any OPCODE (the OPCODE is copied)
<resp_op_any> ::= <h_id> <f1_resp_any> <rcode> <resp_body>   # RFC 1035 4.1.1
<owner_second> ::= <label>{1,2} <pointer_zone>   # the owner of the second RR, equal to the first (set by the equality below)
<up_cname_a> ::= <upd_name_new> <sb_cname>   # RFC 2181 10.1: the first CNAME of a name
<up_cname_b> ::= <owner_second> <sb_cname>   # RFC 2181 10.1: a second CNAME at the same name (broken)
where forall <p> in <up_cname_a>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_cname_a>: <p>..<rdlen> == last_len(<p>.<sb_cname>)   # RFC 1035 4.1.3
where forall <p> in <up_cname_b>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_cname_b>: <p>..<rdlen> == last_len(<p>.<sb_cname>)   # RFC 1035 4.1.3
where forall <r> in <req_update_cname_two>: <r>..<owner_second> == same_owner(<r>..<up_cname_a>)   # RFC 2181 10.1: the same name
<req_update_cname_two> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_cname_a> <up_cname_b>   # RFC 2181 10.1: there is only one canonical name for an alias
<ex_update_cname_two> ::= <Client:req_update_cname_two> <update_or_silence>   # RFC 2181 10.1: there is only one canonical name for an alias: no reaction is mandatory, any reply or silence
<up_add_soa_equal> ::= <upd_name_zone> <sb_soa>   # RFC 2136 3.4.2.2: the serial equals the zone's (broken: it is ignored)
<up_add_soa_wrap> ::= <upd_name_zone> <sb_soa>   # RFC 1982 3.2: numerically larger but arithmetically older than the zone's (broken: it is ignored)
<up_add_soa_far> ::= <upd_name_zone> <sb_soa>   # RFC 1982 3.2: arithmetically greater by 2^31 - 1, the largest positive step (valid)
where forall <p> in <up_add_soa_equal>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_add_soa_equal>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # RFC 1035 4.1.3
where forall <p> in <up_add_soa_equal>: <p>..<soa_serial> == equal_serial(<p>)   # RFC 1982 3.2
where forall <p> in <up_add_soa_wrap>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_add_soa_wrap>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # RFC 1035 4.1.3
where forall <p> in <up_add_soa_wrap>: <p>..<soa_serial> == wrapped_update_serial(<p>)   # RFC 1982 3.2
where forall <p> in <up_add_soa_far>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_add_soa_far>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # RFC 1035 4.1.3
where forall <p> in <up_add_soa_far>: <p>..<soa_serial> == far_update_serial(<p>)   # RFC 1982 3.2
<req_update_soa_equal> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_dep> <up_add_soa_equal>   # RFC 2136 3.4.2.2: an SOA update RR with a serial lower than or equal to the zone's is ignored
<ex_update_soa_equal> ::= <Client:req_update_soa_equal> <update_or_silence>   # RFC 2136 3.4.2.2: an SOA update RR with a serial lower than or equal to the zone's is ignored: no reaction is mandatory, any reply or silence
<req_update_soa_wrap> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_dep> <up_add_soa_wrap>   # RFC 1982 3.2: a numerically larger serial that is arithmetically older is ignored
<ex_update_soa_wrap> ::= <Client:req_update_soa_wrap> <update_or_silence>   # RFC 1982 3.2: a numerically larger serial that is arithmetically older is ignored: no reaction is mandatory, any reply or silence
<req_update_soa_far> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_dep> <up_add_soa_far>   # RFC 1982 3.2: a serial greater by 2^31 - 1 is a positive change
<ex_update_soa_far> ::= <Client:req_update_soa_far> <Server:resp_update>   # RFC 1982 3.2, RFC 2136 3.6
<up_del_soa> ::= <upd_name_zone> <sb_soa>   # RFC 2136 3.4.2.4: a NONE-class SOA RR at the apex is ignored
where forall <p> in <up_del_soa>: <p>..<rr_class> == b'\x00\xfe'   # RFC 2136 2.5.4
where forall <p> in <up_del_soa>: <p>..<ttl> == b'\x00\x00\x00\x00'   # RFC 2136 2.5.4
where forall <p> in <up_del_soa>: <p>..<rdlen> == last_len(<p>.<sb_soa>)   # RFC 1035 4.1.3
<req_update_del_soa> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_del_soa>   # RFC 2136 3.4.2.4
<wks_dup_ap> ::= b'\x7f\x00\x00\x01\x06'   # RFC 1035 3.4.2: ADDRESS 127.0.0.1 and PROTOCOL 6
<up_wks_1> ::= <pointer_zone> <type_wks> <class_in> <ttl> <cnt_6> <wks_dup_ap> <byte>   # RFC 2136 3.4.2.2: a WKS RR
<up_wks_2> ::= <pointer_zone> <type_wks> <class_in> <ttl> <cnt_8> <wks_dup_ap> <byte>{3}   # a duplicate (same ADDRESS and PROTOCOL, another bit map): replaces the first
<req_update_dup_wks> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <up_wks_1> <up_wks_2>   # RFC 2136 3.4.2.2
<up_cname_replace> ::= <alias_owner> <sb_cname>   # RFC 2136 3.4.2.2: a CNAME at a name that holds a CNAME replaces it
where forall <p> in <up_cname_replace>: <p>..<rr_class> == b'\x00\x01'   # RFC 2136 2.5.1
where forall <p> in <up_cname_replace>: <p>..<rdlen> == last_len(<p>.<sb_cname>)   # RFC 1035 4.1.3
<req_update_cname_replace> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <up_cname_replace>   # RFC 2136 3.4.2.2
<req_update_prereq_sets> ::= <hdr_update> <cnt_1> <cnt_3> <cnt_1> <cnt_0> <zone_entry> <pr_ns1> <pr_a_apex> <pr_ns2> <update_op>   # RFC 2136 3.2.3: RRs of two RRsets interleaved: one RRset per unique NAME and TYPE
<ptr_rr1> ::= <u16>   # a pointer to the owner name of the first update RR (set by the equality below)
<ptr_suffix> ::= <u16>   # a pointer to the suffix of the zone name after its first label (set by the equality below)
<up_ptr_host> ::= b'\x04host' <pointer_zone> <type_txt> <class_in> <ttl> <cnt_2> b'\x01x'   # RFC 1035 4.1.4: an owner that ends in a pointer (to the zone name)
<up_ptr_chain> ::= <ptr_rr1> <type_txt> <class_in> <ttl> <cnt_2> b'\x01y'   # an owner that is a pointer to that owner (a chain of two pointers)
<up_ptr_mx> ::= <pointer_zone> <type_mx> <class_in> <ttl> <cnt_8> <u16> b'\x03foo' <ptr_suffix>   # an EXCHANGE that is a label and a pointer to the suffix of the zone name
<ptr_exchange> ::= <u16>   # a pointer to the EXCHANGE name inside the RDATA of the MX RR before (set by the equality below)
<up_ptr_ptr> ::= <ptr_rr1> <type_ptr> <class_in> <ttl> <cnt_2> <ptr_exchange>   # a PTR whose RDATA name is a pointer into the RDATA of an earlier RR
<req_update_ptr_forms> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_4> <cnt_0> <zone_entry> <up_ptr_host> <up_ptr_chain> <up_ptr_mx> <up_ptr_ptr>   # RFC 1035 4.1.4, RFC 3597 4
where forall <r> in <req_update_ptr_forms>: <r>..<ptr_exchange> == ptr_mx_exchange(<r>)   # the EXCHANGE name begins 14 octets into the MX RR
where forall <r> in <req_update_ptr_forms>: <r>..<ptr_rr1> == ptr_first_rr(<r>)   # the first RR of the update section begins after the zone entry
where forall <r> in <req_update_ptr_forms>: <r>..<ptr_suffix> == ptr_zone_suffix(<r>)   # the suffix begins after the first label of the zone name
<rdata_cert_bad> ::= <cert_type_uri> <u16> <cert_alg_zero> <cert_url> | <cert_type_ipgp> <u16> <cert_alg_zero> b'\x00' | <cert_type_pkix> <u16> b'\x05' <byte>{1,8}   # RFC 4398 2.1: a URI certificate that does not begin with a null-terminated URI; IPGP with neither fingerprint nor URL; a non-zero algorithm for a type that is not DNSSEC-applicable (broken)
<sb_cert_bad> ::= <type_cert> <class_in> <ttl> <rdlen> <rdata_cert_bad>   # RFC 4398 2.1
where forall <p> in <sb_cert_bad>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_cert_bad> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_cert_bad>   # RFC 4398 2.1: the CERT RDATA requirements
<ex_update_cert_bad> ::= <Client:req_update_cert_bad> <update_or_silence>   # RFC 4398 2.1: the CERT RDATA requirements: no reaction is mandatory, any reply or silence
<rdata_resinfo_bad_sep> ::= b'\x0dexterr=15..17' | b'\x0cexterr=15:17' | b'\x0cexterr=15;17' | b'\x0cexterr=15 17' | b'\x0cexterr=15_17'   # RFC 9606 5.3: a range is not written with '-', non-contiguous values are not comma-separated (broken)
<sb_resinfo_bad_sep> ::= <type_resinfo> <class_in> <ttl> <rdlen> <rdata_resinfo_bad_sep>   # RFC 9606 5.3
where forall <p> in <sb_resinfo_bad_sep>: <p>.<rdlen> == last_len(<p>)   # RFC 1035 4.1.3
<req_update_resinfo_sep> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_data> <sb_resinfo_bad_sep>   # RFC 9606 5.3: exterr ranges use '-' and non-contiguous values are comma-separated
<ex_update_resinfo_sep> ::= <Client:req_update_resinfo_sep> <update_or_silence>   # RFC 9606 5.3: exterr ranges use '-' and non-contiguous values are comma-separated: no reaction is mandatory, any reply or silence
<exchange_viol_query> ::= <ex_axfr_qr1> | <ex_axfr_opcode> | <ex_axfr_rcode> | <ex_axfr_qd_two> | <ex_axfr_answer> | <ex_axfr_authority> | <ex_axfr_z> | <ex_axfr_arcount> | <ex_axfr_question> | <ex_axfr_opt_retry> | <ex_bad_pointer> | <ex_ecs_bad_addr> | <ex_edns_padding_two> | <ex_query_resinfo_rd1>   # requests that break a mandatory requirement, no reaction mandatory
<exchange_dep> ::= <ex_update_soa> | <ex_update_soa_old> | <ex_update_soa_equal> | <ex_update_soa_wrap> | <ex_update_soa_far>   # RFC 2136 4.2, RFC 1982: the SOA updates whose serial is taken from the SOA answer of the probe before them (<exchange_probe> with the <exchange_dep> inside it)
<exchange_viol_update> ::= <ex_update_ttl_top> | <ex_update_rdlen_bad> | <ex_update_ptr_alias> | <ex_update_ns_alias> | <ex_update_mx_alias> | <ex_update_srv_target> | <ex_update_kx_noaddr> | <ex_update_kx_compressed> | <ex_update_dname_compressed> | <ex_update_ipseckey_compressed> | <ex_update_dname_at_ns> | <ex_update_below_dname> | <ex_update_csync_nonapex> | <ex_update_csync_flags> | <ex_update_uri_empty> | <ex_update_caa_flags> | <ex_update_caa_taglen0> | <ex_update_caa_tagchars> | <ex_update_zonemd_trunc> | <ex_update_zonemd_short> | <ex_update_nxt_add> | <ex_update_nxt_delete> | <ex_update_soa_zero> | <ex_update_zclass> | <ex_update_cname_over_data> | <ex_update_data_over_cname> | <ex_update_prereq_any_rdlen> | <ex_update_prereq_none_rdlen> | <ex_update_update_none_ttl> | <ex_update_dhcid_bad> | <ex_update_zonemd_dup> | <ex_update_resinfo_key> | <ex_update_cname_two> | <ex_update_cert_bad> | <ex_update_resinfo_sep>   # UPDATE requests that break a mandatory requirement

# --- UPDATE messages -----------------------------------------------------------------------------------------------
<req_update> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <update_op> | <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_1> <zone_entry> <update_op> <upd_additional> | <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_0> <zone_entry> <update_op> <update_op> | <hdr_update> <cnt_1> <cnt_0> <cnt_2> <cnt_1> <zone_entry> <update_op> <update_op> <upd_additional> | <hdr_update> <cnt_1> <cnt_0> <cnt_3> <cnt_0> <zone_entry> <update_op> <update_op> <update_op> | <hdr_update> <cnt_1> <cnt_0> <cnt_3> <cnt_1> <zone_entry> <update_op> <update_op> <update_op> <upd_additional> | <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_0> <zone_entry> <prereq> <update_op> | <hdr_update> <cnt_1> <cnt_1> <cnt_1> <cnt_1> <zone_entry> <prereq> <update_op> <upd_additional> | <hdr_update> <cnt_1> <cnt_1> <cnt_2> <cnt_0> <zone_entry> <prereq> <update_op> <update_op> | <hdr_update> <cnt_1> <cnt_1> <cnt_2> <cnt_1> <zone_entry> <prereq> <update_op> <update_op> <upd_additional> | <hdr_update> <cnt_1> <cnt_1> <cnt_3> <cnt_0> <zone_entry> <prereq> <update_op> <update_op> <update_op> | <hdr_update> <cnt_1> <cnt_1> <cnt_3> <cnt_1> <zone_entry> <prereq> <update_op> <update_op> <update_op> <upd_additional>   # RFC 2136 2: header, zone section (one entry), prerequisite, update and additional data sections with their counts (shapes with 0-1 prerequisites, 1-3 updates, 0-1 additional RR)
<ex_update> ::= <Client:req_update> <Server:resp_update>   # RFC 1035

<req_update_soa> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_dep> <up_add_soa>   # RFC 1035
<ex_update_soa> ::= <Client:req_update_soa> <Server:resp_update>   # RFC 1035
# --- UPDATE with a certain outcome (the zone content makes the answer mandatory) --------------------------------------
<upd_name_absent> ::= <label>{1,2} <pointer_zone>                            # a random name below the zone, in use only if an earlier update of this session added it
<hdr_update> ::= <h_id> <f1_query_op5> <f2_request>   # RFC 1035
<req_update_pr_nxdomain> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <upd_name_absent> <type_any> <class_any> <ttl_zero> <cnt_0>      # RFC 2136 3.2.4: name-in-use prerequisite unsatisfied -> NXDOMAIN
<req_update_pr_yxdomain> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <pointer_zone> <type_any> <class_none> <ttl_zero> <cnt_0>        # name-not-in-use violated by the apex -> YXDOMAIN
<req_update_pr_yxrrset> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <pointer_zone> <type_soa> <class_none> <ttl_zero> <cnt_0>          # RRset-absent violated by the apex SOA -> YXRRSET
<req_update_pr_nxrrset> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <pointer_zone> <type_private> <class_any> <ttl_zero> <cnt_0>      # RRset-exists unsatisfied -> NXRRSET
<ex_update_pr_nxdomain> ::= <Client:req_update_pr_nxdomain> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<ex_update_pr_yxdomain> ::= <Client:req_update_pr_yxdomain> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<ex_update_pr_yxrrset> ::= <Client:req_update_pr_yxrrset> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<ex_update_pr_nxrrset> ::= <Client:req_update_pr_nxrrset> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<zone_entry_foreign> ::= <qname_foreign> <type_soa> <class_in>   # RFC 1035
<req_update_notauth> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry_foreign> <upd_name_foreign> <sb_plain>        # RFC 2136 3.1: zone the server is not authoritative for -> NOTAUTH
<ex_update_notauth> ::= <Client:req_update_notauth> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_notzone_update> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_foreign> <sb_plain>          # RFC 2136 3.4.1: update RR name outside the zone -> NOTZONE
<req_update_notzone_prereq> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <upd_name_foreign> <type_any> <class_any> <ttl_zero> <cnt_0>   # RFC 2136 3.2: prerequisite name outside the zone -> NOTZONE
<ex_update_notzone> ::= <Client:req_update_notzone_update> <update_or_silence> | <Client:req_update_notzone_prereq> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
where forall <p> in <req_update_notauth>: <p>..<rr_class> == b'\x00\x01'   # RFC 1035
where forall <p> in <req_update_notzone_update>: <p>..<rr_class> == b'\x00\x01'   # RFC 1035

# ======================================================================================================================
# REQUESTS THAT BREAK A MANDATORY REQUIREMENT -- one nonterminal each, with only the mandatory reaction (or any reply)
# ======================================================================================================================
<question_plain> ::= <qname_target> <type_a> <class_in>          # a benign question: the violation under test is the only thing wrong with the request
<label_len_reserved> ::= rb'[\x40-\xbf]'                  # RFC 1035 3.1/4.1.4: 01 and 10 label types are not used (C2)
<req_bad_label> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_0> <label_len_reserved> <byte>{3} <root_label> <qtype_query> <qclass>   # one nonterminal each, with only the mandatory reaction (or any reply)
<ex_bad_label> ::= <Client:req_bad_label> <query_or_silence>   # RFC 1035 3.1: no reaction to a reserved label type is mandatory: any reply, or silence
<req_z_set> ::= <h_id> <f1_query_op0> <f2_request_z> <qd_one> <cnt_0> <cnt_0> <cnt_0> <question_plain>                   # RFC 1035 4.1.1: Z must be zero
<ex_z_set> ::= <Client:req_z_set> <query_or_silence>   # RFC 1035 4.1.1: no reaction mandatory: any reply, or silence
<req_qd_two> ::= <h_id> <flags_query> <cnt_2> <cnt_0> <cnt_0> <cnt_0> <question_plain> <question_plain>                       # RFC 9619 4: OPCODE 0 with QDCOUNT > 1 -> FORMERR
<resp_formerr_qd_two> ::= <h_id> <f1_resp_op0> <rc_formerr> <resp_body>   # one nonterminal each, with only the mandatory reaction (or any reply)
<resp_formerr_two_opt> ::= <h_id> <f1_resp_op0> <rc_formerr> <resp_body>   # one nonterminal each, with only the mandatory reaction (or any reply)
<resp_ecs_family> ::= <h_id> <flags_resp_query> <resp_body>   # one nonterminal each, with only the mandatory reaction (or any reply)
<ex_qd_two> ::= <Client:req_qd_two> (<Server:resp_formerr_qd_two> | <Server:resp_qd_two_refused>)   # one nonterminal each, with only the mandatory reaction (or any reply)  # also [PFB-DNS-T4] see README.md
<resp_qd_two_refused> ::= <h_id> <f1_resp_op0> <rc_refused> <resp_body>  # [PFB-DNS-T4] see README.md
where forall <r> in <resp_qd_two_refused>: tolerated("qdcount_two_refused")  # [PFB-DNS-T4] see README.md
<req_two_opt> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_2> <question_plain> <opt_head> <opt_body_none> <opt_head> <opt_body_none>   # RFC 6891 6.1.1: more than one OPT -> FORMERR
<ex_two_opt> ::= <Client:req_two_opt> (<Server:resp_formerr_two_opt> | <Server:resp_opt_ignored>)   # one nonterminal each, with only the mandatory reaction (or any reply)  # also [PFB-DNS-T3] see README.md
<resp_opt_ignored> ::= <h_id> <flags_resp_query> <resp_body>  # [PFB-DNS-T3] see README.md
where forall <r> in <resp_opt_ignored>: tolerated("opt_ignored") and read_message(bytes(<r>)) is not None and not opt_rrs(read_message(bytes(<r>)))  # [PFB-DNS-T3] see README.md
<req_ecs_bad_family> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <cnt_11> <code_ecs> <cnt_7> <ecs_fam_bad> <pfx_24> <pfx_0> <byte>{3}   # RFC 7871 7.1.1/7.2.1: unknown FAMILY -> FORMERR
<ecs_fam_bad> ::= b'\x00' rb'[\x03-\xff]' | rb'[\x01-\xff]' <byte>   # one nonterminal each, with only the mandatory reaction (or any reply)
<ex_ecs_bad_family> ::= <Client:req_ecs_bad_family> <Server:resp_ecs_family>   # one nonterminal each, with only the mandatory reaction (or any reply)
<req_ecs_scope_set> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <cnt_11> <code_ecs> <cnt_7> <ecs_fam_v4> <pfx_24> <pfx_32> <byte>{3}  # RFC 7871 6: SCOPE PREFIX-LENGTH must be 0 in queries
<ex_ecs_scope_set> ::= <Client:req_ecs_scope_set> <query_or_silence>   # RFC 7871 6: FORMERR is only a SHOULD: any reply, or silence
<req_nsid_payload> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <cnt_8> <code_nsid> <cnt_4> <byte>{4}   # RFC 5001 2.1: NSID in a query has an empty payload
<ex_nsid_payload> ::= <Client:req_nsid_payload> <Server:resp_query>   # RFC 5001 2.1: the payload is ignored
<req_opt_not_root> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <upd_name_target> <type_opt> <udp_size> <opt_ttl_v0> <cnt_0>   # RFC 6891 6.1.2: OPT NAME must be the root
<ex_opt_not_root> ::= <Client:req_opt_not_root> <query_or_silence>   # RFC 6891 6.1.2: no reaction mandatory: any reply, or silence
<req_update_zocount_two> ::= <hdr_update> <cnt_2> <cnt_0> <cnt_0> <cnt_0> <zone_entry> <zone_entry>                   # RFC 2136 2.3/3.1.1: ZOCOUNT must be 1 -> FORMERR
<ex_update_zocount_two> ::= <Client:req_update_zocount_two> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_ztype_not_soa> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_0> <cnt_0> <qname_zone> <rrtype_data_nosoa> <class_in>   # RFC 2136 3.1.1: ZTYPE not SOA -> FORMERR
<rrtype_data_nosoa> ::= <type_a> | <type_ns> | <type_mx> | <type_txt> | <type_aaaa> | <type_any>   # one nonterminal each, with only the mandatory reaction (or any reply)
<ex_update_ztype_not_soa> ::= <Client:req_update_ztype_not_soa> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_prereq_any_ttl> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <upd_name_target> <rrtype_data> <class_any> <ttl_nonzero> <cnt_0>     # RFC 2136 3.2.1: ANY-class prerequisite with TTL != 0 -> FORMERR
<ttl_nonzero> ::= rb'[\x00-\x7f]' rb'[\x00-\xff]' rb'[\x00-\xff]' rb'[\x01-\xff]'   # one nonterminal each, with only the mandatory reaction (or any reply)
<ex_update_prereq_any_ttl> ::= <Client:req_update_prereq_any_ttl> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_prereq_none_ttl> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <upd_name_target> <rrtype_data> <class_none> <ttl_nonzero> <cnt_0>   # RFC 2136 3.2.2: NONE-class prerequisite with TTL != 0 -> FORMERR
<ex_update_prereq_none_ttl> ::= <Client:req_update_prereq_none_ttl> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_prereq_bad_class> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <upd_name_target> <rrtype_data> <class_ch> <ttl_zero> <cnt_0>   # RFC 2136 3.2.3: prerequisite CLASS other than ZCLASS/NONE/ANY -> FORMERR
<ex_update_prereq_bad_class> ::= <Client:req_update_prereq_bad_class> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_bad_class> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_target> <type_a> <class_ch> <ttl_zero> <cnt_4> <rdata_a>        # RFC 2136 3.4.1: update RR CLASS must be ANY, NONE or ZCLASS -> FORMERR
<ex_update_bad_class> ::= <Client:req_update_bad_class> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_metatype> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_target> <type_axfr> <class_in> <ttl_zero> <cnt_0>      # RFC 2136 3.4.1: metatypes in an update RR -> FORMERR
<ex_update_metatype> ::= <Client:req_update_metatype> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_any_rdata> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_target> <type_a> <class_any> <ttl_zero> <cnt_4> <rdata_a>   # RFC 2136 3.4.1: non-zero RDLENGTH for class ANY -> FORMERR
<ex_update_any_rdata> ::= <Client:req_update_any_rdata> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_notify_bad> ::= <h_id> <f1_query_op4> <f2_request_z> <qd_one> <cnt_0> <cnt_0> <cnt_0> <zone_entry_notify>        # RFC 1996 3.2: NOTIFY fields not described are zero; Z set -> message ignored
<ex_notify_z_set> ::= <TimerControl:notify_start> <Client:req_notify_bad> <notify_reply>   # one nonterminal each, with only the mandatory reaction (or any reply)
<long_label> ::= b'\x3f' <byte>{63}   # one nonterminal each, with only the mandatory reaction (or any reply)
<req_long_name> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_0> <long_label>{4} <root_label> <type_a> <class_in>        # RFC 1035 3.1: a name is at most 255 octets (here 257)
<ex_long_name> ::= <Client:req_long_name> <query_or_silence>   # RFC 1035 3.1: no reaction to an over-long name is mandatory: any reply, or silence
<req_opt_bad_len> ::= <h_id> <flags_query> <qd_one> <cnt_0> <cnt_0> <cnt_1> <question_plain> <opt_head> <cnt_4> <code_unknown> <cnt_255>   # RFC 6891 7: an option whose length exceeds the RDATA is badly formatted -> FORMERR
<cnt_255> ::= b'\x00\xff'   # one nonterminal each, with only the mandatory reaction (or any reply)
<resp_formerr_opt_malformed> ::= <h_id> <flags_resp_query> <resp_body>   # one nonterminal each, with only the mandatory reaction (or any reply)
<ex_opt_bad_len> ::= <Client:req_opt_bad_len> <Server:resp_formerr_opt_malformed>   # one nonterminal each, with only the mandatory reaction (or any reply)
<req_update_prereq_value_ttl> ::= <hdr_update> <cnt_1> <cnt_1> <cnt_0> <cnt_0> <zone_entry> <upd_name_target> <type_a> <class_in> <ttl_nonzero> <cnt_4> <rdata_a>   # RFC 2136 3.2.3: ZCLASS prerequisite with TTL != 0 -> FORMERR
<ex_update_prereq_value_ttl> ::= <Client:req_update_prereq_value_ttl> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<req_update_delete_ttl> ::= <hdr_update> <cnt_1> <cnt_0> <cnt_1> <cnt_0> <zone_entry> <upd_name_target> <rrtype_data> <class_any> <ttl_nonzero> <cnt_0>   # RFC 2136 3.4.1: class ANY with TTL != 0 -> FORMERR
<ex_update_delete_ttl> ::= <Client:req_update_delete_ttl> <update_or_silence>   # RFC 2136 3: the reaction is mandatory for a server that implements UPDATE (update_reaction_ok); until then every reply and silence is accepted
<exchange_violation> ::= <exchange_tsig_violation> | <exchange_viol_query> | <exchange_viol_update> | <ex_bad_label> | <ex_z_set> | <ex_qd_two> | <ex_two_opt> | <ex_ecs_bad_family> | <ex_ecs_scope_set> | <ex_nsid_payload> | <ex_opt_not_root> | <ex_update_zocount_two> | <ex_update_ztype_not_soa> | <ex_update_prereq_any_ttl> | <ex_update_prereq_none_ttl> | <ex_update_prereq_bad_class> | <ex_update_bad_class> | <ex_update_metatype> | <ex_update_any_rdata> | <ex_update_prereq_value_ttl> | <ex_update_delete_ttl> | <ex_long_name> | <ex_opt_bad_len> | <ex_notify_z_set> | <ex_edns_padding>   # one nonterminal each, with only the mandatory reaction (or any reply)

# ======================================================================================================================
# SESSION: DNS over UDP keeps no state between exchanges; every exchange returns to the idle state
# ======================================================================================================================
# The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange_query> ::= <ex_query> | <ex_query_follow> | <ex_query_resinfo> | <ex_query_added>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange_edns> ::= <ex_edns_none> | <ex_edns_nsid> | <ex_edns_unknown_opt> | <ex_edns_ecs> | <ex_edns_badver>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange_update_certain> ::= <ex_update_pr_nxdomain> | <ex_update_pr_yxdomain> | <ex_update_pr_yxrrset> | <ex_update_pr_nxrrset> | <ex_update_notauth> | <ex_update_notzone>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange_update_special> ::= <ex_update_apex_rrset> | <ex_update_catalog> | <ex_update_rrset_ops> | <ex_update_compressed>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange_other> ::= <ex_status> | <ex_iquery> | <ex_op3> | <ex_opx> | <ex_notify> | <ex_notify_extra> | <ex_ixfr> | <ex_axfr_udp>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange> ::= <exchange_query> | <exchange_edns> | <ex_update> | <exchange_update_special> | <exchange_update_certain> | <exchange_other> | <exchange_tsig> | <exchange_violation>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<exchange_probe> ::= <ex_soa_probe>   # RFC 2136 4.2: the SOA query that shows the zone's serial; its reply that shows it is followed by the SOA update that depends on it (<exchange_dep>)
<step> ::= <exchange> | <exchange_probe>   # a step of the session: one exchange, or the SOA probe with the SOA update after it
<idle> ::= <step>+   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
<start> ::= <idle>   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)

# Semantic requirements on the received message, each its own check so that a violation names the requirement
where forall <e> in <exchange>: exchange_checks_ok(<e>)   # every received-message check below (EXCHANGE_CHECKS in the Python block), run in order on one read of the exchange; the ones that have findings keep a `where` of their own so that a violation names the requirement
where forall <e> in <exchange_probe>: exchange_checks_ok(<e>)   # every received-message check below (EXCHANGE_CHECKS in the Python block), run in order on one read of the exchange; the ones that have findings keep a `where` of their own so that a violation names the requirement
where forall <e> in <exchange_dep>: exchange_checks_ok(<e>)   # every received-message check below (EXCHANGE_CHECKS in the Python block), run in order on one read of the exchange; the ones that have findings keep a `where` of their own so that a violation names the requirement
where forall <e> in <exchange>: opt_answered_ok(<e>)   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
where forall <e> in <exchange_probe>: opt_answered_ok(<e>)   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
where forall <e> in <exchange_dep>: opt_answered_ok(<e>)   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
where forall <e> in <ex_edns_padding>: padding_response_ok(<e>)   # RFC 7830 4: once padding support was shown, the response to a query with one Padding option is padded (UDP-size exception); <ex_edns_padding_two> is exempt
where forall <e> in <ex_opt_bad_len>: opt_formerr_ok(<e>)   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)
where forall <e> in <ex_ecs_bad_family>: ecs_formerr_ok(<e>)   # The exchanges are grouped by what they test (a grouping, not a protocol state: every group returns to <idle>)

where forall <e> in <ex_update_pr_nxdomain>: update_reaction_ok(<e>, 3, 'pr_nxdomain')   # RFC 2136 3
where forall <e> in <ex_update_pr_yxdomain>: update_reaction_ok(<e>, 6, 'pr_yxdomain')   # RFC 2136 3
where forall <e> in <ex_update_pr_yxrrset>: update_reaction_ok(<e>, 7, 'pr_yxrrset')   # RFC 2136 3
where forall <e> in <ex_update_pr_nxrrset>: update_reaction_ok(<e>, 8, 'pr_nxrrset')   # RFC 2136 3
where forall <e> in <ex_update_notauth>: update_reaction_ok(<e>, 9, 'notauth')   # RFC 2136 3
where forall <e> in <ex_update_notzone>: update_reaction_ok(<e>, 10, 'notzone')   # RFC 2136 3
where forall <e> in <ex_update_zocount_two>: update_reaction_ok(<e>, 1, 'zocount_two')   # RFC 2136 3
where forall <e> in <ex_update_ztype_not_soa>: update_reaction_ok(<e>, 1, 'ztype_not_soa')   # RFC 2136 3
where forall <e> in <ex_update_prereq_any_ttl>: update_reaction_ok(<e>, 1, 'prereq_any_ttl')   # RFC 2136 3
where forall <e> in <ex_update_prereq_none_ttl>: update_reaction_ok(<e>, 1, 'prereq_none_ttl')   # RFC 2136 3
where forall <e> in <ex_update_prereq_bad_class>: update_reaction_ok(<e>, 1, 'prereq_bad_class')   # RFC 2136 3
where forall <e> in <ex_update_bad_class>: update_reaction_ok(<e>, 1, 'bad_class')   # RFC 2136 3
where forall <e> in <ex_update_metatype>: update_reaction_ok(<e>, 1, 'metatype')   # RFC 2136 3
where forall <e> in <ex_update_any_rdata>: update_reaction_ok(<e>, 1, 'any_rdata')   # RFC 2136 3
where forall <e> in <ex_update_prereq_value_ttl>: update_reaction_ok(<e>, 1, 'prereq_value_ttl')   # RFC 2136 3
where forall <e> in <ex_update_delete_ttl>: update_reaction_ok(<e>, 1, 'delete_ttl')   # RFC 2136 3
where forall <e> in <ex_nsid_payload>: nsid_ignored_ok(<e>)   # RFC 5001 2.1
where forall <e> in <ex_notify_z_set>: notify_ignored_ok(<e>)   # RFC 1996 3.2: a NOTIFY with undescribed fields set is ignored
where forall <e> in <ex_edns_unknown_opt>: option_ignored_ok(<e>)   # RFC 6891 6.1.2: unknown options are ignored
where forall <e> in <ex_soa_probe>: soa_probe_ok(<e>)   # RFC 1034 4.3.2: the probe is answered with the zone SOA: only a reply that shows the serial (<resp_probe_ok>) leads to the SOA update (<exchange_dep>)

# ======================================================================================================================
# TODOs -- what this grammar leaves out and why (reasons: see REPORT.md and feature_coverage.json / constraint_coverage.json)
# ======================================================================================================================
# TODO: RFC 1035 4.2.2, RFC 5936 2.2-2.3/3, RFC 7766 6-9, RFC 8945 5.3.1, RFC 1995 4 (TCP): the messages of the TCP transport (two-octet length prefix, AXFR
#       response sequences, connection reuse, pipelining, idle timeouts, Fast Open, TSIG over multi-message responses, the retry of a truncated answer over
#       TCP), nearest <ex_axfr_udp> and <resp_query>: the transport of the test setup is fixed to UDP and the driver opens one UDP connection (todo 6).
# TODO: RFC 4033-4035, 5155, 6840 (DNSSEC, NSEC3, DS/DNSKEY/RRSIG/NSEC, CDS/CDNSKEY, TLSA, RSASHA*, ECDSA, EDDSA, bootstrap): extension left out by
#       refs/spec/manifest.json (todo 4); responses that carry such records are accepted by the generic fallback <rr_other> and <rdata_opaque>,
#       never sent; nearest <rr_other>.
# TODO: RFC 1996 3.5-3.6 (NOTIFY retransmission by the server), RFC 1034 4.3.5 / RFC 1035 6.3 (REFRESH, RETRY, EXPIRE polling of a secondary), RFC 2136 6
#       (forwarding of an UPDATE): messages the server sends on its own initiative to a secondary or primary master, i.e. an exchange with a third party
#       (todo 2) and intervals of hours (todo 6); nearest <ex_notify>. The servers under test are configured as primaries without secondaries.
# TODO: RFC 8945 4.3, 5.1, 5.2.3 (success case), 5.2.4, 5.3, 6: the TSIG request whose Time Signed lies inside the Fudge window and the signed
#       responses that follow it: the grammar cannot read the clock (todo 6). The error cases that need no clock are in the grammar: the MAC is
#       computed with the configured secret (DNS_TSIG_SECRETS) and Time Signed lies far outside every window (<req_tsig_badtime>, <req_tsig_trunc>);
#       nearest <tsig_rr_badtime>.
# TODO: RFC 8976 3-4 (ZONEMD digest calculation and verification) is done by the server when it loads a zone, not through a message (todo 6);
#       nearest <rdata_zonemd_s>.
# TODO: RFC 9432 5 (catalog consumer behaviour: creating, removing and renaming the member zones the catalog lists): the servers are not configured as
#       catalog consumers, so the effect of the catalog updates on served zones is not observed (todo 6); nearest <ex_update_catalog>.
# TODO: RFC 2308 6, 7.1, RFC 2181 5.4.1, RFC 7871 7.1-7.3, RFC 8767-style caching, RFC 6672 3.4, RFC 4592 (resolver behaviour: negative caching, ranking of
#       data, scoped caches, recursive CNAME synthesis): the servers under test are authoritative-only without network and the grammar plays a stub
#       client (todo 2); nearest <resp_query>.
# TODO: RFC 6891 6.1.1 (OPT is hop-by-hop: not cached, forwarded or stored in master files): the cache and forwarder behaviour belongs to resolvers and
#       intermediaries (todo 2: an exchange with a third party) and the master file is read by the server at load time, not through a message (todo 6);
#       nearest <rr_opt>.
# TODO: RFC 7858, 8310, 9103 (DNS over TLS, XoT): another protocol layer (todo 3); the Padding option is sent over UDP only by the violation requests
#       <ex_edns_padding> (RFC 7830 6 forbids the option on an unencrypted transport) and <ex_edns_padding_two> (RFC 7830 3: once per OPT RR); the response
#       to <ex_edns_padding> is checked by padding_response_ok (RFC 7830 4, once padding support was shown); the padding policy of an encrypted
#       transport (block sizes, RFC 8467) is not tested (todo 6, the test setup is UDP); nearest <opt_body_padding_8>.
# TODO: RFC 7873/9018 (DNS cookies), RFC 7828, 9567, 9660 (EDNS options that refs/spec/manifest.json leaves out): received as unknown options by <opt_unknown> in
#       the TLV check opt_tlv_ok, never sent (todo 4); nearest <code_unknown>.
# TODO: RFC 6891 6.1.2 (OPT RDATA is a sequence of {OPTION-CODE, OPTION-LENGTH, OPTION-DATA} options): a grammar repetition of options has no count
#       to stop at, it can run into the next RR (two parses of one message) and leaves the message tail growable, which costs 0.15 s per reply and breaks
#       the throughput limit (todo 1); the options are bounded by RDLENGTH and the TLV structure is checked by the where opt_tlv_ok; nearest <opt_rdata>.
# TODO: RFC 1035 4.1.4: compression pointers other than to the zone name, to the owner of an earlier update RR (chain), to the suffix of the zone name and
#       to a name inside the RDATA of an earlier RR (<req_update_ptr_forms>): pointers at every other position of a message (a pointer to the n-th owner of
#       a message with a variable number of RRs, pointers inside the RDATA of types with several names such as SOA and MINFO, pointers between the
#       sections of a request that carries prerequisites) need the octet offsets of the whole message, which Fandango computes only by a `where`
#       equality per pointer position (todo 1: one equality per RR position multiplies the planning cost of every UPDATE request); nearest <pointer_zone>.
