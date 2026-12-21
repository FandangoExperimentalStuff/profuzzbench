# SIP/2.0 (RFC 3261 and the updates listed in refs/spec/manifest.json), UDP transport, Fandango as UAC / client.
# Sources: refs/spec/rfc3261.txt (syntax: section 25; transactions: 17; dialogs: 12), rfc4320, rfc5393, rfc5621,
#          rfc5630, rfc5954, rfc6026, rfc6141, rfc8217, rfc3326, rfc3327, rfc3428, rfc3581, rfc3966, rfc3986,
#          rfc7616 (Digest), rfc8866 (SDP).
# Details: see REPORT.md for coverage and the TODOs.

# ===================================================================================================
# TEST SETUP: everything the test setup decides is configured in this block (environment variables).
# ===================================================================================================
import os
import random
import hashlib

# Where Fandango sends from (the Via sent-by of its requests; the driver binds this local port) and
# the host part of every address of record / Request-URI.
CLIENT_HOST = os.environ.get("SIP_CLIENT_HOST", "127.0.0.1")
MP_BOUNDARY = "bnd" + "".join(random.choice("0123456789abcdef") for _ in range(12))     # the boundary parameter of the multipart bodies that are sent
CLIENT_PORT = os.environ.get("SIP_CLIENT_PORT", "5070")
# the Contact of a REGISTER names another port of the client than the one the driver listens on: a registrar that forwards a request to a registered
# contact (repro, a proxy) then does not send the client its own INVITE (a forwarded request would arrive while the client waits for a response)
CLIENT_REG_PORT = os.environ.get("SIP_CLIENT_REG_PORT", "5071")
SIP_DOMAIN = os.environ.get("SIP_DOMAIN", "127.0.0.1")
# Targets that requests address (every session picks from these lists).
SIP_USERS = [u for u in os.environ.get("SIP_USERS", "alice,bob").split(",") if u]      # addresses of record
# Note on FreeSWITCH: mod_sofia binds UDP 5060 about 1.25 s before it is RUNNING; a request in that window gets "503 Maximum Calls In Progress".
# That is a legal reply (any final response is accepted wherever the spec lets a server refuse) and the test wrapper cannot hide it.
SIP_CALLEES = [u for u in os.environ.get("SIP_CALLEES", "100").split(",") if u]         # INVITE / MESSAGE targets
# Targets that answer and hang up by themselves a moment later: the server sends a BYE (RFC 3261 15.1.2). An INVITE to one of them waits for that BYE
# (<exch_invite_hangup>), so the BYE never crosses a message the client is generating. Without such a target the BYE does not come and the wait ends.
SIP_HANGUP_CALLEES = [u for u in os.environ.get("SIP_HANGUP_CALLEES", "").split(",") if u]
SIP_RING_CALLEES = [u for u in os.environ.get("SIP_RING_CALLEES", "").split(",") if u]  # targets that ring first
# Configured credentials (user:password pairs) and the realm the server challenges with.
SIP_AUTH_USER = os.environ.get("SIP_AUTH_USER", "alice")
SIP_AUTH_PASSWORD = os.environ.get("SIP_AUTH_PASSWORD", "alicepw")
SIP_REALM = os.environ.get("SIP_REALM", "asterisk")
# Seconds the client waits for a final response to an INVITE after a provisional one before it cancels.
SIP_RING_WAIT = os.environ.get("SIP_RING_WAIT", "2")
# Seconds the client waits for the final response of a non-INVITE request that the server may leave unanswered. The spec lets a client wait Timer F =
# 64*T1 = 32 s (RFC 3261 17.1.2.2), which is the default here. # TODO: rfc3261.txt 17.1.2.2 at <quiet_start>: the sut.json of the servers sets 2.5 s, because the
# driver ends a session with `no answer after <symbol>` once it has waited its response timeout (3 s) for a reply in a state in which only remote messages are
# expected (measured: a 6.4 s quiet timer gave 19 such violations in one run); a timer of 32 s therefore cannot be used and every exchange that accepts
# silence waits 2.5 s (a server that answers later than 2.5 s is treated as silent, and its late reply arrives as <unsolicited> / unexpected message).
SIP_NON_INVITE_WAIT = os.environ.get("SIP_NON_INVITE_WAIT", "32")
# Seconds the client waits before its first request of a session (see <start>).
# Seconds the client waits for the BYE of a target that hangs up by itself (below the driver's response timeout).
SIP_HANGUP_WAIT = os.environ.get("SIP_HANGUP_WAIT", "2.5")
SIP_STARTUP_WAIT = os.environ.get("SIP_STARTUP_WAIT", "0.1")
# The port the server listens on (the port of the endpoint in sut.json); used in the Request-URI forms with a port and in Route.
SIP_PORT = os.environ.get("SIP_PORT", "5060")
# Whether received responses must echo Call-ID, CSeq, From and Via of a request of the session (off only for the offline
# tests, which parse single messages without their request).
CHECK_ECHO = os.environ.get("SIP_CHECK_ECHO", "1") == "1"
# Names of the tolerated deviations of a server (see tolerances.json); empty by default.
TOLERATED = os.environ.get("TOLERATED", "")


def tolerated(name):
    return name in [t.strip() for t in TOLERATED.split(",") if t.strip()]


def _digest_hash(algorithm):
    name = algorithm.lower().replace("-sess", "")
    if name == "sha-256":
        return hashlib.sha256
    if name == "sha-512-256":
        return lambda data: hashlib.new("sha512_256", data)
    return hashlib.md5


def digest_response(user, realm, password, method, uri, nonce, qop, nc, cnonce, algorithm="MD5", body=""):
    """RFC 7616 3.4.1 / RFC 2617: the request-digest for MD5, SHA-256, SHA-512-256 and their -sess variants, with qop auth, auth-int or none."""
    def h(text):
        return _digest_hash(algorithm)(text.encode()).hexdigest()
    ha1 = h(f"{user}:{realm}:{password}")
    if algorithm.lower().endswith("-sess"):
        ha1 = h(f"{ha1}:{nonce}:{cnonce}")
    ha2 = h(f"{method}:{uri}:{h(body)}" if qop == "auth-int" else f"{method}:{uri}")
    if qop:
        return h(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    return h(f"{ha1}:{nonce}:{ha2}")


import re
import codecs

REQUEST_SYMBOLS = {"<req_options>", "<req_register_add>", "<req_register_fetch>", "<req_register_remove_all>",
                   "<req_register_remove>", "<req_message>", "<req_invite>", "<req_ack_2xx>", "<req_ack_non2xx>",
                   "<req_cancel>", "<req_bye>"}
INVITE_SYMBOLS = {"<req_invite>"}
RESPONSE_SYMBOLS = {"<resp_100>", "<resp_18x>", "<resp_2xx>", "<resp_3xx>", "<resp_4xx>", "<resp_401>", "<resp_407>",
                    "<resp_5xx>", "<resp_6xx>"}


def _is_response(name):
    return name is not None and re.fullmatch(r"<resp_(\d{3}|\dxx|18x)(_inv|_ninv)?>", name) is not None


def _canon(name):
    """The symbol of a response without the suffix of the CSeq-method partition (<resp_2xx_inv> and <resp_2xx_ninv> are <resp_2xx> for every check that reads the history)."""
    if name is not None and name.startswith("<resp_") and name.endswith(("_inv>", "_ninv>")):
        return name[:name.rindex("_")] + ">"
    return name


def _name(node):
    return node.symbol.name() if node.symbol.is_non_terminal else None


_MESSAGES_CACHE = {}


def messages_before(node):
    """The protocol messages of the session that precede `node` (a message), as (symbol, text) in session order."""
    root = node
    while root.parent is not None:
        root = root.parent
    cached = _MESSAGES_CACHE.get(id(node))
    if cached is not None and cached[0] is node and cached[1] is node.parent and cached[2] is root:
        return cached[3]
    found = []
    stack = [root]
    while stack:
        current = stack.pop()
        if current is node:
            break
        name = _canon(_name(current))
        if name is not None and (name.startswith("<req_") or _is_response(name) or name in ("<request_in>", "<request_bye_in>", "<request_invite_in>", "<request_ack_in>")):
            found.append((name, str(current)))
            continue
        stack.extend(reversed(current.children))
    if len(_MESSAGES_CACHE) > 4000:
        _MESSAGES_CACHE.clear()
    _MESSAGES_CACHE[id(node)] = (node, node.parent, root, found)
    return found


def header_line(text, *names):
    """The first header line (with CRLF) of the SIP message text named like one of `names` (lower case)."""
    head = text.split("\r\n\r\n", 1)[0].split("\r\n")
    for line in head[1:]:
        if ":" in line and line.split(":", 1)[0].strip().lower() in names:
            return line.rstrip() + "\r\n"
    return ""


def header_value(text, *names):
    line = header_line(text, *names)
    return line.split(":", 1)[1].strip() if line else ""


def last_sent(node, method):
    """The nearest preceding request the client sent whose method is `method`."""
    for name, text in reversed(messages_before(node)):
        if name is not None and name.startswith("<req_") and text.startswith(method + " "):
            return text
    return ""


# C98 (RFC 3261 12.2.1.1): the CSeq numbers of the requests of a dialog are contiguous. Requests that match no dialog (another Call-ID, To tag or From tag) and the request
# whose CSeq is below the previous one are no requests of the dialog: they do not count for the CSeq of the next request of the dialog. The breakers with another Call-ID or tag
# carry a CSeq far above the dialog's (+7): Asterisk answers a BYE with 500 (Invalid CSeq) when its CSeq equals that of the preceding request with a wrong Call-ID.
OFF_DIALOG_REQUESTS = ("<req_options_dialog_call_id>", "<req_options_dialog_to_tag>", "<req_options_dialog_from_tag>", "<req_options_dialog_cseq_low>")


def last_nonack_request(node):
    """The last non-ACK request of the client (the CSeq of the next request of the dialog is higher than its CSeq)."""
    for name, text in reversed(messages_before(node)):
        if name is not None and name.startswith("<req_") and not text.startswith("ACK ") and name not in OFF_DIALOG_REQUESTS:
            return text
    return ""


def route_lines(text):
    """The Route field rows of a request, as the CANCEL and the ACK for a non-2xx response repeat them (RFC 3261 9.1, 17.1.1.3)."""
    return all_header_lines(text, "route")


def last_invite(node):
    """The INVITE the pending INVITE transaction belongs to: the nearest INVITE of the client, except an INVITE sent inside the early dialog (<req_invite_early>, C119) whose
    final response the client has already acknowledged: the first INVITE is still in progress then."""
    history = messages_before(node)
    for i in range(len(history) - 1, -1, -1):
        name, text = history[i]
        if name is not None and name.startswith("<req_") and text.startswith("INVITE "):
            if name == "<req_invite_early>" and any(n == "<req_ack_non2xx>" for n, _ in history[i + 1:]):
                continue
            return text
    return ""


def early_response(node):
    """The provisional response that created the early dialog of the pending INVITE (RFC 3261 12.1.1): the latest 1xx of it with a To tag (the latest one when none has a tag)."""
    call_id = header_value(last_invite(node), "call-id", "i")
    latest = ""
    for name, text in reversed(messages_before(node)):
        if name == "<resp_18x>" and header_value(text, "call-id", "i") == call_id and cseq_method(text) == "INVITE":
            if _tag_of(header_value(text, "to", "t")):
                return text
            latest = latest or text
    return latest


def early_ruri(node):
    """The Request-URI of a request in the early dialog: the Contact of the provisional response (the remote target), the Request-URI of the INVITE when it has none (12.2.1.1)."""
    early = early_response(node)
    return dialog_ruri(early, early) if early and contact_uri(early) else request_target(last_invite(node))


def early_route_row(node):
    early = early_response(node)
    return dialog_route_row(early, early) if early else ""


def accept_lacks_multipart(node):
    """C12 (RFC 5621 4.2): an earlier response of the session showed an Accept field without multipart (no multipart/* and no */* among its media ranges)."""
    for name, text in messages_before(node):
        if _is_response(name):
            ranges = [r.split(";")[0].strip().lower() for n, v in header_rows(text) if n == "accept" for r in split_commas(v)]
            if ranges and not any(r == "*/*" or r.startswith("multipart/") or r == "multipart/*" for r in ranges):
                return True
    return False


def multipart_session_type(node, breaking_c12):
    """The media type of a session part of a sent multipart body (both values have 15 characters, so the Content-Length stays). A session description is not sent in a multipart body
    once an earlier response showed an Accept without multipart (C12): the C256 breaker then labels its parts application/xml; the C12 breaker, which sends it, is sent only then."""
    lacks = accept_lacks_multipart(node)
    return "application/sdp" if (lacks if breaking_c12 else not lacks) else "application/xml"


def last_challenge(node):
    for name, text in reversed(messages_before(node)):
        if name in ("<resp_401>", "<resp_407>"):
            return text
    return ""


def has_header(text, *names):
    return header_line(text, *names) != ""


def status_code(text):
    parts = text.split("\r\n", 1)[0].split(" ")
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0


def _uri_and_tag(value):
    uri = re.search(r"<([^>]*)>", value)
    tag = re.search(r"(?i);\s*tag\s*=\s*([^;>\s,]+)", value)
    return (uri.group(1) if uri else value.split(";")[0].strip(), tag.group(1) if tag else "")


def response_required_fields_ok(text):
    """The header fields the spec requires in the response by its status code (RFC 3261 8.2.1, 8.2.2.3, 8.2.3, 10.3, 20.5, 22)."""
    code = status_code(text)
    if code == 401:
        return has_header(text, "www-authenticate")
    if code == 407:
        return has_header(text, "proxy-authenticate")
    if code == 405:
        return has_header(text, "allow")
    if code == 420:
        return has_header(text, "unsupported")
    if code == 421:
        return has_header(text, "require")
    if code == 423:
        return has_header(text, "min-expires")
    if 200 <= code < 300 and header_value(text, "cseq").endswith("INVITE"):
        return has_header(text, "contact")
    return True


def challenge_param(text, param):
    value = header_value(text, "www-authenticate", "proxy-authenticate")
    match = re.search(r'(?i)\b' + param + r'\s*=\s*(?:"([^"]*)"|([^,\s]+))', value)
    return (match.group(1) if match.group(1) is not None else match.group(2)) if match else ""


def credential_response(request_text, user, password, method, challenge_text):
    """The request-digest (RFC 7616 3.4.1, MD5) of the credentials in `request_text` for the configured user."""
    value = header_value(request_text, "authorization", "proxy-authorization")

    def field(name):
        match = re.search(r'(?i)(?:^|[ ,])' + name + r'\s*=\s*(?:"([^"]*)"|([^,\s]+))', value)
        return (match.group(1) if match.group(1) is not None else match.group(2)) if match else ""
    qop = field("qop")
    return digest_response(user, challenge_param(challenge_text, "realm"), password, method, request_target(request_text),
                           challenge_param(challenge_text, "nonce"), qop, field("nc"), field("cnonce"),
                           field("algorithm") or "MD5", message_body(request_text))


def challenge_algorithm(text):
    """The algorithm the challenge names (MD5 when it names none)."""
    return challenge_param(text, "algorithm") or "MD5"


def challenge_qop(text):
    """The qop the client answers with: auth when offered, else auth-int, else none (RFC 7616 3.4)."""
    offered = [q.strip().lower() for q in challenge_param(text, "qop").split(",")]
    return "auth" if "auth" in offered else ("auth-int" if "auth-int" in offered else "")


def credential_tail(challenge_text):
    """', algorithm=<the challenged algorithm>' plus cnonce/qop/nc exactly when the challenge offers a qop, and userhash=true when the challenge has it."""
    algorithm = challenge_algorithm(challenge_text)
    qop = challenge_qop(challenge_text)
    userhash = ", userhash=true" if challenge_param(challenge_text, "userhash").lower() == "true" else ""
    if qop:
        cnonce = hashlib.md5(challenge_param(challenge_text, "nonce").encode()).hexdigest()[:16]
        return ", algorithm=" + algorithm + ', cnonce="' + cnonce + '", qop=' + qop + ", nc=00000001" + userhash
    return ", algorithm=" + algorithm + userhash


def credential_tail_auth_int(challenge_text):
    """F78 (RFC 7616 3.4): the credentials' tail that answers qop=auth-int when the challenge offers it next to auth (A2 then includes H(entity-body)); the usual tail otherwise."""
    offered = [q.strip().lower() for q in challenge_param(challenge_text, "qop").split(",")]
    tail = credential_tail(challenge_text)
    return tail.replace(", qop=auth,", ", qop=auth-int,") if "auth-int" in offered else tail


def credential_tail_without_qop(challenge_text):
    """The credentials' tail of a request that leaves out qop (and cnonce, nc) although the challenge offered it (the breaking request of C224)."""
    return ", algorithm=" + challenge_algorithm(challenge_text)


def credential_tail_other_qop(challenge_text):
    """The credentials' tail with a qop value the challenge did not offer (C299): auth-int when only auth is offered, auth when only auth-int is offered, otherwise auth-conf."""
    offered = [q.strip().lower() for q in challenge_param(challenge_text, "qop").split(",")]
    qop = "auth-int" if "auth" in offered and "auth-int" not in offered else ("auth" if "auth-int" in offered and "auth" not in offered else "auth-conf")
    cnonce = hashlib.md5(challenge_param(challenge_text, "nonce").encode()).hexdigest()[:16]
    return ", algorithm=" + challenge_algorithm(challenge_text) + ', cnonce="' + cnonce + '", qop=' + qop + ", nc=00000001"


def other_nonce(nonce):
    """A nonce the server did not issue (the stale-nonce request of F81)."""
    return "0" + nonce[1:] if nonce[:1] != "0" else "1" + nonce[1:]


def username_field(challenge_text, user):
    """The username parameter of the credentials: the user, or H(user:realm) with the challenged algorithm when the challenge says userhash=true (RFC 7616 3.4.4)."""
    if challenge_param(challenge_text, "userhash").lower() == "true":
        digest = _digest_hash(challenge_algorithm(challenge_text))
        return 'username="' + digest((user + ":" + challenge_param(challenge_text, "realm")).encode()).hexdigest() + '"'
    return 'username="' + user + '"'


def challenge_offers_qop(text):
    return challenge_qop(text) != ""


def last_response(node, final_only=True, success_only=False, method=""):
    for name, text in reversed(messages_before(node)):
        if _is_response(name) and (not success_only or name == "<resp_2xx>") \
                and (not final_only or name not in ("<resp_100>", "<resp_18x>")) \
                and (not method or header_value(text, "cseq").endswith(method)):
            return text
    return ""


def remote_target_source(node):
    """The latest message that set the remote target of the dialog (RFC 3261 12.2.1.2, 12.2.2, RFC 6141 4.2): the 2xx to an INVITE of the client, or an INVITE / UPDATE of the
    server (a target-refresh request that the client, as its UAS, answered with a 2xx) with a Contact, whichever came last."""
    call_id = header_value(last_invite(node), "call-id", "i")
    history = messages_before(node)
    for index in range(len(history) - 1, -1, -1):
        name, text = history[index]
        if name == "<resp_2xx>" and header_value(text, "cseq").endswith("INVITE"):
            return text
        if name in ("<request_in>", "<request_invite_in>") and text.split(" ", 1)[0] in ("INVITE", "UPDATE") and has_header(text, "contact", "m") and header_value(text, "call-id", "i") == call_id:
            # only a request that the client answered with a 2xx refreshes the target (RFC 6141 4.2): an INVITE that met the client's own pending INVITE got a 491 (invite_in_response_text)
            if name == "<request_invite_in>" and _invite_pending_in(history[:index], call_id):
                continue
            return text
    return ""


def all_header_lines(text, *names):
    head = text.split("\r\n\r\n", 1)[0].split("\r\n")
    return "".join(line.rstrip() + "\r\n" for line in head[1:]
                   if ":" in line and line.split(":", 1)[0].strip().lower() in names)


def last_request_in(node):
    for name, text in reversed(messages_before(node)):
        if name in ("<request_in>", "<request_bye_in>", "<request_invite_in>"):
            return text
    return ""


def invite_pending(request, node):
    """C120 (RFC 3261 14.2): the client has an INVITE of the dialog of `request` (same Call-ID) that no final response has answered yet."""
    return _invite_pending_in(messages_before(node), header_value(request, "call-id", "i"))


def _invite_pending_in(history, call_id):
    """The client's latest INVITE of `call_id` in `history` (a list of (symbol, text)) has no final response in it."""
    for i in range(len(history) - 1, -1, -1):
        name, text = history[i]
        if name is not None and name.startswith("<req_") and text.startswith("INVITE ") and header_value(text, "call-id", "i") == call_id:
            return not any(_is_response(n) and status_code(t) >= 200 and header_value(t, "call-id", "i") == call_id and header_value(t, "cseq").split() == header_value(text, "cseq").split()
                           for n, t in history[i + 1:])
    return False


def invite_in_response_text(request, node):
    """The reply of the client to an INVITE of the server (RFC 3261 14.2, 12.2.2): 491 (Request Pending) while the client's own INVITE of the dialog has no final response,
    else a 200 with a Contact and the answer to the offer."""
    head = all_header_lines(request, "via", "v") + header_line(request, "from", "f") + to_line_with_tag(request) + header_line(request, "call-id", "i") + header_line(request, "cseq")
    if invite_pending(request, node):
        return "SIP/2.0 491 Request Pending\r\n" + head + "Content-Length: 0\r\n\r\n"
    offer = message_body(request) if message_body(request).startswith("v=0") else "v=0\r\nm=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    body = sdp_answer_for(offer)
    return ("SIP/2.0 200 OK\r\n" + head + "Contact: <sip:%s:%s>\r\n" % (CLIENT_HOST, CLIENT_PORT)
            + "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body.encode()), body))


def ok_response_text(request):
    """The 200 OK to a request of the server (RFC 3261 8.2.6.2): Via values, From, To (with a tag), Call-ID and CSeq of the request, no body."""
    return ("SIP/2.0 200 OK\r\n" + all_header_lines(request, "via", "v") + header_line(request, "from", "f") + to_line_with_tag(request)
            + header_line(request, "call-id", "i") + header_line(request, "cseq") + "Content-Length: 0\r\n\r\n")


def to_line_with_tag(text):
    line = header_line(text, "to", "t")
    if "tag=" not in line.lower() and line:
        line = line.rstrip() + ";tag=" + hashlib.md5(text.encode("latin-1", "replace")).hexdigest()[:10] + "\r\n"
    return line


def credential_lines(text):
    return header_line(text, "authorization") + header_line(text, "proxy-authorization")


def request_target(text):
    parts = text.split("\r\n", 1)[0].split(" ")
    return parts[1] if len(parts) > 2 else ""


def contact_uri(text):
    value = header_value(text, "contact", "m")
    match = re.search(r"<([^>]*)>", value)
    return match.group(1) if match else value.split(";")[0]


def sdp_answer_for(offer):
    """An answer to the session description `offer` (RFC 3264 6): one m= line per offered one, in order, with the first offered format (and its rtpmap)."""
    lines = [l for l in offer.split("\r\n")]
    out = ["v=0", "o=- 1 1 IN IP4 " + CLIENT_HOST, "s=-", "c=IN IP4 " + CLIENT_HOST, "t=0 0"]
    port = 40000
    for i, line in enumerate(lines):
        match = re.match(r"m=(\S+) (\d+) (\S+) (\S+)", line)
        if not match:
            continue
        media, offered_port, proto, fmt = match.groups()
        out.append("m=%s %d %s %s" % (media, 0 if offered_port == "0" else port, proto, fmt))
        port += 2
        for later in lines[i + 1:]:
            if later.startswith("m="):
                break
            if later.startswith("a=rtpmap:" + fmt + " "):
                out.append(later)
    return "\r\n".join(out) + "\r\n"


def ack_entity_text(invite, response):
    """The end of the ACK for a 2xx: no body when the INVITE carried the offer; the answer to the offer of the 2xx when it did not (RFC 3261 13.2.1)."""
    if message_body(invite) or not message_body(response).startswith("v=0"):
        return "Content-Length: 0\r\n\r\n"
    body = sdp_answer_for(message_body(response))
    return "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body.encode()), body)


def last_redirect(node):
    for name, text in reversed(messages_before(node)):
        if name == "<resp_3xx>":
            return text
    return ""


def redirect_target(text, fallback=""):
    """The Request-URI of the request that follows a 3xx: its Contact URI without header fields (RFC 3261 8.1.3.4); the old target when it has none."""
    raw = contact_uri(text).split("?", 1)[0].strip()
    method_param = re.search(r"(?i);\s*method=([^;?]*)", raw)
    if method_param and method_param.group(1).strip().upper() != "INVITE":
        return fallback         # C183 (RFC 3261 19.1.5): the method parameter gives the method of the request formed from the URI; no INVITE is formed from a URI for another method
    value = re.sub(r";\s*method=[^;?]*", "", raw)   # the method parameter is not placed in the Request-URI
    return value if re.fullmatch(r"sips?:[A-Za-z0-9@.:_+~!*'()&$,/%=\-]+(;[A-Za-z0-9@.:_+~!*'()&$,/%=\-]+)*", value) else fallback


def redirect_target_dropped(text, fallback=""):
    """The Contact URI of a 3xx without any URI parameter (the breaking form of C182, C184: transport, maddr, ttl, user and unknown parameters are dropped from the Request-URI)."""
    value = redirect_target(text, fallback)
    return value.split(";")[0] if value else value


def sips_copy(line):
    """The Contact field of a REGISTER with the SIPS version of the SIP Contact `line` (same user, host, port and expiry, scheme sips: C268, RFC 5630 5.1.1.1)."""
    uri = re.search(r"<sip:([^>]*)>", line)
    expires = re.search(r"(?i);\s*expires\s*=\s*(\d+)", line)
    if not uri:
        return ""
    return "Contact: <sips:" + uri.group(1) + ">" + (";expires=" + expires.group(1) if expires else "") + "\r\n"


def contact_scheme_for(ruri, route_row):
    """The scheme of the Contact of a request: sips when its Request-URI or its top Route is a SIPS URI (RFC 3261 8.1.1.8, RFC 5630 5.1.1.2, C29)."""
    top = re.search(r"<\s*(sips?):", route_row.split(",")[0]) if route_row else None
    return "sips" if ruri.strip().lower().startswith("sips:") or (top and top.group(1).lower() == "sips") else "sip"


def last_client_request(node):
    """The text of the last request the client sent (a retransmission repeats it byte for byte, RFC 3261 17.1.1.2, 17.1.2.2)."""
    for name, text in reversed(messages_before(node)):
        if name is not None and name.startswith("<req_"):
            return text
    return ""


def _other_char(ch):
    return "y" if ch == "z" else "z"


def other_value_line(line):
    """The header line with a value that differs from `line` in its first character (another Call-ID)."""
    name, _, value = line.partition(":")
    value = value.strip()
    return name + ": " + _other_char(value[:1]) + value[1:] + "\r\n"


def other_tag_line(line):
    """The header line with another tag parameter."""
    return re.sub(r"(?i)(;\s*tag=)([^;>\s]+)", lambda m: m.group(1) + _other_char(m.group(2)[0]) + m.group(2)[1:], line, count=1)


def other_uri_line(line):
    """The header line with another user in its URI."""
    return re.sub(r"(sips?:)([^@>;\s]+)@", lambda m: m.group(1) + "zz" + m.group(2) + "@", line, count=1)


def other_branch_line(line):
    """The Via line with another branch."""
    return re.sub(r"(branch=z9hG4bK)(\w)", lambda m: m.group(1) + _other_char(m.group(2)), line, count=1)


def contact_lines_expires(request, expires):
    """The Contact lines of the last REGISTER with the expires parameter set to `expires` (a refresh or removal names the same bindings, RFC 3261 10.2.4, 10.2.2)."""
    out = []
    for line in all_header_lines(request, "contact", "m").split("\r\n"):
        if line:
            # a Contact without the parameter (the expiry came from the Expires field or the default) gets it, so the removal (expires=0) names the binding also for these forms (F54)
            out.append(re.sub(r"(?i);\s*expires\s*=\s*\d+", ";expires=" + expires, line) if re.search(r"(?i);\s*expires\s*=\s*\d+", line) else line + ";expires=" + expires)
    return "".join(line + "\r\n" for line in out)


def contact_lines_plain(request):
    """The Contact lines of the last REGISTER without an expires parameter (the Expires header field then applies to them, RFC 3261 10.2.1.1)."""
    return re.sub(r"(?i);\s*expires\s*=\s*\d+", "", all_header_lines(request, "contact", "m"))


def route_set(text):
    """The route set of a dialog the UAC created with the 2xx `text`: the Record-Route values reversed (RFC 3261 12.1.2)."""
    values = [v for row in header_values(text, "record-route") for v in split_commas(row)]
    return list(reversed(values))


def _loose(route):
    return any(p.strip().lower() == "lr" or p.strip().lower().startswith("lr=") for p in route.split(">", 1)[-1].split(";")) \
        or re.search(r"(?i);\s*lr\b", route) is not None


def dialog_response(node):
    """The 2xx that created the dialog of the latest INVITE (the first 2xx to an INVITE with its Call-ID): the route set is fixed by it and no target refresh changes it (12.1.2, 12.2.1.2)."""
    call_id = header_value(last_invite(node), "call-id", "i")
    for name, text in messages_before(node):
        if name == "<resp_2xx>" and header_value(text, "cseq").endswith("INVITE") and header_value(text, "call-id", "i") == call_id:
            return text
    return ""


def dialog_ruri(creating, latest=None):
    """The Request-URI of a request in a dialog: the remote target (Contact of the latest 2xx), or the first route URI of the route set fixed by the
    dialog-creating 2xx `creating` when that is a strict router (12.2.1.1)."""
    text = latest if latest is not None else creating
    routes = route_set(creating)
    if routes and not _loose(routes[0]):
        return uri_of(routes[0])
    target = contact_uri(text)
    if re.match(r"(?i)tel:", target) and re.search(r"(?i);m-", target):
        # RFC 3966 5.4: a tel URI with a mandatory (m-) parameter this client does not understand is not used; the address of record (To) stands in
        return uri_of(header_value(text, "to", "t")) or target
    return target


def other_ruri(uri):
    """A Request-URI other than `uri` (another user).  A target without a user part (Asterisk's Contact `sip:127.0.0.1:5060`) gets a user: prefixing the host with `wrong-`
    would give a host name the grammar of <request_uri> cannot derive, and the generator would search for it until it is stopped."""
    match = re.match(r"(?i)(sips?:)(.*)$", uri)
    if not match:
        return "sip:wrong@" + CLIENT_HOST
    rest = match.group(2)
    return match.group(1) + ("wrong-" if "@" in rest else "wrong@") + rest


def wrong_route_row(creating):
    """Route fields that are not the route set of the dialog (12.2.1.1): a Route although the set is empty, none although it is not."""
    return "" if route_set(creating) else "Route: <sip:wrong.example.com;lr>\r\n"


def dialog_route_row(creating, latest=None):
    """The Route header field of a request in a dialog (12.2.1.1): the route set fixed by the dialog-creating 2xx `creating`, with the remote target (Contact of the
    latest 2xx) appended for a strict router."""
    text = latest if latest is not None else creating
    routes = route_set(creating)
    if not routes:
        return ""
    if not _loose(routes[0]):
        routes = routes[1:] + ["<" + contact_uri(text) + ">"]
    return "Route: " + ", ".join(routes) + "\r\n"


def branch_of(text):
    match = re.search(r"branch=([^;,\s]+)", header_value(text, "via", "v"))
    return "branch=" + match.group(1) if match else ""


def cseq_number(text):
    parts = header_value(text, "cseq").split()
    return int(parts[0]) if parts and parts[0].isdigit() else 0


# ---------------------------------------------------------------------------------------------------
# Checks on received messages: mandatory requirements of RFC 3261 and the updates (see constraint_coverage.json)
# ---------------------------------------------------------------------------------------------------
SINGLE_VALUE_FIELDS = {"from": "from", "f": "from", "to": "to", "t": "to", "call-id": "call-id", "i": "call-id", "cseq": "cseq",
                       "max-forwards": "max-forwards", "content-length": "content-length", "l": "content-length",
                       "content-type": "content-type", "c": "content-type", "expires": "expires", "min-expires": "min-expires",
                       "date": "date", "mime-version": "mime-version", "organization": "organization", "priority": "priority",
                       "subject": "subject", "s": "subject", "timestamp": "timestamp", "user-agent": "user-agent",
                       "server": "server", "retry-after": "retry-after", "reply-to": "reply-to", "content-disposition": "content-disposition"}
# fields whose values carry parameters (C8: a parameter name occurs once in one value)
PARAM_FIELDS = ("record-route", "route", "path", "content-type", "c", "content-disposition", "reply-to", "retry-after", "reason", "call-info", "alert-info",
                "error-info", "accept", "accept-encoding", "accept-language", "contact", "m", "from", "f", "to", "t")
AUTH_FIELDS = ("www-authenticate", "proxy-authenticate", "authorization", "proxy-authorization", "authentication-info", "proxy-authentication-info")
# Table 2 and 3 of RFC 3261, entries "-" (not applicable, 20) for responses: (header names, lowest and highest status code the "where" column names, methods whose column is "-").
# Rows are copied from the tables; "R" rows (requests only) are no entries here because "may only appear in requests" is no obligation (decided in review), so request-only
# fields (Max-Forwards, Route, ...) in a response are accepted (C188). Error-Info is "-" for ACK only, so it is no entry.
NOT_APPLICABLE_IN_RESPONSE = (
    (("accept", "accept-encoding", "accept-language"), 200, 299, ("BYE", "CANCEL")),
    (("accept", "accept-encoding", "accept-language"), 415, 415, ("CANCEL",)),
    (("alert-info",), 180, 180, ("BYE", "CANCEL", "OPTIONS", "REGISTER")),
    (("allow",), 100, 699, ("CANCEL",)),
    (("authentication-info",), 200, 299, ("CANCEL",)),
    (("call-info", "organization"), 100, 699, ("BYE", "CANCEL")),
    (("contact", "m"), 200, 299, ("BYE", "CANCEL")),
    (("contact", "m"), 300, 399, ("CANCEL",)),
    (("contact", "m"), 485, 485, ("CANCEL",)),
    (("contact", "m"), 100, 199, ("BYE", "CANCEL", "OPTIONS", "REGISTER")),
    (("content-disposition", "content-encoding", "e", "content-language", "content-type", "c", "mime-version"), 100, 699, ("CANCEL",)),
    (("expires",), 100, 699, ("BYE", "CANCEL", "OPTIONS")),
    (("min-expires",), 423, 423, ("BYE", "CANCEL", "INVITE", "OPTIONS")),
    (("proxy-authenticate",), 407, 407, ("CANCEL",)),
    (("record-route",), 180, 189, ("REGISTER",)),
    (("record-route",), 200, 299, ("REGISTER",)),
    (("reply-to",), 100, 699, ("BYE", "CANCEL", "OPTIONS", "REGISTER")),
    (("require",), 100, 699, ("CANCEL",)),
    (("unsupported",), 420, 420, ("CANCEL",)),
    (("www-authenticate",), 401, 401, ("CANCEL",)),
    (("www-authenticate",), 407, 407, ("CANCEL",)),
)


def _not_applicable(text, rows):
    """C188: a header field of the response that the tables mark "-" in the column of the response's method (and status)."""
    method = cseq_method(text).upper()
    mo = re.match(r"(?:SIP|sip)/2\.0 ([0-9]{3})", text)  # [PFB-SIP-T3] see README.md
    code = int(mo.group(1)) if mo else 0
    names = {n for n, _ in rows}
    return any(names & set(fields) and lo <= code <= hi and method in methods for fields, lo, hi, methods in NOT_APPLICABLE_IN_RESPONSE)


STANDARD_OPTION_TAGS = {"100rel", "path", "timer", "replaces", "norefersub", "gruu", "outbound", "join", "early-session", "sec-agree", "precondition",
                        "resource-priority", "tdialog", "target-dialog", "sdp-anat", "from-change", "histinfo", "eventlist", "recipient-list-invite", "199"}
REGISTERED_CHARSETS = {"us-ascii", "utf-8", "utf-16", "utf-16be", "utf-16le", "utf-32", "iso-8859-1", "iso-8859-2", "iso-8859-3",
                       "iso-8859-4", "iso-8859-5", "iso-8859-6", "iso-8859-7", "iso-8859-8", "iso-8859-9", "iso-8859-10",
                       "iso-8859-13", "iso-8859-14", "iso-8859-15", "iso-8859-16", "windows-1250", "windows-1251", "windows-1252",
                       "windows-1253", "windows-1254", "windows-1255", "windows-1256", "windows-1257", "windows-1258", "koi8-r",
                       "koi8-u", "shift_jis", "euc-jp", "iso-2022-jp", "gb2312", "gbk", "gb18030", "big5", "euc-kr", "iso-2022-kr",
                       "ibm437", "ibm850", "ibm852", "ibm866", "tis-620", "macintosh"}


def header_rows(text):
    """(lower-case name, value) of every header row of a message; folded lines belong to the row before."""
    rows = []
    for line in text.split("\r\n\r\n", 1)[0].split("\r\n")[1:]:
        if line[:1] in (" ", "\t") and rows:
            rows[-1][1] += " " + line.strip()
        elif ":" in line:
            name, value = line.split(":", 1)
            rows.append([name.strip().lower(), value.strip()])
    return [(n, v) for n, v in rows]


def header_values(text, *names):
    return [v for n, v in header_rows(text) if n in names]


def message_body(text):
    parts = text.split("\r\n\r\n", 1)
    return parts[1] if len(parts) > 1 else ""


def split_commas(value):
    """The comma-separated values of a field value (commas inside <> and quotes do not separate)."""
    out, depth, quoted, current = [], 0, False, ""
    for ch in value:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch == "<":
            depth += 1
        elif not quoted and ch == ">":
            depth = max(depth - 1, 0)
        if ch == "," and depth == 0 and not quoted:
            out.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        out.append(current.strip())
    return out


def cseq_method(text):
    parts = header_value(text, "cseq").split()
    return parts[1] if len(parts) > 1 else ""


def param_names(value, via=False):
    """Lower-case parameter names after the address (From/To/Contact) or after the sent-by (Via)."""
    if via:
        rest = value.split(";", 1)[1] if ";" in value else ""
    else:
        rest = value.rsplit(">", 1)[1] if ">" in value else (value.split(";", 1)[1] if ";" in value else "")
    return [p.split("=", 1)[0].strip().lower() for p in rest.split(";") if p.strip()]


def _pct_norm(text):
    return re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)) if chr(int(m.group(1), 16)) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~" else "%" + m.group(1).upper(), text)


def _addr_norm(value, drop_tag=False):
    value = value.strip()
    match = re.match(r'^(.*?)<([^>]*)>(.*)$', value)
    if match:
        display, uri, rest = match.group(1).strip().strip('"').strip(), match.group(2).strip(), match.group(3)
    else:
        bare = re.match(r"^(\S*?@[^;\s]*)(.*)$", value)         # an addr-spec with a user part: ; , ? may be part of the user, the parameters follow the host
        if bare:
            display, uri, rest = "", bare.group(1).strip(), bare.group(2)
        else:
            display, uri, rest = "", value.split(";")[0].strip(), ";" + ";".join(value.split(";")[1:])
    uri = _pct_norm(uri)                                 # RFC 3986 6.2.2.2: %XX of an unreserved character equals the character, the hex digits are upper case
    params = []
    for part in rest.split(";"):
        name, _, val = part.partition("=")
        name = name.strip().lower()
        if name and not (drop_tag and name == "tag"):
            params.append((name, val.strip().strip('"')))
    return display, uri, tuple(sorted(params))


def _tag_of(value):
    match = re.search(r"(?i);\s*tag\s*=\s*([^;>\s,]+)", value)
    return match.group(1) if match else ""


def _via_norm(value):
    parts = [x.strip() for x in value.split(";")]
    params = []
    for part in parts[1:]:
        name, _, val = part.partition("=")
        name = name.strip().lower()
        if name and name not in ("received", "rport"):
            params.append((name, val.strip()))
    return re.sub(r"\s+", "", parts[0]).lower(), tuple(sorted(params))


def via_values(text):
    return [v for row in header_values(text, "via", "v") for v in split_commas(row)]


def find_request(text, prior):
    """The request of the session (name, text) that this response answers: same Call-ID, CSeq and top Via branch (a response to a request whose CSeq
    could not be read may leave the CSeq out; then Call-ID and branch match). A request with bare line feeds is returned with CRLF line ends."""
    best = (None, "")
    for sent_name, sent in reversed(prior):
        if sent_name is None or not sent_name.startswith("<req_"):
            continue
        sent = re.sub(r"\r?\n", "\r\n", sent)
        if header_value(sent, "call-id", "i") == header_value(text, "call-id", "i") and branch_of(sent) == branch_of(text):
            if header_value(sent, "cseq").split() == header_value(text, "cseq").split():
                return sent_name, sent
            if not header_value(text, "cseq") and not best[0]:
                best = (sent_name, sent)
    return best


def option_tags(values):
    return {t.strip().lower() for v in values for t in v.split(",") if t.strip()}


def uri_of(value):
    match = re.search(r"<([^>]*)>", value)
    return (match.group(1) if match else value.split(";")[0]).strip()


def domain_name_ok(host):
    if re.fullmatch(r"[0-9.]+|\[[0-9A-Fa-f:.]+\]|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*", host):
        return True
    return re.fullmatch(r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.?", host) is not None


def _is_response_text(text):
    return text.startswith("SIP/") or (tolerated("lower_case_sip_version") and text.startswith("sip/2.0 "))  # [PFB-SIP-T3] see README.md


def _contact_values(row):
    """The Contact values of one row: a comma separates two values only when a new value (a URI with a scheme, a name-addr or a quoted display name) follows it."""
    return re.split(r",(?=\s*(?:<|\"|[A-Za-z][A-Za-z0-9+.\-]*:|[A-Za-z0-9\-.!%*_+`\x27~ ]*<))", row)


def _bare_special(value):
    """True when `value` (a From, To or Contact value) is an addr-spec without angle brackets whose URI holds a comma, a question mark or (in the user part) a semicolon."""
    value = value.strip()
    if "<" in value or value == "*":
        return False
    match = re.match(r"^(\S*?@[^;\s]*)", value)
    if match:
        user, _, host = match.group(1).partition("@")
        return re.search(r"[;,?]", user) is not None or re.search(r"[,?]", host) is not None
    return re.search(r"[,?]", value.split(";")[0]) is not None


def _decode_codings(data, codings):
    """The body decoded by the content codings in the given order (gzip, deflate and identity); None when a coding is not one this check can decode or the data does not decode."""
    import gzip, zlib
    for coding in codings:
        try:
            if coding in ("gzip", "x-gzip"):
                data = gzip.decompress(data)
            elif coding == "deflate":
                data = zlib.decompress(data)
            elif coding != "identity":
                return None
        except Exception:
            return None
    return data


def _encoding_order_ok(text):
    """RFC 3261 20.12 (C194): the Content-Encoding values are listed in the order they were applied, so the body decodes by undoing the last one first. A body that decodes only in
    the listed order (first value undone first) and not in the reverse order is listed in the wrong order; what this check cannot decode is not judged."""
    codings = [c.strip().lower() for n, v in header_rows(text) if n in ("content-encoding", "e") for c in split_commas(v) if c.strip()]
    body = message_body(text)
    if len(codings) < 2 or not body:
        return True
    try:
        data = body.encode("latin-1")
    except Exception:
        return True
    if _decode_codings(data, list(reversed(codings))) is not None:
        return True
    return _decode_codings(data, codings) is None


def message_generic_ok(text, request=""):
    """Rules of RFC 3261 7, 20 that hold for every message: one row of a single-value field (C6), a parameter name once (C8), Content-Type with a body (C10, C198),
    Reason protocols differ (C231), Path values carry lr (C232), no IM URI in Record-Route / Route (C250)."""
    rows = header_rows(text)
    seen = set()
    echoed = set()      # a response repeats a parameter of the request it answers (From / To / Via echoed byte for byte)
    for name, value in header_rows(request):
        if name in ("from", "f", "to", "t", "via", "v"):
            names = param_names(value, via=name in ("via", "v"))
            if len(names) != len(set(names)):
                echoed.add({"f": "from", "t": "to", "v": "via", "m": "contact"}.get(name, name))
    for name, value in rows:
        key = SINGLE_VALUE_FIELDS.get(name)
        if key is not None:
            if key in seen:
                return False
            seen.add(key)
        if name in ("from", "f", "to", "t", "contact", "m", "via", "v") and {"f": "from", "t": "to", "v": "via", "m": "contact"}.get(name, name) not in echoed:
            for one in split_commas(value) if name in ("contact", "m", "via", "v") else [value]:
                names = param_names(one, via=name in ("via", "v"))
                if len(names) != len(set(names)):
                    return False
    for name, value in rows:
        if name in PARAM_FIELDS and name not in ("from", "f", "to", "t", "contact", "m"):
            for one in split_commas(value) if name in ("record-route", "route", "path", "call-info", "alert-info", "error-info", "accept", "accept-encoding", "accept-language", "reason") else [value]:
                names = param_names(one)
                if len(names) != len(set(names)):
                    return False
        if name in AUTH_FIELDS:
            names = [m.group(1).lower() for m in re.finditer(r'(?:^|[\s,])([A-Za-z][A-Za-z0-9\-]*)\s*=\s*(?:"(?:[^"\\]|\\.)*"|[^\s,]*)', re.sub(r"^\s*\w+\s+", " ", value))]
            if len(names) != len(set(names)):
                return False
        if name == "cseq":
            digits = value.split()[0] if value.split() else ""
            if digits.isdigit() and int(digits) >= 2 ** 32 and value.split() != header_value(request, "cseq").split():
                return False       # C199: a CSeq number is a 32-bit unsigned integer (a response repeats the request's CSeq, valid or not)
    if message_body(text) != "" and not any(n in ("content-type", "c") for n, _ in rows):
        return False
    body, media = message_body(text), header_value(text, "content-type", "c").split(";")[0].strip().lower()
    if body and media == "application/sdp" and not re.match(r"v=[0-9]+\r\n", body):
        return False            # C10: the media type of Content-Type selects the payload grammar: application/sdp is a session description
    if body and media.startswith("multipart/") and not body.startswith("--"):
        return False            # C10: a multipart body starts with a delimiter
    echoed_addresses = {v.strip() for n, v in header_rows(request) if n in ("from", "f", "to", "t", "contact", "m")}
    for name, value in rows:
        for one in _contact_values(value) if name in ("contact", "m") else [value]:       # a Contact row lists several values: the separating comma is no URI comma
            if name in ("from", "f", "to", "t", "contact", "m") and _bare_special(one) and one.strip() not in echoed_addresses:
                return False        # C190, C193, C288, C289: a URI with , ; or ? is in angle brackets (a response may repeat the request's own value)
    allowed = option_tags([v for n, v in rows if n == "allow"])        # the methods of all Allow rows of the message (a list may be spread over rows, 7.3.1)
    if "invite" in allowed and not {"ack", "cancel"} <= allowed:
        return False            # C191: Allow lists ACK and CANCEL with INVITE
    if _is_response_text(text) and _not_applicable(text, rows):      # C188: "-" in the column of the method
        return False
    if not _encoding_order_ok(text):
        return False            # C194: Content-Encoding values are listed in the order the codings were applied
    protocols = [one.split(";")[0].strip().lower() for n, v in rows if n == "reason" for one in split_commas(v)]
    if len(protocols) != len(set(protocols)):
        return False
    request_paths = {one.strip() for n, v in header_rows(request) if n == "path" for one in split_commas(v)}
    for n, v in rows:
        if n == "path" and any(";lr" not in one.replace(" ", "").lower() and one.strip() not in request_paths for one in split_commas(v)):
            return False        # C232 (RFC 3327 4): every Path value carries the lr parameter (a registrar may repeat a value of the request, which is a request of the grammar that breaks it)
        if n in ("record-route", "route") and re.search(r"<\s*im:", v, re.I):
            return False
    return True


def _answered(tail):
    """(text, prior messages, request name, request text) of the response that `tail` completes; None for any other message."""
    message = tail.parent
    name = _name(message) if message is not None else None
    if name is None or not name.startswith("<resp_") or not CHECK_ECHO:
        return None
    text = str(message)
    prior = messages_before(message)
    req_name, req = find_request(text, prior)
    return text, prior, req_name, req


def _echo_parts(tail):
    ctx = _answered(tail)
    if ctx is None or not ctx[2]:
        return None
    return ctx[0], ctx[3]


def _uri_echo_ok(want, got):  # [PFB-SIP-T6] see README.md
    """The URI is echoed, or lacks only the components RFC 3261 19.1.1 (Table 1) does not allow in From and To (port, transport, maddr, ttl, lr, headers)."""  # [PFB-SIP-T6] see README.md
    if want == got:  # [PFB-SIP-T6] see README.md
        return True  # [PFB-SIP-T6] see README.md
    user, at, rest = want.rpartition("@")  # [PFB-SIP-T6] see README.md
    host, *params = rest.split("?", 1)[0].split(";")  # [PFB-SIP-T6] see README.md
    kept = [p for p in params if p.split("=", 1)[0].lower() not in ("transport", "maddr", "ttl", "lr")]  # [PFB-SIP-T6] see README.md
    return tolerated("echo_without_disallowed_uri_parts") and got == user + at + ";".join([re.sub(r":[0-9]+$", "", host)] + kept)  # [PFB-SIP-T6] see README.md


def _addr_echo_ok(req_value, got_value, drop_tag):
    """The address of the response equals the request's (a request with a repeated tag parameter is answered with either)."""
    want, got = _addr_norm(req_value, drop_tag), _addr_norm(got_value, drop_tag)
    if want == got:
        return True
    if want[0] == got[0] and want[2] == got[2] and _uri_echo_ok(want[1], got[1]):  # [PFB-SIP-T6] see README.md
        return True  # [PFB-SIP-T6] see README.md
    return len([p for p in want[2] if p[0] == "tag"]) > 1 and got[:2] == want[:2] and set(got[2]) <= set(want[2])


def check_echo_request(tail):
    """RFC 3261 8.2.6.2: a response is the answer to a request of the session (Call-ID, top Via branch and CSeq echoed)."""
    ctx = _answered(tail)
    return ctx is None or bool(ctx[2])


def check_echo_cseq(tail):
    """RFC 3261 8.2.6.2: the response copies the CSeq of the request (a 400 for a CSeq that cannot be read may leave it out)."""
    parts = _echo_parts(tail)
    if parts is None:
        return True
    text, req = parts
    return header_value(text, "cseq").split() == header_value(req, "cseq").split() or (status_code(text) == 400 and not header_value(text, "cseq"))


FROM_BREAKING_REQUESTS = ("<req_options_from_bare>", "<req_options_no_from>")


def check_echo_from(tail):
    """RFC 3261 8.2.6.2: the From of the response equals the From of the request. The request that breaks the From syntax on purpose (a bare addr-spec holding ; , ?, C190)
    gets any reply: the spec says nothing on what a response echoes for a From that cannot be read, so a 400 without From, a cut From or the echo are all accepted."""
    ctx = _answered(tail)
    if ctx is not None and ctx[2] in FROM_BREAKING_REQUESTS:
        return True
    parts = _echo_parts(tail)
    return parts is None or _addr_echo_ok(header_value(parts[1], "from", "f"), header_value(parts[0], "from", "f"), False)


def check_echo_to(tail):
    """RFC 3261 8.2.6.2: the To of the response equals the To of the request (URI only when the request's To has no tag); a tag is kept, or added to an untagged To (not by a 100)."""
    parts = _echo_parts(tail)
    if parts is None:
        return True
    text, req = parts
    req_to, got_to = header_value(req, "to", "t"), header_value(text, "to", "t")
    if _tag_of(req_to):
        return _addr_echo_ok(req_to, got_to, True) and (_tag_of(req_to) == _tag_of(got_to) or len(re.findall(r"(?i);\s*tag\s*=", req_to)) > 1)
    # an untagged To: the response has the same URI and a tag added by the UAS (not by a 100); the same tag in all responses is a UAS-only rule (a forking
    # proxy relays the tags of several UASs), so it is not checked (C59)
    if req_to and not _uri_echo_ok(_addr_norm(req_to, True)[1], _addr_norm(got_to, True)[1]):  # [PFB-SIP-T6] see README.md
        return False
    return not (req_to and status_code(text) != 100 and not _tag_of(got_to))


def check_echo_via(tail):
    """RFC 3261 8.2.6.2: the Via values of the response equal those of the request in order."""
    parts = _echo_parts(tail)
    return parts is None or [_via_norm(v) for v in via_values(parts[1])] == [_via_norm(v) for v in via_values(parts[0])]


def check_unsupported_media(tail):
    """RFC 3261 21.4.13: a 415 lists the acceptable formats in Accept, Accept-Encoding or Accept-Language, whichever the request got wrong."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    if status_code(text) != 415:
        return True
    if header_value(req, "content-encoding", "e") and not has_header(text, "accept-encoding"):
        return False
    if header_value(req, "content-language") and not has_header(text, "accept-language"):
        return False
    return not (message_body(req) and not header_value(req, "content-encoding", "e") and not header_value(req, "content-language")
                and not has_header(text, "accept"))


# in-dialog requests of the grammar that a UAS may reject before it updates its remote sequence number (another Request-URI, To URI or From URI)
UNRECORDED_DIALOG_REQUESTS = ("<req_options_dialog_ruri>", "<req_options_dialog_to_uri>", "<req_options_dialog_from_uri>")


def _cseq_below_earlier(req, prior):
    """True when `req` belongs to a dialog (it has a To tag) and an earlier request (sent before it) of the client in the same dialog (Call-ID, From tag, To tag) has a higher CSeq number."""
    to_tag = _tag_of(header_value(req, "to", "t"))
    if not to_tag:
        return False
    for name, earlier in prior:
        if name is None or not name.startswith("<req_"):
            continue
        if earlier is req or re.sub(r"\r?\n", "\r\n", earlier) == req:
            break                   # only the requests sent before `req` count: a late reply to it is not judged against a request sent after it
        if earlier.startswith("ACK ") or earlier.startswith("CANCEL ") or earlier == req or name in UNRECORDED_DIALOG_REQUESTS:
            continue
        # the dialog-creating INVITE has no To tag yet, but its CSeq is the first remote sequence number of the UAS
        same_to = _tag_of(header_value(earlier, "to", "t")) == to_tag or (earlier.startswith("INVITE ") and not _tag_of(header_value(earlier, "to", "t")))
        if header_value(earlier, "call-id", "i") == header_value(req, "call-id", "i") and same_to \
                and _tag_of(header_value(earlier, "from", "f")) == _tag_of(header_value(req, "from", "f")) and cseq_number(earlier) > cseq_number(req):
            return True
    return False


def check_status_fields(tail):
    """The header fields a status code requires (RFC 3261 8.2.1, 8.2.2.3, 8.2.3, 10.3, 21.4) and the replies a method never gets (22.1)."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    code, method = status_code(text), cseq_method(text)
    if not response_required_fields_ok(text):
        return False
    if method in ("ACK", "CANCEL") and code in (401, 407):
        return False
    if code >= 200 and method not in ("ACK", "CANCEL") and _cseq_below_earlier(req, prior) and code != 500 and not (400 <= code < 500 and code not in (405, 406, 413, 415, 416, 420)) \
            and code not in (501, 503, 505):
        return False                # C106: an in-dialog request whose CSeq is below that of an earlier request of the dialog is rejected with a 500 (by a UAS that has the dialog)
    request_require = option_tags(header_values(req, "require") + header_values(req, "proxy-require"))
    if code == 405 and method.lower() in option_tags(header_values(text, "allow")):
        return False
    if code == 420:
        # 21.4.15, 8.2.2.3, 16.3: the 420 of a UAS or a proxy lists the option tags it did not understand: those of the request that are no standard
        # tag (the tags this client sends are all unknown to a server) and nothing the request did not carry; a CANCEL or an ACK never gets a 420 (Require is ignored)
        listed = option_tags(header_values(text, "unsupported"))
        if not listed or not listed <= request_require or not (request_require - STANDARD_OPTION_TAGS) <= listed or method in ("CANCEL", "ACK"):
            return False
    if code == 405:
        # 8.2.1: the Allow of a 405 lists the methods the UAS supports, so every method the session has seen answered by a 2xx
        shown = {cseq_method(t).lower() for n, t in prior if _is_response(n) and 200 <= status_code(t) < 300}
        if not shown <= option_tags(header_values(text, "allow")) | {""}:
            return False
    if code < 300 and option_tags(header_values(text, "require")) - option_tags(header_values(req, "supported", "k")):
        return False
    return True


def check_timestamp(tail):
    """RFC 3261 8.2.6.1: a 100 (Trying) copies the Timestamp of the request (the delay part cannot be checked: the grammar has no clock)."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    if tolerated("trying_without_timestamp") and status_code(text) == 100 and not header_value(text, "timestamp"):  # [PFB-SIP-T4] see README.md
        return True  # [PFB-SIP-T4] see README.md
    return not (status_code(text) == 100 and header_value(req, "timestamp")
                and header_value(req, "timestamp").split()[0] != (header_value(text, "timestamp").split() or [""])[0])


def check_dialog_response(tail):
    """RFC 3261 12.1.1, 13.3.1.4, 15.1.2, 3428 7: dialog-establishing responses carry a SIP(S) Contact and keep the To tag, a 2xx to an INVITE carries the
    session description, a 2xx to a MESSAGE has no body and no Contact, a BYE gets a 2xx."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    code, method = status_code(text), cseq_method(text)
    got_to = header_value(text, "to", "t")
    if method == "INVITE" and (200 <= code < 300 or (101 <= code < 200 and _tag_of(got_to))):
        contact = contact_uri(text)
        if not contact or not re.match(r"(?i)sips?:", contact):
            return False
    if method == "INVITE" and 200 <= code < 300:
        if "application/sdp" not in header_value(text, "content-type", "c").lower() or not message_body(text).startswith("v=0"):
            return False
    if method == "INVITE" and message_body(text).startswith("v=0"):
        # 13.2.1: once the answer has been sent (in the 2xx), a later response to the same INVITE carries no other session description (no further offer)
        for n, t in prior:
            if _is_response(n) and 200 <= status_code(t) < 300 and header_value(t, "call-id", "i") == header_value(text, "call-id", "i") \
                    and header_value(t, "cseq").split() == header_value(text, "cseq").split() and message_body(t).startswith("v=0") \
                    and message_body(t) != message_body(text) and _tag_of(header_value(t, "to", "t")) == _tag_of(got_to):  # [PFB-SIP-C2] see README.md
                return False
    if method == "MESSAGE" and 200 <= code < 300 and (has_header(text, "contact", "m") or message_body(text)):
        return False
    if method == "INVITE" and req_name == "<req_invite_early>" and code >= 200:
        # C119 (RFC 3261 14.2): an INVITE inside the dialog while the first INVITE has no final response yet: 500 with Retry-After of 0 to 10 s
        retry = re.match(r"\s*(\d+)", header_value(text, "retry-after"))
        return code == 500 and retry is not None and int(retry.group(1)) <= 10
    if method == "BYE" and req_name in ("<req_bye>", "<req_bye_early>") and code >= 200 and not (200 <= code < 300 or code in (401, 407)) \
            and not (code in (408, 481) and any(n == "<request_bye_in>" for n, _ in prior)):
        return False
    return True


def _register_aor(request):
    """The address of record a REGISTER request binds (the To URI, RFC 3261 10.2): bindings are per address of record."""
    return uri_of(header_value(request, "to", "t")).lower()


def _register_effects(request, bindings, removed, durable_only=False):
    """Applies the Contact values of a REGISTER request that got a 2xx to the bindings the session has set up (RFC 3261 10.2.1.1, 10.2.2). With durable_only an earlier
    binding that asked for less than 1000 s is left out (the grammar has no clock, such a binding may have expired when a later response lists the bindings)."""
    default = header_value(request, "expires")
    for row in header_values(request, "contact", "m"):
        for c in split_commas(row):
            if c.strip() == "*":
                removed |= bindings
                bindings.clear()
                continue
            expires = re.search(r"(?i);\s*expires\s*=\s*(\d+)", c)
            value = expires.group(1) if expires else default
            key = uri_of(c)
            if value is not None and value.strip() == "0":
                bindings.discard(key)
                removed.add(key)
            elif durable_only and value is not None and value.strip().isdigit() and int(value) < 1000:
                bindings.discard(key)
            else:
                bindings.add(key)
                removed.discard(key)


def final_repeated(node):  # [PFB-SIP-T1] see README.md
    """The response is final and repeats the Call-ID, CSeq and Via branch of an earlier final response of the session."""  # [PFB-SIP-T1] see README.md
    text = str(node)  # [PFB-SIP-T1] see README.md
    return status_code(text) >= 200 and any(_is_response(n) and status_code(t) >= 200 and header_value(t, "call-id", "i") == header_value(text, "call-id", "i")  # [PFB-SIP-T1] see README.md
                                            and cseq_number(t) == cseq_number(text) and cseq_method(t) == cseq_method(text) and branch_of(t) == branch_of(text) for n, t in messages_before(node))  # [PFB-SIP-T1] see README.md
# [PFB-SIP-T1] see README.md
def check_register_response(tail):
    """RFC 3261 10.3 step 8: a registrar sends no 6xx and no Record-Route; the 2xx lists every binding (Contact) the session has set up and no removed one, and
    each with an expires parameter (the registrar chooses the interval; its size is not checked: FINAL decision, a longer interval than requested is no violation)."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    code = status_code(text)
    if cseq_method(text) != "REGISTER" or not req.startswith("REGISTER "):
        return True
    if tolerated("final_reply_twice") and any(_is_response(n) and status_code(t) >= 200 and header_value(t, "call-id", "i") == header_value(text, "call-id", "i")  # [PFB-SIP-T1] see README.md
                                              and cseq_number(t) == cseq_number(text) and cseq_method(t) == cseq_method(text) and branch_of(t) == branch_of(text) for n, t in prior):  # [PFB-SIP-T1] see README.md
        return True  # [PFB-SIP-T1] see README.md
    if code >= 600 or has_header(text, "record-route"):
        return False
    if (req_name == "<req_register_cseq_low>" and 200 <= code < 300
            and any(_is_response(n) and cseq_method(t) == "REGISTER" and 200 <= status_code(t) < 300 and header_value(t, "call-id", "i") == header_value(req, "call-id", "i")
                    for n, t in prior)):
        return False            # C71: a REGISTER that repeats the CSeq of the Call-ID's binding (10.3 steps 6 and 7: the update is aborted); the binding is shown by an earlier 2xx of the session to this Call-ID
    request_contacts = [c.strip() for row in header_values(req, "contact", "m") for c in split_commas(row)]
    request_default = header_value(req, "expires")
    sips = [c for c in request_contacts if uri_of(c).lower().startswith("sips:")]
    invalid_star = "*" in request_contacts and (len(request_contacts) > 1 or request_default.strip() not in ("0", ""))
    invalid_sips = bool(sips) and (len(sips) != len([c for c in request_contacts if c != "*"]) or not req.split(" ", 2)[1].lower().startswith("sips:")) and not (tolerated("sips_contact_over_sip") and 200 <= code < 300)  # [PFB-SIP-T2] see README.md
    if (invalid_star or invalid_sips) and code >= 200 and code not in (400, 401, 403, 404, 407):
        return False            # C79 (Contact * with other Contacts or a non-zero expiration), C269, C280 (a SIPS Contact needs a SIPS Request-URI and only SIPS Contacts): the registrar
                                # answers 400 (RFC 3261 10.3 step 6, RFC 5630 5.2); only the checks before it (401 / 407 authentication, 403, 404) can come first, never a 2xx or another status
    if 200 <= code < 300:
        contacts = [c for row in header_values(text, "contact", "m") for c in split_commas(row)]
        if any("expires" not in param_names(c) for c in contacts):
            return False
        bindings, removed, seen = set(), set(), []
        for name, earlier in prior:
            if _is_response(name) and cseq_method(earlier) == "REGISTER" and 200 <= status_code(earlier) < 300:
                _, earlier_request = find_request(earlier, seen)
                if earlier_request and _register_aor(earlier_request) == _register_aor(req):
                    _register_effects(earlier_request, bindings, removed, True)
            seen.append((name, earlier))
        _register_effects(req, bindings, removed)
        listed = {uri_of(c) for c in contacts}
        if not bindings <= listed or listed & removed:
            return False
    return True


def check_challenge(tail):
    """RFC 3261 22, RFC 7616 3.5, 3.7: no Basic challenge, one algorithm per Digest challenge of a response, Authentication-Info with qop carries rspauth, cnonce and nc."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    if status_code(text) in (401, 407):
        algorithms = []
        for challenge in [v for n, v in header_rows(text) if n in ("www-authenticate", "proxy-authenticate")]:
            if challenge.lower().startswith("basic"):
                return False
            if challenge.lower().startswith("digest"):
                match = re.search(r'(?i)algorithm\s*=\s*"?([A-Za-z0-9\-]+)', challenge)
                algorithms.append(match.group(1).lower() if match else "md5")
        if len(algorithms) != len(set(algorithms)):
            return False
    info = header_value(text, "authentication-info", "proxy-authentication-info")
    if info and re.search(r"(?i)qop\s*=\s*\"?auth", info):
        sent_auth = header_value(req, "authorization", "proxy-authorization")
        for field in ("rspauth", "cnonce", "nc"):
            if not re.search(r"(?i)\b" + field + r"\s*=", info):
                return False
        for field in ("cnonce", "nc"):
            got = re.search(r"(?i)\b" + field + r'\s*=\s*"?([^",\s]+)', info)
            want = re.search(r"(?i)\b" + field + r'\s*=\s*"?([^",\s]+)', sent_auth)
            if got and want and got.group(1) != want.group(1):
                return False
    return True


def via_rport_request_valued(via_node):
    """RFC 3581 4: only a request whose rport has NO value obliges the server to fill it and to insert `received`; the response to a request whose rport already
    has a value (C234, <req_options_rport_value>) may repeat it without `received`, which is no deviation (so <via_parm_rport_unreceived> needs no tolerance there)."""
    message = via_node
    while message is not None and not (_name(message) or "").startswith("<resp_"):
        message = message.parent
    if message is None:
        return False
    text = str(message)
    _, req = find_request(text, messages_before(message))
    sent = via_values(req)[:1] if req else []
    return bool(sent) and bool(re.search(r"(?i);\s*rport\s*=\s*[0-9]", sent[0]))


def check_rport(tail):
    """RFC 3581 4, RFC 3261 18.2.1: received carries the source address of the request; a response that fills rport carries the source port of the request; once a response of the session has shown that the server supports it,
    every later response to a request that sent rport fills it."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    top, sent = via_values(text)[:1], via_values(req)[:1]
    if not top:
        return True
    names = {p.partition("=")[0].strip().lower(): p.partition("=")[2].strip() for p in top[0].split(";")[1:]}
    shown = any(_is_response(n) and re.search(r"(?i);\s*rport\s*=\s*\d", (via_values(t) or [""])[0]) for n, t in prior)
    if "rport" in names:
        return names["rport"] == CLIENT_PORT if names["rport"] else not shown
    return not (shown and sent and "rport" in param_names(sent[0], via=True))


def check_content_encoding(tail):
    """RFC 3261 20.12 (C195): a response uses only the content encodings that the Accept-Encoding of its request lists."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    used = [e.strip().lower() for row in header_values(text, "content-encoding", "e") for e in row.split(",") if e.strip()]
    if not used:
        return True
    if not has_header(req, "accept-encoding"):
        return True             # without Accept-Encoding the server only SHOULD assume identity (20.2): no obligation
    allowed = [e.split(";")[0].strip().lower() for row in header_values(req, "accept-encoding") for e in row.split(",") if e.strip()]
    return "*" in allowed or all(e in allowed for e in used)


def check_redirect(tail):
    """RFC 5630 5.4 (C284): a 3xx to the request for a target that the session has registered with a SIP Contact redirects to a SIP Contact (never a SIPS one)."""
    ctx = _answered(tail)
    if ctx is None:
        return True
    text, prior, req_name, req = ctx
    if not 300 <= status_code(text) < 400:
        return True
    # every Contact value of every Contact row is looked at (a SIPS Contact next to a SIP one meets the MUST); the scheme is the URI scheme of the value, not a text search
    contacts = [c.strip() for row in header_values(text, "contact", "m") for c in split_commas(row) if c.strip()]
    if any(uri_of(c).lower().startswith("sip:") for c in contacts):
        return True
    target = _register_aor(req)
    bindings, removed, seen = set(), set(), []
    for name, earlier in prior:
        if _is_response(name) and cseq_method(earlier) == "REGISTER" and 200 <= status_code(earlier) < 300:
            _, earlier_request = find_request(earlier, seen)
            if earlier_request and _register_aor(earlier_request) == target:
                _register_effects(earlier_request, bindings, removed, True)       # bindings still in force (removals and bindings that may have expired are dropped)
        seen.append((name, earlier))
    return not any(uri.lower().startswith("sip:") for uri in bindings)       # the target is registered with a SIP Contact (still in force) and the 3xx has no SIP Contact: violation


def check_remote_target(tail):
    """RFC 3261 12.2.1.2, 12.2.2, RFC 6141 4.2, 4.6, 4.7 (C285, C286, C287): a request the server sends in the dialog has the remote target in force as Request-URI: the Contact
    of the INVITE (or re-INVITE) of the client that a 2xx answered; a re-INVITE that drew an error or only a provisional response does not change it (empty route set)."""
    message = tail.parent
    if message is None or _name(message) not in ("<request_in>", "<request_bye_in>", "<request_invite_in>"):
        return True
    text = str(message)
    prior = messages_before(message)
    target, seen, route_set = None, [], False
    for name, earlier in prior:
        if _is_response(name) and name == "<resp_2xx>" and cseq_method(earlier) == "INVITE" and header_value(earlier, "call-id", "i") == header_value(text, "call-id", "i"):
            _, request = find_request(earlier, seen)
            if request and request.startswith("INVITE ") and has_header(request, "contact", "m"):
                if target is None:
                    route_set = has_header(earlier, "record-route")
                target = uri_of(header_value(request, "contact", "m"))
        seen.append((name, earlier))
    if target is None or route_set:
        return True
    parts = text.split(" ", 2)
    return len(parts) < 2 or parts[1].strip().lower() == target.strip().lower()


def check_generic(tail):
    """Rules that hold for every message (RFC 3261 7, 20; 3326, 3327, 3428): see message_generic_ok."""
    message = tail.parent
    if message is None or _name(message) is None:
        return True
    ctx = _answered(tail)
    return message_generic_ok(str(message), ctx[3] if ctx and ctx[2] else "")


def _part_headers(part):
    head, _, _ = part.partition("\r\n\r\n") if "\r\n\r\n" in part else (part.rstrip("\r\n"), "", "")
    return header_rows("X / SIP/2.0\r\n" + head + "\r\n\r\n")


def _disposition(rows, media):
    """(disposition type, handling) of a header block: the type defaults to session for application/sdp and to render otherwise (RFC 3261 20.11)."""
    for name, value in rows:
        if name == "content-disposition":
            pieces = [x.strip() for x in value.split(";")]
            handling = [x.split("=", 1)[1].strip().strip('"').lower() for x in pieces[1:] if x.lower().startswith("handling") and "=" in x]
            return pieces[0].lower(), (handling[0] if handling else None)
    return ("session" if media == "application/sdp" else "render"), None


def multipart_ok(text, nested=False):
    """RFC 5621 and RFC 2046 5.1: a multipart body has the delimiters of the boundary parameter of its Content-Type and a close delimiter; the handling parameter of
    the body and of its parts is required or optional (a required multipart/mixed holds only optional parts: 8.2); multipart/alternative: one disposition type for
    the body and all its parts, distinct content types for session and early-session (6.2); a body is referenced only forward (9.2: cid: before the part)."""
    ctype = header_value(text, "content-type", "c")
    media = ctype.split(";")[0].strip().lower()
    if not media.startswith("multipart/"):
        return True
    match = re.search(r'(?i);\s*boundary\s*=\s*(?:"([^"]*)"|([^;\s]+))', ctype)
    if not match:
        return False
    boundary = match.group(1) if match.group(1) is not None else match.group(2)
    body = message_body(text)
    pieces = re.split(r"(?:^|\r\n)--" + re.escape(boundary) + r"(--)?[ \t]*(?=\r\n|$)", body)
    # re.split with one group: [preamble, close?, part, close?, part, ...]
    if len(pieces) < 4 or pieces[-2] != "--":
        return False
    parts = [pieces[i] for i in range(2, len(pieces), 2) if i < len(pieces)]
    closes = [pieces[i] for i in range(1, len(pieces), 2)]
    if closes.count("--") != 1 or closes[-1] != "--":
        return False
    parts = [p for p in parts if p != "" or True][:-1] if parts and parts[-1].strip("\r\n") == "" else parts
    rows = header_rows(text)
    kind, handling = _disposition(rows, media)
    if not nested and handling not in ("required", "optional") and media in ("multipart/mixed", "multipart/alternative", "multipart/related"):
        return False            # C257, C259, C261 (RFC 5621 8.2): the UA sets handling explicitly to required or optional
    if handling not in (None, "required", "optional"):
        return False
    types, kinds, ids, refs_before = [], [], [], []
    position = 0
    for part in parts:
        inner = part[2:] if part.startswith("\r\n") else part
        part_rows = _part_headers(inner) if inner else []
        part_media = ""
        for name, value in part_rows:
            if name in ("content-type", "c"):
                part_media = value.split(";")[0].strip().lower()
        part_kind, part_handling = _disposition(part_rows, part_media)
        if part_media.startswith("multipart/"):       # F85: a nested multipart body is checked with its own boundary (the handling rules bind the top level only)
            head, _, rest = inner.partition("\r\n\r\n")
            if not multipart_ok("X / SIP/2.0\r\n" + head + "\r\n\r\n" + rest, True):
                return False
        if media == "multipart/mixed" and not nested and part_handling not in ("required", "optional"):
            return False        # C258 (RFC 5621 8.2): every top-level part of a multipart/mixed body has handling required or optional
        if media == "multipart/related" and not nested and part_handling not in ("required", "optional"):
            return False        # C261 (RFC 5621 8.2): every top-level part of a multipart/related body has handling required or optional
        if media == "multipart/mixed" and handling == "required" and part_handling == "required":
            return False
        types.append(part_media)
        kinds.append(part_kind)
        for name, value in part_rows:
            if name == "content-id":
                ids.append((value.strip().strip("<>"), position))
        position += 1
    if media == "multipart/alternative":
        if len(set(kinds)) > 1 or (kinds and kinds[0] != kind):
            return False        # C260: the body and all its top-level parts share one disposition type (the default of RFC 3261 20.11 counts when none is given)
        for session_kind in ("session", "early-session"):
            same = [t for t, k in zip(types, kinds) if k == session_kind]
            if len(same) != len(set(same)):
                return False    # C256 (RFC 5621 6.2): distinct content types for the parts with the disposition session or early-session
    if media == "multipart/signed":
        protocol = re.search(r'(?i);\s*protocol\s*=\s*"?([^";\s]+)', ctype)
        if len(parts) != 2 or not protocol or protocol.group(1).lower() != "application/pkcs7-signature" or types[1] != "application/pkcs7-signature":
            return False        # C228 (RFC 3261 23.3): multipart/signed is used only with CMS detached signatures (content part and application/pkcs7-signature part)
        first = parts[0][2:] if parts[0].startswith("\r\n") else parts[0]
        inner_head, _, inner_body = first.partition("\r\n\r\n")
        signed_date = header_value("X / SIP/2.0\r\n" + inner_head + "\r\n\r\n" + inner_body, "date")
        if types[0] == "message/sip":
            signed_date = header_value(inner_body, "date") or signed_date
        outer_date = header_value(text, "date")
        if signed_date and outer_date and signed_date.strip() != outer_date.strip():
            return False        # C230 (RFC 3261 23.4.1.2): the Date of the inner and the outer message is the same
        if cseq_method(text).upper() == "MESSAGE" and not signed_date:
            return False        # C254 (RFC 3428 11.4): a signed MESSAGE carries a Date header field covered by the signature
    for index, part in enumerate(parts):
        for ref in re.findall(r"cid:([^\s>\"]+)", part):
            for cid, at in ids:
                if cid == ref and at < index:
                    return False        # a reference to a body part that appears before it
    return True


def check_multipart(tail):
    message = tail.parent
    if message is None or _name(message) is None:
        return True
    return multipart_ok(str(message))


def _charset_registered(name):
    """A name of the IANA character set registry: the list above, or any name or alias Python's codec registry knows for a text encoding."""
    if name in REGISTERED_CHARSETS:
        return True
    try:
        return bool(codecs.lookup(name)._is_text_encoding)
    except LookupError:
        return False


def sdp_ok(text):
    """RFC 8866 rules on received session descriptions: c= present (5.7), TTL only for IP4 multicast with a value up to 255, no TTL for IP6 multicast,
    no slash notation for unicast or at session level, no k= line (5.12), dynamic payloads have an rtpmap (8.2.3), domain names (5), UTF-8 session
    name unless a charset is given (5.3), registered charsets (6.10)."""
    lines = text.split("\r\n")
    session, media, current = [], [], None
    for line in lines:
        if line.startswith("m="):
            current = [line]
            media.append(current)
        elif current is not None:
            current.append(line)
        else:
            session.append(line)
    connections = [l for l in session if l.startswith("c=")]
    if not connections and not all(any(l.startswith("c=") for l in m) for m in media):
        return False
    if any(l.startswith("k=") for l in lines):
        return False
    for l in lines:
        if not l.startswith("c="):
            continue
        parts = l[2:].split(" ")
        if len(parts) != 3:
            return False
        addrtype, address = parts[1], parts[2]
        host, _, rest = address.partition("/")
        slashes = rest.split("/") if rest else []
        multicast = (addrtype == "IP4" and re.match(r"^(22[4-9]|23[0-9])\.", host) is not None) or (addrtype == "IP6" and host.lower().startswith("ff"))
        if slashes and not multicast:
            return False
        if addrtype == "IP4" and multicast and slashes and (not slashes[0].isdigit() or int(slashes[0]) > 255):
            return False
        if addrtype == "IP6" and slashes and (len(slashes) > 1 or l in connections):
            return False         # C314: no TTL for IP6 multicast; C315: no several addresses at session level
        if not domain_name_ok(host):
            return False
        if l in connections and len(slashes) > 1:
            return False
    for l in lines:
        if l.startswith("o="):
            fields = l[2:].split(" ")
            if len(fields) == 6 and not domain_name_ok(fields[5]):
                return False
    for m in media:
        parts = m[0][2:].split(" ")
        if len(parts) >= 4 and parts[1].isdigit() and int(parts[1]) % 2 == 1 and parts[2].upper().startswith("RTP/") \
                and not any(l.startswith("a=rtcp:") for l in m):
            return False         # C319: an odd RTP port needs a=rtcp (RTCP is not on the next port)
        if len(parts) >= 4 and parts[2].upper().startswith("RTP/") and parts[1].split("/")[0] != "0":   # a rejected stream (port 0, RFC 3264 6) only echoes the formats  # [PFB-SIP-C1] see README.md
            rtpmaps = " ".join(m)
            for fmt in parts[3:]:
                if fmt.isdigit() and 96 <= int(fmt) <= 127 and ("a=rtpmap:" + fmt + " ") not in rtpmaps:
                    return False
        if len(parts) >= 4 and parts[2].lower() == "udp" and not all(re.fullmatch(r"[A-Za-z][A-Za-z0-9\-.]*", f) for f in parts[3:]):
            return False
    charsets = [l[len("a=charset:"):].strip().lower() for l in lines if l.startswith("a=charset:")]
    # C325 (todo): whether a charset name is in the IANA registry is not decided (the registry is no part of refs/spec)
    for l in lines:
        if l.startswith("u="):
            uri = re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:]*)", l[2:])
            if uri and uri.group(1) and not domain_name_ok(uri.group(1)):
                return False
        if l.startswith("e="):
            for host in re.findall(r"@([^\s>)]+)", l[2:]):
                if not domain_name_ok(host):
                    return False
        if l.startswith("a=rtcp:"):
            addr = re.match(r"^a=rtcp:\d+(?: IN IP[46] (\S+))?", l)
            if addr and addr.group(1) and not domain_name_ok(addr.group(1)):
                return False
    for l in lines:
        if l.startswith("s="):
            if not charsets:
                try:
                    l.encode("latin-1").decode("utf-8")
                except (UnicodeDecodeError, UnicodeEncodeError):
                    return False
    for l in lines:
        if l[:2] in ("e=", "p=") and re.search(r"\S\s+\S", l[2:]) and "(" not in l and "<" not in l:
            return False
    return True


def sdp_ok_in_message(node):
    """sdp_ok for a session description whose media type is application/sdp (the type field selects the payload grammar, C10): a body of another media type that
    only looks like SDP is checked by that type's rules (none for text/plain)."""
    message = node
    while message is not None and not (_name(message) or "").startswith(("<resp_", "<req", "<request_")):
        message = message.parent
    if message is None:
        return sdp_ok(str(node))
    media = header_value(str(message), "content-type", "c").split(";")[0].strip().lower()
    if media and media != "application/sdp" and not media.startswith("multipart/"):
        return True
    return sdp_ok(str(node))


def unique_uri_parameters(text):
    """RFC 3261 19.1.1: a URI parameter name occurs once; ttl only with a multicast maddr (and UDP); SIPS needs a reliable transport; RFC 5630: no transport=tls."""
    uri = text.split("?", 1)[0]
    uri = uri.split("@", 1)[1] if "@" in uri else uri
    params = [p for p in uri.split(";")[1:] if p]
    names = [p.split("=", 1)[0].lower() for p in params]
    if len(names) != len(set(names)):
        return False
    values = {p.split("=", 1)[0].lower(): p.split("=", 1)[1].lower() if "=" in p else "" for p in params}
    if values.get("transport") == "tls":
        return False
    if uri.lower().startswith("sips:") and values.get("transport") in ("udp",):
        return False
    if "ttl" in values and not ("maddr" in values and re.match(r"^(22[4-9]|23[0-9])\.|^\[?ff", values["maddr"], re.I) and values.get("transport", "udp") == "udp"):
        return False
    return True


def tel_uri_ok(text):
    """RFC 3966 3, 5.1: a parameter name occurs once; a local number carries phone-context; isub or ext come first, then phone-context, then the other parameters in
    lexicographic order."""
    parts = text[len("tel:"):].split(";")
    names = [p.split("=", 1)[0].lower() for p in parts[1:] if p]
    if len(names) != len(set(names)):
        return False
    if not parts[0].startswith("+") and "phone-context" not in names:
        return False
    ranks = [0 if n in ("isub", "ext") else (1 if n == "phone-context" else 2) for n in names]
    if ranks != sorted(ranks):
        return False
    others = [n for n, r in zip(names, ranks) if r == 2]
    return others == sorted(others)




# ===================================================================================================
# LEXICAL ELEMENTS (RFC 3261 section 25.1, RFC 5954, RFC 3986)
# ===================================================================================================
<crlf> ::= '\r\n'                                    # RFC 3261 7: every line ends in CRLF
<sp> ::= ' '
# TODO: rfc3261.txt 25.1 (LWS, SWS, HCOLON) at <lws>, <hcolon_pre>: the shared rules parse every form, but sent messages
#       only carry plain spaces (no tab, no CRLF folding); not tried on the servers (Fandango generates the default value).
<lws> ::= r'([ \t]*\r\n)?[ \t]+' := ' ' * random.randint(1, 2)   # LWS = [*WSP CRLF] 1*WSP (generated as plain SP, see TODO in REPORT.md)
<sws> ::= <lws>                                       # SWS = [LWS]; used as <sws>?
<hcolon> ::= <hcolon_pre>? ':' <sws>?                 # HCOLON = *( SP / HTAB ) ":" SWS
<hcolon_pre> ::= r'[ \t]+' := ' '
<comma> ::= <sws>? ',' <sws>?                         # COMMA
<semi> ::= <sws>? ';' <sws>?                          # SEMI
<equal> ::= <sws>? '=' <sws>?                         # EQUAL
<slash> ::= <sws>? '/' <sws>?                         # SLASH
<token> ::= r'[A-Za-z0-9\-.!%*_+`~\x27]+'
<word> ::= r'[A-Za-z0-9\-.!%*_+`~\x27()<>:\\\x22/\[\]?{}]+'
<quoted_string> ::= <sws>? r'\x22(?:[\t\x20\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\x00-\x09\x0b\x0c\x0e-\x7f])*\x22'
<digits> ::= r'[0-9]+'
<text_utf8_trim> ::= r'[\x21-\x7e\x80-\xff]+([ \t]+[\x21-\x7e\x80-\xff]+)*'
<header_value> ::= r'[\x21-\x7e\x80-\xff \t]+(\r\n[ \t]+[\x21-\x7e\x80-\xff \t]*)*'   # *(TEXT-UTF8char / LWS)
<delta_seconds> ::= <digits>
<qvalue> ::= r'(0(\.[0-9]{0,3})?|1(\.0{0,3})?)'

# ---------------------------------------------------------------------------------------------------
# URIs (RFC 3261 19.1, 25.1; RFC 5954 IPv6; RFC 3966 tel; RFC 5630 SIPS)
# ---------------------------------------------------------------------------------------------------
<sip_uri> ::= 'sip:' <userinfo>? <hostport> <uri_parameters> <uri_headers>?
<sips_uri> ::= 'sips:' <userinfo>? <hostport> <uri_parameters> <uri_headers>?
<userinfo> ::= <user> (':' <password>?)? '@'
<user> ::= r'(?:[A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2}|[&=+$,;?/])+'
<password> ::= r'(?:[A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2}|[&=+$,])+'
<hostport> ::= <host> (':' <port>)?
<host> ::= <hostname> | <ipv4address> | <ipv6reference>
<hostname> ::= r'(?:(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])\.)*[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.?'
<ipv4address> ::= r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}'
<ipv6reference> ::= '[' <ipv6address> ']'
# RFC 3986 Appendix A (RFC 5954 4.1: the SIP grammar uses it): IPv6address, one nonterminal per alternative of the ABNF
<ipv6address> ::= <ipv6_form_1> | <ipv6_form_2> | <ipv6_form_3> | <ipv6_form_4> | <ipv6_form_5> | <ipv6_form_6> | <ipv6_form_7> | <ipv6_form_8> | <ipv6_form_9>
<ipv6_form_1> ::= r'(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_2> ::= r'::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_3> ::= r'(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_4> ::= r'(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_5> ::= r'(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_6> ::= r'(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_7> ::= r'(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})'
<ipv6_form_8> ::= r'(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}'
<ipv6_form_9> ::= r'(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::'
<port> ::= <digits>
<uri_parameters> ::= (';' <uri_parameter>)*
<uri_parameter> ::= <transport_param> | <user_param> | <method_param> | <ttl_param> | <maddr_param> | <lr_param> | <other_param>
<transport_param> ::= 'transport=' (<tp_udp> | <tp_tcp> | <tp_sctp> | <tp_tls> | <other_transport>)
<tp_udp> ::= 'udp'
<tp_tcp> ::= 'tcp'
<tp_sctp> ::= 'sctp'
<tp_tls> ::= 'tls'
<other_transport> ::= r'(?!(?:udp|tcp|sctp|tls)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<user_param> ::= 'user=' (<up_phone> | <up_ip> | <other_user>)
<up_phone> ::= 'phone'
<up_ip> ::= 'ip'
<other_user> ::= r'(?!(?:phone|ip)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<method_param> ::= 'method=' <method>
<ttl_param> ::= 'ttl=' <ttl>
<ttl> ::= r'[0-9]{1,3}'
<maddr_param> ::= 'maddr=' <host>
<lr_param> ::= 'lr'
<other_param> ::= r'(?!(?:transport|user|method|ttl|maddr)=)(?!lr(?![\[\]/:&+$A-Za-z0-9\-_.!~*\x27()%]))(?:[\[\]/:&+$A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2})+(?:=(?:[\[\]/:&+$A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2})+)?'
<uri_headers> ::= '?' <uri_header> ('&' <uri_header>)*
<uri_header> ::= r'(?:[\[\]/?:+$A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2})+=(?:[\[\]/?:+$A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2})*'
# URIs without parameters and headers: the addr-spec form of From/To/Contact (RFC 3261 20.10: parameters belong to the header)
<sip_uri_bare> ::= 'sip:' <userinfo_bare>? <hostport>
<userinfo_bare> ::= <user_bare> (':' <password_bare>?)? '@'
# the user part also takes ; , ? (user-unreserved): a response echoes the From of the request (RFC 3261 8.2.6.2) and the client sends such a bare From on purpose
# (<req_options_from_bare>, C190), so the echo must still parse; the sent forms use angle brackets (<name_addr_aor>, <name_addr_contact>)
<user_bare> ::= r'(?:[A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2}|[&=+$/;,?])+'
<password_bare> ::= r'(?:[A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2}|[&=+$])+'
<sips_uri_bare> ::= 'sips:' <userinfo_bare>? <hostport>
# tel URI (RFC 3966 3)
# RFC 3966 3: telephone-uri = "tel:" telephone-subscriber; global-number = global-number-digits *par; local-number = local-number-digits *par context *par;
# par = parameter / extension / isdn-subaddress. The names isub, ext and phone-context are no <tel_parameter> (one parse); the order of the parameters (isub or ext first,
# then phone-context, then the others in lexicographic order) is checked by tel_uri_ok. A ";" in an isub value would start the next parameter, so isub is read up to it.
<tel_uri> ::= 'tel:' <tel_subscriber>
<tel_subscriber> ::= <tel_global_number> | <tel_local_number>
<tel_global_number> ::= <tel_number_global> <tel_par>*
<tel_local_number> ::= <tel_number_local> <tel_par_nocontext>* <tel_context> <tel_par_nocontext>*
<tel_par> ::= <tel_par_nocontext> | <tel_context>
<tel_par_nocontext> ::= <tel_isub> | <tel_ext> | <tel_parameter>
<tel_uri_bare> ::= 'tel:' <tel_number_global>
<tel_number_global> ::= r'\+[0-9\-.()]*[0-9][0-9\-.()]*'
<tel_number_local> ::= r'[0-9A-Fa-f*#\-.()]*[0-9A-Fa-f*#][0-9A-Fa-f*#\-.()]*'
<tel_isub> ::= ';isub=' <tel_isub_value>
<tel_isub_value> ::= r"(?:[/?:@&=+$,A-Za-z0-9\-_.!~*\x27()]|%[0-9A-Fa-f]{2})+"
<tel_ext> ::= ';ext=' <tel_ext_value>
<tel_ext_value> ::= r'[0-9\-.()]+'
<tel_context> ::= ';phone-context=' <tel_descriptor>
<tel_descriptor> ::= <tel_domainname> | <tel_number_global>
<tel_domainname> ::= r'(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.?'
<tel_parameter> ::= ';' <tel_pname> ('=' <tel_pvalue>)?
<tel_pname> ::= r'(?!(?:isub|ext|phone-context)(?![A-Za-z0-9\-]))[A-Za-z0-9\-]+'
<tel_pvalue> ::= r"(?:[A-Za-z0-9\-_.!~*\x27()\[\]/:&+$]|%[0-9A-Fa-f]{2})+"
<absolute_uri> ::= r'(?!(?i:sips?|tel):)[A-Za-z][A-Za-z0-9+\-.]*:[;/?:@&=+$,A-Za-z0-9\-_.!~*\x27()%\[\]]+'
<absolute_uri_bare> ::= r'(?!(?i:sips?|tel):)[A-Za-z][A-Za-z0-9+\-.]*:[/:@&=+$A-Za-z0-9\-_.!~*\x27()%\[\]]+'
<addr_spec> ::= <sip_uri> | <sips_uri> | <tel_uri> | <absolute_uri>
<addr_spec_bare> ::= <sip_uri_bare> | <sips_uri_bare> | <tel_uri_bare> | <absolute_uri_bare>
<request_uri> ::= <sip_uri> | <sips_uri> | <absolute_uri> | <tel_uri>
<display_name> ::= <quoted_string> <sws>? | (<token> <lws>)+
<name_addr> ::= <display_name>? '<' <addr_spec> '>'
<generic_param> ::= <token> (<equal> <gen_value>)?
<gen_value> ::= <token> | <host> | <quoted_string>
<tag_param> ::= 'tag' <equal> <token>

# ---------------------------------------------------------------------------------------------------
# Methods (RFC 3261 25.1 Method; RFC 3428 MESSAGE) - one nonterminal per method
# ---------------------------------------------------------------------------------------------------
<method> ::= <m_invite> | <m_ack> | <m_options> | <m_bye> | <m_cancel> | <m_register> | <m_message> | <extension_method>
<m_invite> ::= 'INVITE'
<m_ack> ::= 'ACK'
<m_options> ::= 'OPTIONS'
<m_bye> ::= 'BYE'
<m_cancel> ::= 'CANCEL'
<m_register> ::= 'REGISTER'
<m_message> ::= 'MESSAGE'
<extension_method> ::= r'(?!(?:INVITE|ACK|OPTIONS|BYE|CANCEL|REGISTER|MESSAGE)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<sip_version> ::= 'SIP' '/' <digits> '.' <digits> | <sip_version_lower>  # [PFB-SIP-T3] see README.md
<sip_version_lower> ::= 'sip/2.0'  # [PFB-SIP-T3] see README.md
<sip_version_request> ::= 'SIP' '/' <digits> '.' <digits>  # [PFB-SIP-T3] see README.md
where forall <v> in <sip_version_request>: str(<v>) == "SIP/2.0"  # [PFB-SIP-T3] see README.md
where forall <v> in <sip_version_lower>: tolerated("lower_case_sip_version")  # [PFB-SIP-T3] see README.md
<option_tag> ::= <token>

# ---------------------------------------------------------------------------------------------------
# Header fields (RFC 3261 25.1); every field is one shared nonterminal used by sent and received messages
# ---------------------------------------------------------------------------------------------------
<h_via> ::= <hn_via> <hcolon> <via_parm> (<comma> <via_parm>)* <crlf>
# TODO: rfc3261.txt 7.3.1 at <hn_via> and the other <hn_*>: header names are matched case-sensitively in the forms listed (canonical and compact);
#       the case-insensitivity of header names is not modeled (the tested servers send canonical names).
<hn_via> ::= 'Via' | 'v'
# a Via without sent-by is accepted because a response copies the Via values of the request (RFC 3261 8.2.6.2) and the client sends one on purpose (<req_options_via_no_sent_by>, C166)
# RFC 3581 4 (C236): a response that fills the rport parameter also carries `received`. <via_parm_std> therefore does not derive a Via with a filled rport and no
# `received` (the lookahead of <via_sent_name_std>/<via_other_name_std> is the whole of this restriction). <via_parm_rport_unreceived> derives that shape. In the response to a
# request whose rport has no value the shape is the deviation (RFC 3581 4 obliges the server to fill it AND to insert `received`) and is accepted only where TOLERATED names
# rport_without_received (FreeSWITCH, repro; tolerances.json); in the response to a request whose rport has a value (<req_options_rport_value>) nothing obliges the server to
# add `received`, so the echo conforms and via_rport_request_valued() accepts it everywhere.
<via_parm> ::= <via_parm_std> | <via_parm_rport_unreceived>
<via_parm_std> ::= <sent_protocol_std> <lws> <sent_by> (<semi> <via_params>)* | <sent_protocol_std> (<semi> <via_params>)+
<via_parm_rport_unreceived> ::= <sent_protocol> <lws> <sent_by> <via_params_rport_unreceived>
<via_params_rport_unreceived> ::= r'(?:[ \t]*;[ \t]*(?!(?i:received|rport)(?![A-Za-z0-9\-.!%*_+`~\x27]))[^;,\r\n]*)*[ \t]*;[ \t]*(?i:rport)[ \t]*=[ \t]*[0-9]+(?:[ \t]*;[ \t]*(?!(?i:received)(?![A-Za-z0-9\-.!%*_+`~\x27]))[^;,\r\n]*)*'
<sent_protocol_std> ::= <protocol_name_std> <slash> <protocol_version> <slash> <transport>
<protocol_name_std> ::= <via_sent_name_std> | <via_other_name_std>
<via_sent_name_std> ::= r'(?!(?![^,\r\n]*;[ \t]*(?i:received)(?![A-Za-z0-9\-.!%*_+`~\x27]))[^,\r\n]*;[ \t]*(?i:rport)[ \t]*=[ \t]*[0-9])SIP'
<via_other_name_std> ::= r'(?!(?![^,\r\n]*;[ \t]*(?i:received)(?![A-Za-z0-9\-.!%*_+`~\x27]))[^,\r\n]*;[ \t]*(?i:rport)[ \t]*=[ \t]*[0-9])(?!SIP(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<sent_protocol> ::= <protocol_name> <slash> <protocol_version> <slash> <transport>
<protocol_name> ::= <pn_sip> | <other_protocol_name>
<pn_sip> ::= 'SIP'
<other_protocol_name> ::= r'(?!SIP(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<protocol_version> ::= <token>
<transport> ::= <tr_udp> | <tr_tcp> | <tr_tls> | <tr_sctp> | <other_via_transport>
<tr_udp> ::= 'UDP'
<tr_tcp> ::= 'TCP'
<tr_tls> ::= 'TLS'
<tr_sctp> ::= 'SCTP'
<other_via_transport> ::= r'(?!(?:UDP|TCP|TLS|SCTP)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<sent_by> ::= <host> (<sws>? ':' <sws>? <port>)?
<via_params> ::= <via_ttl> | <via_maddr> | <via_received> | <via_branch> | <via_rport> | <via_extension>
<via_ttl> ::= 'ttl' <equal> <ttl>
<via_maddr> ::= 'maddr' <equal> <host>
<via_received> ::= 'received' <equal> (<ipv4address> | <ipv6address>)
<via_branch> ::= 'branch' <equal> <token>
<via_rport> ::= 'rport' (<equal> <port>)?
<via_extension> ::= <via_ext_name> (<equal> <gen_value>)?
<via_ext_name> ::= r'(?!(?:ttl|maddr|received|branch|rport)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
# the branch of requests this client sends: magic cookie z9hG4bK (RFC 3261 8.1.1.7) + a random value
<via_branch_sent> ::= 'branch' '=' <branch_cookie> <branch_random>
<branch_cookie> ::= 'z9hG4bK'
<branch_random> ::= r'[A-Za-z0-9]{12}'

<h_from> ::= <hn_from> <hcolon> <from_spec> <crlf>
<hn_from> ::= 'From' | 'f'
<from_spec> ::= (<name_addr> | <addr_spec_bare>) (<semi> <from_param>)*
<from_param> ::= <tag_param> | <from_generic_param>
<from_generic_param> ::= <param_name_not_tag> (<equal> <gen_value>)?
<param_name_not_tag> ::= r'(?!tag(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<h_to> ::= <hn_to> <hcolon> <from_spec> <crlf>
<hn_to> ::= 'To' | 't'
<tag_value_sent> ::= r'[A-Za-z0-9]{10}'

<h_contact> ::= <hn_contact> <hcolon> (<star> | <contact_param> (<comma> <contact_param>)*) <crlf>
<hn_contact> ::= 'Contact' | 'm'
<star> ::= <sws>? '*' <sws>?
<contact_param> ::= (<name_addr> | <addr_spec_bare>) (<semi> <contact_params>)*
<contact_params> ::= <c_p_q> | <c_p_expires> | <contact_extension>
<c_p_q> ::= 'q' <equal> <qvalue>
<c_p_expires> ::= 'expires' <equal> <delta_seconds>
<contact_extension> ::= <param_name_not_qexp> (<equal> <gen_value>)?
<param_name_not_qexp> ::= r'(?!(?:q|expires)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'

<h_call_id> ::= <hn_call_id> <hcolon> <callid> <crlf>
<hn_call_id> ::= 'Call-ID' | 'i'
<callid> ::= <word> ('@' <word>)?
<h_cseq> ::= 'CSeq' <hcolon> <cseq_number> <lws> <method> <crlf>
<cseq_number> ::= <digits>
<h_max_forwards> ::= 'Max-Forwards' <hcolon> <digits> <crlf>
<h_content_length> ::= <hn_content_length> <hcolon> <digits> <crlf>
<hn_content_length> ::= 'Content-Length' | 'l'
<h_content_type> ::= <hn_content_type> <hcolon> <media_type> <crlf>
<hn_content_type> ::= 'Content-Type' | 'c'
<media_type> ::= <media_type_sdp> | <media_type_other>
<media_type_sdp> ::= 'application' <slash> 'sdp' (<semi> <m_parameter>)*
<media_type_other> ::= <m_type_other> <slash> <m_subtype_other> (<semi> <m_parameter>)*
<m_type_other> ::= r'[A-Za-z0-9\-.!%*_+`~\x27]+'
<m_subtype_other> ::= r'(?!sdp(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<m_parameter> ::= <token> <equal> (<token> | <quoted_string>)
<h_content_encoding> ::= <hn_content_encoding> <hcolon> <token> (<comma> <token>)* <crlf>
<hn_content_encoding> ::= 'Content-Encoding' | 'e'
<h_content_language> ::= 'Content-Language' <hcolon> <language_tag> (<comma> <language_tag>)* <crlf>
<language_tag> ::= r'[A-Za-z]{1,8}(-[A-Za-z]{1,8})*'
<h_content_disposition> ::= 'Content-Disposition' <hcolon> <token> (<semi> <generic_param>)* <crlf>
<h_mime_version> ::= 'MIME-Version' <hcolon> <digits> '.' <digits> <crlf>
<h_expires> ::= 'Expires' <hcolon> <delta_seconds> <crlf>
<h_min_expires> ::= 'Min-Expires' <hcolon> <delta_seconds> <crlf>
<h_allow> ::= 'Allow' <hcolon> (<method> (<comma> <method>)*)? <crlf>
<h_supported> ::= <hn_supported> <hcolon> (<option_tag> (<comma> <option_tag>)*)? <crlf>
<hn_supported> ::= 'Supported' | 'k'
<h_require> ::= 'Require' <hcolon> <option_tag> (<comma> <option_tag>)* <crlf>
<h_proxy_require> ::= 'Proxy-Require' <hcolon> <option_tag> (<comma> <option_tag>)* <crlf>
<h_unsupported> ::= 'Unsupported' <hcolon> <option_tag> (<comma> <option_tag>)* <crlf>
<h_record_route> ::= 'Record-Route' <hcolon> <rec_route> (<comma> <rec_route>)* <crlf>
<h_route> ::= 'Route' <hcolon> <rec_route> (<comma> <rec_route>)* <crlf>
<h_path> ::= 'Path' <hcolon> <rec_route> (<comma> <rec_route>)* <crlf>
<rec_route> ::= <name_addr> (<semi> <generic_param>)*
<h_accept> ::= 'Accept' <hcolon> (<accept_range> (<comma> <accept_range>)*)? <crlf>
<accept_range> ::= <media_range> (<semi> <accept_param>)*
<media_range> ::= r'(?:\*/\*|[A-Za-z0-9\-.!%*_+`~\x27]+/\*|[A-Za-z0-9\-.!%*_+`~\x27]+/[A-Za-z0-9\-.!%*_+`~\x27]+)'
<accept_param> ::= <generic_param>
<h_accept_encoding> ::= 'Accept-Encoding' <hcolon> (<encoding> (<comma> <encoding>)*)? <crlf>
<encoding> ::= (<token> | '*') (<semi> <accept_param>)*
<h_accept_language> ::= 'Accept-Language' <hcolon> (<language> (<comma> <language>)*)? <crlf>
<language> ::= (r'[A-Za-z]{1,8}(-[A-Za-z]{1,8})*' | '*') (<semi> <accept_param>)*
<h_alert_info> ::= 'Alert-Info' <hcolon> <info_item> (<comma> <info_item>)* <crlf>
<h_call_info> ::= 'Call-Info' <hcolon> <info_item> (<comma> <info_item>)* <crlf>
<h_error_info> ::= 'Error-Info' <hcolon> <info_item> (<comma> <info_item>)* <crlf>
<info_item> ::= <sws>? '<' <absolute_uri> '>' <sws>? (<semi> <generic_param>)*
<h_date> ::= 'Date' <hcolon> <rfc1123_date> <crlf>
<rfc1123_date> ::= <wkday> ',' <sp> <digit2> <sp> <month> <sp> <digit4> <sp> <digit2> ':' <digit2> ':' <digit2> <sp> 'GMT'
<digit2> ::= r'[0-9]{2}'
<digit4> ::= r'[0-9]{4}'
<wkday> ::= 'Mon' | 'Tue' | 'Wed' | 'Thu' | 'Fri' | 'Sat' | 'Sun'
<month> ::= 'Jan' | 'Feb' | 'Mar' | 'Apr' | 'May' | 'Jun' | 'Jul' | 'Aug' | 'Sep' | 'Oct' | 'Nov' | 'Dec'
<h_in_reply_to> ::= 'In-Reply-To' <hcolon> <callid> (<comma> <callid>)* <crlf>
<h_organization> ::= 'Organization' <hcolon> <text_utf8_trim>? <crlf>
<h_priority> ::= 'Priority' <hcolon> <token> <crlf>
<h_reply_to> ::= 'Reply-To' <hcolon> (<name_addr> | <addr_spec_bare>) (<semi> <generic_param>)* <crlf>
<h_retry_after> ::= 'Retry-After' <hcolon> <delta_seconds> (<sws>? <comment>)? (<semi> <retry_param>)* <crlf>
<retry_param> ::= <retry_duration> | <retry_generic_param>
<retry_generic_param> ::= <retry_param_name> (<equal> <gen_value>)?
<retry_param_name> ::= r'(?!duration(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<retry_duration> ::= 'duration' <equal> <delta_seconds>
# comment = LPAREN *(ctext / quoted-pair / comment) RPAREN (RFC 3261 25.1); ctext includes UTF8-NONASCII and folded LWS
<comment> ::= '(' (<ctext> | <ctext_fold> | <comment_pair> | <comment>)* ')'
<ctext> ::= r'[\x21-\x27\x2a-\x5b\x5d-\x7e \t\u0080-\U0010ffff]'
<ctext_fold> ::= <crlf> r'[ \t]'
<comment_pair> ::= r'\\[\x00-\x09\x0b\x0c\x0e-\x7f]'
<h_server> ::= 'Server' <hcolon> <server_val> (<lws> <server_val>)* <crlf>
<h_user_agent> ::= 'User-Agent' <hcolon> <user_agent_val> (<lws> <user_agent_val>)* <crlf>  # [PFB-SIP-T5] see README.md
<user_agent_val> ::= <server_val> | <product_two_versions>  # [PFB-SIP-T5] see README.md
<product_two_versions> ::= <token> <slash> <token> <slash> <token>  # [PFB-SIP-T5] see README.md
where forall <p> in <product_two_versions>: tolerated("user_agent_two_versions")  # [PFB-SIP-T5] see README.md
<server_val> ::= <product> | <comment>
<product> ::= <token> (<slash> <token>)?
<h_subject> ::= <hn_subject> <hcolon> <text_utf8_trim>? <crlf>
<hn_subject> ::= 'Subject' | 's'
<h_timestamp> ::= 'Timestamp' <hcolon> <digits> ('.' r'[0-9]*')? (<lws> <delay>)? <crlf>
<delay> ::= r'[0-9]*(\.[0-9]*)?'
<h_warning> ::= 'Warning' <hcolon> <warning_value> (<comma> <warning_value>)* <crlf>
<warning_value> ::= r'[0-9]{3}' <sp> (<hostport> | <token>) <sp> <quoted_string>
<h_reason> ::= 'Reason' <hcolon> <reason_value> (<comma> <reason_value>)* <crlf>
<reason_value> ::= <reason_protocol> (<semi> <reason_param>)*
<reason_protocol> ::= <reason_protocol_sip> | <reason_protocol_q850> | <reason_protocol_other>
<reason_protocol_sip> ::= 'SIP'
<reason_protocol_q850> ::= 'Q.850'
<reason_protocol_other> ::= r'(?!(?:SIP|Q\.850)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<reason_param> ::= <reason_cause> | <reason_text> | <reason_extension>
<reason_cause> ::= 'cause' <equal> <reason_cause_value>
<reason_cause_value> ::= <digits>
<reason_text> ::= 'text' <equal> <quoted_string>
<reason_extension> ::= <reason_ext_name> (<equal> <gen_value>)?
<reason_ext_name> ::= r'(?!(?:cause|text)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<h_authentication_info> ::= 'Authentication-Info' <hcolon> <ainfo> (<comma> <ainfo>)* <crlf>
<ainfo> ::= <ai_nextnonce> | <ai_qop> | <ai_rspauth> | <ai_cnonce> | <ai_nc> | <ai_other>
<ai_nextnonce> ::= 'nextnonce' <equal> <quoted_string>
<ai_qop> ::= 'qop' <equal> <qop_value>
<ai_rspauth> ::= 'rspauth' <equal> <sws>? '"' r'[0-9a-f]*' '"' <sws>?
<ai_cnonce> ::= 'cnonce' <equal> <quoted_string>
<ai_nc> ::= 'nc' <equal> r'[0-9a-f]{8}'
<ai_other> ::= r'(?!(?:nextnonce|qop|rspauth|cnonce|nc)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+' <equal> (<token> | <quoted_string>)
<qop_value> ::= <qv_auth> | <qv_auth_int> | <other_qop>
<qv_auth> ::= 'auth'
<qv_auth_int> ::= 'auth-int'
<other_qop> ::= r'(?!(?:auth|auth-int)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'

# Digest challenges and credentials (RFC 3261 25.1, RFC 7616 3.3, 3.4)
<h_www_authenticate> ::= 'WWW-Authenticate' <hcolon> <challenge> <crlf>
<h_proxy_authenticate> ::= 'Proxy-Authenticate' <hcolon> <challenge> <crlf>
<challenge> ::= <digest_challenge> | <digest_challenge_no_qop> | <other_challenge>
# RFC 3261 22.4: servers MUST always send qop. <digest_challenge> requires it; <digest_challenge_no_qop> accepts exactly a Digest challenge without
# qop and is tolerated only where TOLERATED names digest_challenge_without_qop (repro, see tolerances.json).
<digest_challenge> ::= 'Digest' <lws> (<digest_cln> <comma>)* <c_qop_options> (<comma> <digest_cln>)*
<digest_challenge_no_qop> ::= 'Digest' <lws> <digest_cln> (<comma> <digest_cln>)*
where forall <c> in <digest_challenge_no_qop>: tolerated("digest_challenge_without_qop")
<other_challenge> ::= <other_scheme> <lws> <auth_param> (<comma> <auth_param>)*
<other_scheme> ::= r'(?!Digest(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<digest_cln> ::= <c_realm> | <c_domain> | <c_nonce> | <c_opaque> | <c_stale> | <c_algorithm> | <c_charset> | <c_userhash> | <auth_param>
<c_realm> ::= 'realm' <equal> <quoted_string>
<c_domain> ::= 'domain' <equal> <sws>? '"' <domain_uri> (r' +' <domain_uri>)* '"' <sws>?
<domain_uri> ::= r'[^ "\r\n]+'
<c_nonce> ::= 'nonce' <equal> <quoted_string>
<c_opaque> ::= 'opaque' <equal> <quoted_string>
<c_stale> ::= 'stale' <equal> (<stale_true> | <stale_false>)
<stale_true> ::= 'true'
<stale_false> ::= 'false'
<c_algorithm> ::= 'algorithm' <equal> <algorithm_value>
<algorithm_value> ::= <alg_md5> | <alg_md5_sess> | <alg_sha256> | <alg_sha256_sess> | <alg_sha512_256> | <alg_sha512_256_sess> | <other_algorithm>
<alg_md5> ::= 'MD5'
<alg_md5_sess> ::= 'MD5-sess'
<alg_sha256> ::= 'SHA-256'
<alg_sha256_sess> ::= 'SHA-256-sess'
<alg_sha512_256> ::= 'SHA-512-256'
<alg_sha512_256_sess> ::= 'SHA-512-256-sess'
<other_algorithm> ::= r'(?!(?:MD5|MD5-sess|SHA-256|SHA-256-sess|SHA-512-256|SHA-512-256-sess)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<c_qop_options> ::= 'qop' <equal> <sws>? '"' <qop_value> (',' <qop_value>)* '"' <sws>?
<c_charset> ::= r'[Cc][Hh][Aa][Rr][Ss][Ee][Tt]' <equal> r'[Uu][Tt][Ff]-8'
<c_userhash> ::= 'userhash' <equal> (<stale_true> | <stale_false>)
<auth_param> ::= <auth_param_name> <equal> (<token> | <quoted_string>)
<auth_param_name> ::= r'(?!(?:realm|domain|nonce|opaque|stale|algorithm|qop|charset|userhash)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<h_authorization> ::= 'Authorization' <hcolon> <credentials> <crlf>
<h_proxy_authorization> ::= 'Proxy-Authorization' <hcolon> <credentials> <crlf>
<credentials> ::= <digest_credentials> | <other_credentials>
<other_credentials> ::= <other_scheme> <lws> <auth_param> (<comma> <auth_param>)*
<digest_credentials> ::= 'Digest' <lws> <dig_resp> (<comma> <dig_resp>)*
<dig_resp> ::= <d_username> | <d_realm> | <d_nonce> | <d_uri> | <d_response> | <d_algorithm> | <d_cnonce> | <d_opaque> | <d_qop> | <d_nc> | <d_userhash> | <d_auth_param>
<d_username> ::= 'username' <equal> <quoted_string>
<d_realm> ::= 'realm' <equal> <quoted_string>
<d_nonce> ::= 'nonce' <equal> <quoted_string>
<d_uri> ::= 'uri' <equal> <sws>? '"' <request_uri> '"' <sws>?
<d_response> ::= 'response' <equal> <sws>? '"' r'[0-9a-f]{32,128}' '"' <sws>?
<d_algorithm> ::= 'algorithm' <equal> <algorithm_value>
<d_cnonce> ::= 'cnonce' <equal> <quoted_string>
<d_opaque> ::= 'opaque' <equal> <quoted_string>
<d_qop> ::= 'qop' <equal> <qop_value>
<d_nc> ::= 'nc' <equal> r'[0-9a-f]{8}'
<d_userhash> ::= 'userhash' <equal> (<stale_true> | <stale_false>)
<d_auth_param> ::= r'(?!(?:username|realm|nonce|uri|response|algorithm|cnonce|opaque|qop|nc|userhash)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+' <equal> (<token> | <quoted_string>)

# Any other header field (extension-header): the name excludes every header name defined above, so a message parses one way
<h_extension> ::= <ext_header_name> <hcolon> <header_value>? <crlf>
<ext_header_name> ::= r'(?!(?i:via|v|from|f|to|t|contact|m|call-id|i|cseq|max-forwards|content-length|l|content-type|c|content-encoding|e|content-language|content-disposition|mime-version|expires|min-expires|allow|supported|k|require|proxy-require|unsupported|record-route|route|path|accept|accept-encoding|accept-language|alert-info|call-info|error-info|date|in-reply-to|organization|priority|reply-to|retry-after|server|user-agent|subject|s|timestamp|warning|reason|authentication-info|www-authenticate|proxy-authenticate|authorization|proxy-authorization)(?![A-Za-z0-9\-.!%*_+`~\x27]))[A-Za-z0-9\-.!%*_+`~\x27]+'
<message_header> ::= <h_via> | <h_from> | <h_to> | <h_contact> | <h_call_id> | <h_cseq> | <h_max_forwards> | <h_content_length> | <h_content_type> | <h_content_encoding> | <h_content_language> | <h_content_disposition> | <h_mime_version> | <h_expires> | <h_min_expires> | <h_allow> | <h_supported> | <h_require> | <h_proxy_require> | <h_unsupported> | <h_record_route> | <h_route> | <h_path> | <h_accept> | <h_accept_encoding> | <h_accept_language> | <h_alert_info> | <h_call_info> | <h_error_info> | <h_date> | <h_in_reply_to> | <h_organization> | <h_priority> | <h_reply_to> | <h_retry_after> | <h_server> | <h_user_agent> | <h_subject> | <h_timestamp> | <h_warning> | <h_reason> | <h_authentication_info> | <h_www_authenticate> | <h_proxy_authenticate> | <h_authorization> | <h_proxy_authorization> | <h_extension>
<message_header_nocl> ::= <h_via> | <h_from> | <h_to> | <h_contact> | <h_call_id> | <h_cseq> | <h_max_forwards> | <h_content_type> | <h_content_encoding> | <h_content_language> | <h_content_disposition> | <h_mime_version> | <h_expires> | <h_min_expires> | <h_allow> | <h_supported> | <h_require> | <h_proxy_require> | <h_unsupported> | <h_record_route> | <h_route> | <h_path> | <h_accept> | <h_accept_encoding> | <h_accept_language> | <h_alert_info> | <h_call_info> | <h_error_info> | <h_date> | <h_in_reply_to> | <h_organization> | <h_priority> | <h_reply_to> | <h_retry_after> | <h_server> | <h_user_agent> | <h_subject> | <h_timestamp> | <h_warning> | <h_reason> | <h_authentication_info> | <h_www_authenticate> | <h_proxy_authenticate> | <h_authorization> | <h_proxy_authorization> | <h_extension>

# ---------------------------------------------------------------------------------------------------
# Status codes (RFC 3261 25.1 Status-Code; one nonterminal per code) and reason phrases
# ---------------------------------------------------------------------------------------------------
<sc_100> ::= '100'
<sc_180> ::= '180'
<sc_181> ::= '181'
<sc_182> ::= '182'
<sc_183> ::= '183'
<sc_ext_1xx> ::= r'1(?!00|80|81|82|83)[0-9]{2}'
<sc_200> ::= '200'
<sc_202> ::= '202'
<sc_ext_2xx> ::= r'2(?!00|02)[0-9]{2}'
<sc_300> ::= '300'
<sc_301> ::= '301'
<sc_302> ::= '302'
<sc_305> ::= '305'
<sc_380> ::= '380'
<sc_ext_3xx> ::= r'3(?!00|01|02|05|80)[0-9]{2}'
<sc_400> ::= '400'
<sc_401> ::= '401'
<sc_402> ::= '402'
<sc_403> ::= '403'
<sc_404> ::= '404'
<sc_405> ::= '405'
<sc_406> ::= '406'
<sc_407> ::= '407'
<sc_408> ::= '408'
<sc_410> ::= '410'
<sc_413> ::= '413'
<sc_414> ::= '414'
<sc_415> ::= '415'
<sc_416> ::= '416'
<sc_420> ::= '420'
<sc_421> ::= '421'
<sc_423> ::= '423'
<sc_480> ::= '480'
<sc_481> ::= '481'
<sc_482> ::= '482'
<sc_483> ::= '483'
<sc_484> ::= '484'
<sc_485> ::= '485'
<sc_486> ::= '486'
<sc_487> ::= '487'
<sc_488> ::= '488'
<sc_491> ::= '491'
<sc_493> ::= '493'
<sc_440> ::= '440'
<sc_ext_4xx> ::= r'4(?!00|01|02|03|04|05|06|07|08|10|13|14|15|16|20|21|23|40|80|81|82|83|84|85|86|87|88|91|93)[0-9]{2}'
<sc_500> ::= '500'
<sc_501> ::= '501'
<sc_502> ::= '502'
<sc_503> ::= '503'
<sc_504> ::= '504'
<sc_505> ::= '505'
<sc_513> ::= '513'
<sc_ext_5xx> ::= r'5(?!00|01|02|03|04|05|13)[0-9]{2}'
<sc_600> ::= '600'
<sc_603> ::= '603'
<sc_604> ::= '604'
<sc_606> ::= '606'
<sc_ext_6xx> ::= r'6(?!00|03|04|06)[0-9]{2}'
<status_100> ::= <sc_100>
<status_18x> ::= <sc_180> | <sc_181> | <sc_182> | <sc_183> | <sc_ext_1xx>
<status_2xx> ::= <sc_200> | <sc_202> | <sc_ext_2xx>
<status_3xx> ::= <sc_300> | <sc_301> | <sc_302> | <sc_305> | <sc_380> | <sc_ext_3xx>
<status_4xx_other> ::= <sc_400> | <sc_402> | <sc_403> | <sc_404> | <sc_405> | <sc_406> | <sc_408> | <sc_410> | <sc_413> | <sc_414> | <sc_415> | <sc_416> | <sc_420> | <sc_421> | <sc_423> | <sc_440> | <sc_480> | <sc_481> | <sc_482> | <sc_483> | <sc_484> | <sc_485> | <sc_486> | <sc_487> | <sc_488> | <sc_491> | <sc_493> | <sc_ext_4xx>
<status_5xx> ::= <sc_500> | <sc_501> | <sc_502> | <sc_503> | <sc_504> | <sc_505> | <sc_513> | <sc_ext_5xx>
<status_6xx> ::= <sc_600> | <sc_603> | <sc_604> | <sc_606> | <sc_ext_6xx>
<reason_phrase> ::= r'[;/?:@&=+$,A-Za-z0-9\-_.!~*\x27()%\x80-\xff \t]+'

# ---------------------------------------------------------------------------------------------------
# Message bodies: the payload format has its own grammar (SDP, RFC 8866) at the payload position
# ---------------------------------------------------------------------------------------------------
# Multipart (rfc5621.txt 4.2, 6, 8, 9) at <multipart_body>: received bodies are parsed with parts that hold an SDP, a nested multipart body or opaque octets (<mp_content>); the
# boundary of the Content-Type and the delimiters agree (check_multipart, also for a nested level). S/MIME bodies (rfc3261.txt 23) are opaque (RFC 8551 is not in refs/spec).
# Sent: <req_message_multipart> (alternative: text and HTML rendering), <req_message_mixed> (a required and an optional part), the binary body <req_message_binary> (F86), and the
# breakers; multipart/related and nested multiparts are not sent (OPTIONAL / SHOULD NOT in rfc5621.txt). A UAS that cannot process a required part, or has no multipart support,
# may refuse with 415 (rfc3261.txt 21.4.13, rfc5621.txt 4.2): every final response is accepted. The boundary is shared by the Content-Type and the delimiters.
<message_body> ::= <sdp_session> | <multipart_body> | <body_non_sdp>
# C10: the media type of Content-Type selects the payload grammar; the opaque rule excludes only what really starts an SDP (v=<n> CRLF o=) or a multipart
# delimiter (-- boundary CRLF), so a text/plain body that begins with "-- " (signature) or "v=0" CRLF and no origin line parses as opaque.
<body_non_sdp> ::= r'(?!v=[0-9]+\r\no=)(?!--[0-9A-Za-z\x27()+_,./:=?\-]+\r\n)[\x00-\xff]+'
<multipart_body> ::= <mp_part>+ <mp_close>
<mp_part> ::= <mp_delimiter> <message_header_nocl>* <crlf> <mp_content> <crlf>
<mp_delimiter> ::= '--' <mp_boundary> <crlf>
<mp_close> ::= '--' <mp_boundary> '--' <crlf>?
<mp_boundary> ::= r"[0-9A-Za-z'()+_,./:=?]([0-9A-Za-z'()+_,./:=?\-]*[0-9A-Za-z'()+_,./:=?])?"
# F85 (RFC 5621 4.2: nested body parts): a part holds an SDP, a nested multipart body (its own boundary) or opaque octets that start with neither
<mp_content> ::= <sdp_session> | <multipart_body> | <mp_octets>
<mp_octets> ::= r'(?!v=[0-9]+\r\no=)(?!--[0-9A-Za-z\x27()+_,./:=?\-]+\r\n)(?:[^\r]|\r(?!\n--))*'
<sdp_session> ::= <sdp_version> <sdp_origin> <sdp_session_name> <sdp_information>? <sdp_uri>? <sdp_email>* <sdp_phone>* <sdp_connection>? <sdp_bandwidth>* <sdp_time_block>+ <sdp_key>? <sdp_attribute>* <sdp_media>*
<sdp_version> ::= 'v=0' <crlf> | 'v=' <sdp_version_other> <crlf>
# the version a sent description has: 0 (RFC 8866 5.1: version 0 is the version of the memo)
<sdp_version_sent> ::= 'v=0' <crlf>
<sdp_version_other> ::= r'(?!0(?![0-9]))[0-9]+'
<sdp_origin> ::= 'o=' <sdp_username> <sp> <sdp_sess_id> <sp> <sdp_sess_version> <sp> <sdp_nettype> <sp> <sdp_addrtype> <sp> <sdp_unicast_address> <crlf>
<sdp_username> ::= r'[\x21-\x7e\x80-\xff]+'
<sdp_sess_id> ::= r'[0-9]+'
<sdp_sess_version> ::= r'[0-9]+'
<sdp_sess_id_sent> ::= r'[1-9][0-9]{0,11}'
<sdp_sess_version_sent> ::= r'[1-9][0-9]{0,11}'
<sdp_nettype> ::= <sdp_in> | <sdp_nettype_other>
<sdp_in> ::= 'IN'
<sdp_nettype_other> ::= r'(?!IN(?![\x21-\x7e]))[A-Za-z0-9\-.!#$%&*_+^`{|}~\x27]+'
<sdp_addrtype> ::= <sdp_ip4> | <sdp_ip6> | <sdp_addrtype_other>
<sdp_ip4> ::= 'IP4'
<sdp_ip6> ::= 'IP6'
<sdp_addrtype_other> ::= r'(?!IP4(?![\x21-\x7e])|IP6(?![\x21-\x7e]))[A-Za-z0-9\-.!#$%&*_+^`{|}~\x27]+'
<sdp_unicast_address> ::= r'[\x21-\x7e\x80-\xff]+'      # IP4 / IP6 / FQDN / extn-addr = non-ws-string
<sdp_session_name> ::= 's=' <sdp_text> <crlf>
<sdp_text> ::= r'[\x01-\x09\x0b\x0c\x0e-\xff]+'
<sdp_information> ::= 'i=' <sdp_text> <crlf>
<sdp_uri> ::= 'u=' <uri_reference>? <crlf>      # uri = URI-reference (RFC 3986 4.1); the empty relative-ref (path-empty) is derived by the optional reference
<uri_reference> ::= <uri_absolute> | <uri_relative_ref>
<uri_absolute> ::= <uri_scheme> ':' <uri_hier_part>? ('?' <uri_query>?)? ('#' <uri_fragment>?)?
<uri_relative_ref> ::= <uri_relative_part> ('?' <uri_query>?)? ('#' <uri_fragment>?)? | '?' <uri_query>? ('#' <uri_fragment>?)? | '#' <uri_fragment>?
<uri_scheme> ::= r'[A-Za-z][A-Za-z0-9+\-.]*'
<uri_hier_part> ::= '//' <uri_authority>? <uri_path_abempty>? | <uri_path_absolute> | <uri_path_rootless>
<uri_relative_part> ::= '//' <uri_authority>? <uri_path_abempty>? | <uri_path_absolute> | <uri_path_noscheme>
<uri_authority> ::= <uri_userinfo>? '@' <uri_host>? <uri_port_part>? | <uri_host> <uri_port_part>? | <uri_port_part>
<uri_port_part> ::= ':' <uri_port>?
<uri_userinfo> ::= r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})+"
<uri_host> ::= <uri_ip_literal> | <uri_reg_name>
<uri_ip_literal> ::= '[' <ipv6address> ']' | r'\[[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&\x27()*+,;=:]+\]'
<uri_reg_name> ::= r"(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})+"
<uri_port> ::= r'[0-9]+'
<uri_path_abempty> ::= r"(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)+"
<uri_path_absolute> ::= r"/(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*)?"
<uri_path_rootless> ::= r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*"
<uri_path_noscheme> ::= r"(?:[A-Za-z0-9\-._~!$&'()*+,;=@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*"
<uri_query> ::= r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})+"
<uri_fragment> ::= r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})+"
# RFC 8866 5.6: email-address = address-and-comment / dispname-and-address / addr-spec; phone-number = phone-and-comment / dispname-and-phone / phone.
# addr-spec is defined by RFC 5322 (3.2.1-3.2.5, 3.4.1; the text is not in refs/spec, so the rules below follow its ABNF from memory of the format and accept every valid value):
# local-part = dot-atom / quoted-string / obs-local-part (words separated by dots, each word an atom or a quoted string with optional CFWS around it), domain = dot-atom /
# domain-literal / obs-domain, CFWS = comments (nested) and folding white space. A folded line (CRLF inside FWS) cannot occur inside an SDP line, so FWS is white space only.
# The CFWS after the domain belongs to addr-spec, but `addr-spec 1*SP "(" 1*email-safe ")"` derives the same string for a single flat comment: <sdp_addr_tail> leaves that one out
# (a lookahead on its first white space), so that a value parses one way.
<sdp_email> ::= 'e=' <sdp_email_recv> <crlf>
<sdp_email_recv> ::= <sdp_email_addr_comment> | <sdp_email_dispname_addr> | <sdp_email_addr_spec>
<sdp_email_addr_spec> ::= <sdp_addr_core> <sdp_addr_tail>?
<sdp_email_addr_comment> ::= <sdp_addr_core> <sdp_sp_run> '(' <sdp_email_safe_run> ')'
<sdp_email_dispname_addr> ::= <sdp_dispname_run> '<' <sdp_addr_core> <sdp_addr_tail_in>? '>'
<sdp_sp_run> ::= r' +'
<sdp_email_safe_run> ::= r'[\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+'
<sdp_dispname_run> ::= r'[\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+ +'
<sdp_addr_core> ::= <sdp_local_part> '@' <sdp_domain_part>
<sdp_local_part> ::= <sdp_word> ('.' <sdp_word>)*
<sdp_word> ::= <sdp_cfws>? (<sdp_atom> | <sdp_quoted_string>) <sdp_cfws>?
<sdp_atom> ::= r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~\-]+"
<sdp_quoted_string> ::= '"' (<sdp_fws>? <sdp_qcontent>)* <sdp_fws>? '"'
<sdp_qcontent> ::= <sdp_qtext> | <sdp_quoted_pair>
<sdp_qtext> ::= r'[\x21\x23-\x5b\x5d-\x7e\x01-\x08\x0b\x0c\x0e-\x1f\x7f]'
<sdp_quoted_pair> ::= r'\\[\x01-\x09\x0b\x0c\x0e-\x7f]'
<sdp_fws> ::= r'[ \t]+'
<sdp_comment> ::= '(' (<sdp_fws>? <sdp_ccontent>)* <sdp_fws>? ')'
<sdp_ccontent> ::= <sdp_ctext> | <sdp_quoted_pair> | <sdp_comment>
<sdp_ctext> ::= r'[\x21-\x27\x2a-\x5b\x5d-\x7e\x01-\x08\x0b\x0c\x0e-\x1f\x7f]'
<sdp_cfws> ::= (<sdp_fws>? <sdp_comment>)+ <sdp_fws>? | <sdp_fws>
<sdp_domain_part> ::= <sdp_cfws>? <sdp_atom> (<sdp_cfws>? '.' <sdp_cfws>? <sdp_atom>)* | <sdp_cfws>? '[' (<sdp_fws>? <sdp_dtext>)* <sdp_fws>? ']'
<sdp_dtext> ::= r'[\x21-\x5a\x5e-\x7e\x01-\x08\x0b\x0c\x0e-\x1f\x7f]' | <sdp_quoted_pair>
# CFWS after the domain (a comment or white space); the white space of a single flat comment of address-and-comment is left to that rule
<sdp_addr_tail> ::= <sdp_tail_fws>? (<sdp_comment> <sdp_fws>?)+ | <sdp_tail_fws>
<sdp_tail_fws> ::= r'[ \t]+(?![ \t]*\([\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+\)\r\n)'
# inside the angle brackets the same CFWS may follow the domain, without that exception
<sdp_addr_tail_in> ::= (<sdp_fws>? <sdp_comment>)+ <sdp_fws>? | <sdp_fws>
<sdp_phone> ::= 'p=' <sdp_phone_value> <crlf>
<sdp_phone_value> ::= <sdp_phone_comment> | <sdp_phone_dispname> | <sdp_phone_number>
# phone = ["+"] DIGIT 1*(SP / "-" / DIGIT)
<sdp_phone_number> ::= r'\+?[0-9][ \-0-9]+'
<sdp_phone_comment> ::= r'\+?[0-9][ \-0-9]+ *\([\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+\)'
<sdp_phone_dispname> ::= r'[\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+<\+?[0-9][ \-0-9]+>'
<sdp_connection> ::= 'c=' <sdp_nettype> <sp> <sdp_addrtype> <sp> <sdp_connection_address> <crlf>
# connection-address = multicast-address / unicast-address; unicast-address includes extn-addr = non-ws-string, which covers every multicast form (address[/ttl][/numaddr]):
# the language of the formal grammar is the set of non-white-space strings (the rules the text adds, ttl range and slash notation, are checked by sdp_ok)
<sdp_connection_address> ::= <sdp_unicast_address>
<sdp_bandwidth> ::= 'b=' r'[\x21\x23-\x27\x2a\x2b\x2d\x2e\x30-\x39\x41-\x5a\x5e-\x7e]+' ':' <digits> <crlf>      # bwtype = token (token-char of RFC 8866 9)
<sdp_time_block> ::= 't=' <sdp_start_time> <sp> <sdp_stop_time> <crlf> <sdp_repeat_description>?
<sdp_start_time> ::= <sdp_time_nil> | <sdp_ntp_time>          # start-time = time / "0"
<sdp_stop_time> ::= <sdp_time_nil> | <sdp_ntp_time>           # stop-time = time / "0"
<sdp_time_nil> ::= '0'
<sdp_ntp_time> ::= r'[1-9][0-9]{9,}'                         # time = POS-DIGIT 9*DIGIT
<sdp_repeat_description> ::= <sdp_repeat>+ <sdp_zone>?
<sdp_repeat> ::= 'r=' <sdp_repeat_interval> (<sp> <sdp_typed_time>)+ <crlf>      # repeat-field = "r=" repeat-interval SP typed-time 1*(SP typed-time)
<sdp_repeat_interval> ::= <sdp_pos_digits> <sdp_unit>?
<sdp_typed_time> ::= <digits> <sdp_unit>?
<sdp_pos_digits> ::= r'[1-9][0-9]*'
<sdp_unit> ::= <sdp_unit_d> | <sdp_unit_h> | <sdp_unit_m> | <sdp_unit_s>
<sdp_unit_d> ::= 'd'
<sdp_unit_h> ::= 'h'
<sdp_unit_m> ::= 'm'
<sdp_unit_s> ::= 's'
<sdp_zone> ::= 'z=' <sdp_zone_adjustment> (<sp> <sdp_zone_adjustment>)* <crlf>      # zone-field = "z=" time SP ["-"] typed-time *(SP time SP ["-"] typed-time)
<sdp_zone_adjustment> ::= <sdp_ntp_time> <sp> <sdp_zone_minus>? <sdp_typed_time>
<sdp_zone_minus> ::= '-'
<sdp_key> ::= 'k=' r'[\x21-\x7e]+' <crlf>
<sdp_attribute> ::= 'a=' (<sdp_dir_sendrecv> | <sdp_dir_sendonly> | <sdp_dir_recvonly> | <sdp_dir_inactive> | <sdp_attr_generic>) <crlf>
<sdp_dir_sendrecv> ::= 'sendrecv'
<sdp_dir_sendonly> ::= 'sendonly'
<sdp_dir_recvonly> ::= 'recvonly'
<sdp_dir_inactive> ::= 'inactive'
<sdp_attr_generic> ::= r'(?!(?:sendrecv|sendonly|recvonly|inactive)(?![\x21-\x7e]))[\x21\x23-\x27\x2a\x2b\x2d\x2e\x30-\x39\x41-\x5a\x5e-\x7e]+(:[\x01-\x09\x0b\x0c\x0e-\xff]+)?'      # attribute = att-field [":" att-value], att-field = token
<sdp_media> ::= 'm=' <sdp_media_type> <sp> <sdp_port> ('/' <digits>)? <sp> <sdp_proto> (<sp> <sdp_fmt>)+ <crlf> <sdp_information>? <sdp_connection>* <sdp_bandwidth>* <sdp_key>? <sdp_attribute>*
<sdp_media_type> ::= r'[A-Za-z0-9\-.!%*_+`~\x27]+'
<sdp_port> ::= <digits>
<sdp_proto> ::= r'[A-Za-z0-9\-.!%*_+`~\x27]+(/[A-Za-z0-9\-.!%*_+`~\x27]+)*'
<sdp_fmt> ::= r'[\x21-\x7e]+'

# ---------------------------------------------------------------------------------------------------
# Received messages: requests (server-initiated) and responses (RFC 3261 7.1, 7.2, 25.1)
# ---------------------------------------------------------------------------------------------------
# The end of a message is decided by its Content-Length: zero, or a body of the stated kind, or (no Content-Length) the datagram end.
<message_tail> ::= <message_header_nocl>* <h_content_length_zero> <message_header_nocl>* <crlf> \
                 | <message_header_nocl>* <h_content_length_nonzero> <message_header_nocl>* <crlf> <message_body> \
                 | <message_header_nocl>* <crlf> <message_body>?
# Responses that the server sends on its own initiative are told apart by the method of their CSeq: a final response to an INVITE needs an ACK (RFC 3261 13.2.2.4, 17.1.1.3), any other
# response none. The two kinds differ in the CSeq header field only: <message_tail_inv> has exactly one CSeq with the method INVITE, <message_tail_ninv> has none.
<method_ninv> ::= <m_ack> | <m_options> | <m_bye> | <m_cancel> | <m_register> | <m_message> | <extension_method>
<h_cseq_inv> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_invite> <crlf>
<h_cseq_ninv> ::= 'CSeq' <hcolon> <cseq_number> <lws> <method_ninv> <crlf>
<message_header_nocl_ninv> ::= <h_via> | <h_from> | <h_to> | <h_contact> | <h_call_id> | <h_cseq_ninv> | <h_max_forwards> | <h_content_type> | <h_content_encoding> | <h_content_language> | <h_content_disposition> | <h_mime_version> | <h_expires> | <h_min_expires> | <h_allow> | <h_supported> | <h_require> | <h_proxy_require> | <h_unsupported> | <h_record_route> | <h_route> | <h_path> | <h_accept> | <h_accept_encoding> | <h_accept_language> | <h_alert_info> | <h_call_info> | <h_error_info> | <h_date> | <h_in_reply_to> | <h_organization> | <h_priority> | <h_reply_to> | <h_retry_after> | <h_server> | <h_user_agent> | <h_subject> | <h_timestamp> | <h_warning> | <h_reason> | <h_authentication_info> | <h_www_authenticate> | <h_proxy_authenticate> | <h_authorization> | <h_proxy_authorization> | <h_extension>
<message_tail_ninv> ::= <message_header_nocl_ninv>* <h_content_length_zero> <message_header_nocl_ninv>* <crlf> \
                      | <message_header_nocl_ninv>* <h_content_length_nonzero> <message_header_nocl_ninv>* <crlf> <message_body> \
                      | <message_header_nocl_ninv>* <crlf> <message_body>?
<message_tail_inv> ::= <message_header_nocl_ninv>* <h_cseq_inv> <message_header_nocl_ninv>* <h_content_length_zero> <message_header_nocl_ninv>* <crlf> \
                     | <message_header_nocl_ninv>* <h_content_length_zero> <message_header_nocl_ninv>* <h_cseq_inv> <message_header_nocl_ninv>* <crlf> \
                     | <message_header_nocl_ninv>* <h_cseq_inv> <message_header_nocl_ninv>* <h_content_length_nonzero> <message_header_nocl_ninv>* <crlf> <message_body> \
                     | <message_header_nocl_ninv>* <h_content_length_nonzero> <message_header_nocl_ninv>* <h_cseq_inv> <message_header_nocl_ninv>* <crlf> <message_body> \
                     | <message_header_nocl_ninv>* <h_cseq_inv> <message_header_nocl_ninv>* <crlf> <message_body>?
<h_content_length_zero> ::= <hn_content_length> <hcolon> r'0+' <crlf>
<h_content_length_nonzero> ::= <hn_content_length> <hcolon> r'[0-9]*[1-9][0-9]*' <crlf>
# a request of the server: BYE (it ends the dialog, RFC 3261 15.1.2) is a nonterminal of its own, every other method is <request_in>
# an INVITE of the server (RFC 3261 14.2: glare, answered with a 491 while the client's own INVITE has no final response, else with a 200) and an ACK (no reply) are nonterminals of their own
<method_plain> ::= <m_options> | <m_cancel> | <m_register> | <m_message> | <extension_method>
<request_line> ::= <method_plain> <sp> <request_uri> <sp> <sip_version_request> <crlf>  # [PFB-SIP-T3] see README.md
<request_in> ::= <request_line> <message_tail>
<request_line_invite> ::= <m_invite> <sp> <request_uri> <sp> <sip_version_request> <crlf>  # [PFB-SIP-T3] see README.md
<request_invite_in> ::= <request_line_invite> <message_tail>
<request_line_ack> ::= <m_ack> <sp> <request_uri> <sp> <sip_version_request> <crlf>  # [PFB-SIP-T3] see README.md
<request_ack_in> ::= <request_line_ack> <message_tail>
<request_line_bye> ::= <m_bye> <sp> <request_uri> <sp> <sip_version_request> <crlf>  # [PFB-SIP-T3] see README.md
<request_bye_in> ::= <request_line_bye> <message_tail>
<status_line_100> ::= <sip_version> <sp> <status_100> <sp> <reason_phrase>? <crlf>
<status_line_18x> ::= <sip_version> <sp> <status_18x> <sp> <reason_phrase>? <crlf>
<status_line_2xx> ::= <sip_version> <sp> <status_2xx> <sp> <reason_phrase>? <crlf>
<status_line_3xx> ::= <sip_version> <sp> <status_3xx> <sp> <reason_phrase>? <crlf>
<status_line_4xx> ::= <sip_version> <sp> <status_4xx_other> <sp> <reason_phrase>? <crlf>
<status_line_401> ::= <sip_version> <sp> <sc_401> <sp> <reason_phrase>? <crlf>
<status_line_407> ::= <sip_version> <sp> <sc_407> <sp> <reason_phrase>? <crlf>
<status_line_5xx> ::= <sip_version> <sp> <status_5xx> <sp> <reason_phrase>? <crlf>
<status_line_6xx> ::= <sip_version> <sp> <status_6xx> <sp> <reason_phrase>? <crlf>
<resp_100> ::= <status_line_100> <message_tail>
<resp_18x> ::= <status_line_18x> <message_tail>
<resp_2xx> ::= <status_line_2xx> <message_tail>
<resp_3xx> ::= <status_line_3xx> <message_tail>
<resp_4xx> ::= <status_line_4xx> <message_tail>
<resp_401> ::= <status_line_401> <message_tail>
<resp_407> ::= <status_line_407> <message_tail>
<resp_5xx> ::= <status_line_5xx> <message_tail>
<status_line_400> ::= <sip_version> <sp> <sc_400> <sp> <reason_phrase>? <crlf>
<resp_400> ::= <status_line_400> <message_tail>
<resp_400_ninv> ::= <status_line_400> <message_tail_ninv>
<status_line_403> ::= <sip_version> <sp> <sc_403> <sp> <reason_phrase>? <crlf>
<resp_403> ::= <status_line_403> <message_tail>
<resp_403_ninv> ::= <status_line_403> <message_tail_ninv>
<status_line_404> ::= <sip_version> <sp> <sc_404> <sp> <reason_phrase>? <crlf>
<resp_404> ::= <status_line_404> <message_tail>
<resp_404_ninv> ::= <status_line_404> <message_tail_ninv>
<status_line_405> ::= <sip_version> <sp> <sc_405> <sp> <reason_phrase>? <crlf>
<resp_405> ::= <status_line_405> <message_tail>
<status_line_415> ::= <sip_version> <sp> <sc_415> <sp> <reason_phrase>? <crlf>
<resp_415> ::= <status_line_415> <message_tail>
<status_line_420> ::= <sip_version> <sp> <sc_420> <sp> <reason_phrase>? <crlf>
<resp_420> ::= <status_line_420> <message_tail>
<status_line_423> ::= <sip_version> <sp> <sc_423> <sp> <reason_phrase>? <crlf>
<resp_423> ::= <status_line_423> <message_tail>
<status_line_481> ::= <sip_version> <sp> <sc_481> <sp> <reason_phrase>? <crlf>
<resp_481> ::= <status_line_481> <message_tail>
<status_line_482> ::= <sip_version> <sp> <sc_482> <sp> <reason_phrase>? <crlf>
<resp_482> ::= <status_line_482> <message_tail>
<status_line_483> ::= <sip_version> <sp> <sc_483> <sp> <reason_phrase>? <crlf>
<resp_483> ::= <status_line_483> <message_tail>
<status_line_487> ::= <sip_version> <sp> <sc_487> <sp> <reason_phrase>? <crlf>
<resp_487> ::= <status_line_487> <message_tail>
<status_line_488> ::= <sip_version> <sp> <sc_488> <sp> <reason_phrase>? <crlf>
<resp_488> ::= <status_line_488> <message_tail>
<status_line_491> ::= <sip_version> <sp> <sc_491> <sp> <reason_phrase>? <crlf>
<resp_491> ::= <status_line_491> <message_tail>
<status_line_500> ::= <sip_version> <sp> <sc_500> <sp> <reason_phrase>? <crlf>
<resp_500> ::= <status_line_500> <message_tail>
<status_line_501> ::= <sip_version> <sp> <sc_501> <sp> <reason_phrase>? <crlf>
<resp_501> ::= <status_line_501> <message_tail>
<status_line_505> ::= <sip_version> <sp> <sc_505> <sp> <reason_phrase>? <crlf>
<resp_505> ::= <status_line_505> <message_tail>
<status_line_513> ::= <sip_version> <sp> <sc_513> <sp> <reason_phrase>? <crlf>
<resp_513> ::= <status_line_513> <message_tail>
<resp_6xx> ::= <status_line_6xx> <message_tail>
<resp_2xx_inv> ::= <status_line_2xx> <message_tail_inv>
<resp_2xx_ninv> ::= <status_line_2xx> <message_tail_ninv>
<resp_3xx_inv> ::= <status_line_3xx> <message_tail_inv>
<resp_3xx_ninv> ::= <status_line_3xx> <message_tail_ninv>
<resp_4xx_inv> ::= <status_line_4xx> <message_tail_inv>
<resp_4xx_ninv> ::= <status_line_4xx> <message_tail_ninv>
<resp_401_inv> ::= <status_line_401> <message_tail_inv>
<resp_401_ninv> ::= <status_line_401> <message_tail_ninv>
<resp_407_inv> ::= <status_line_407> <message_tail_inv>
<resp_407_ninv> ::= <status_line_407> <message_tail_ninv>
<resp_5xx_inv> ::= <status_line_5xx> <message_tail_inv>
<resp_5xx_ninv> ::= <status_line_5xx> <message_tail_ninv>
<resp_6xx_inv> ::= <status_line_6xx> <message_tail_inv>
<resp_6xx_ninv> ::= <status_line_6xx> <message_tail_ninv>

# ===================================================================================================
# SENT REQUESTS (Fandango = UAC). Fields reuse the shared rules above; narrowed only where the spec requires a value.
# ===================================================================================================
<sip_version_sent> ::= 'SIP/2.0'                                          # RFC 3261 7.1: SIP/2.0 in upper case
# targets the requests address (lists of the test setup)
<aor_user> ::= <user> := random.choice(SIP_USERS)
<callee_user> ::= <user> := random.choice(SIP_CALLEES + SIP_RING_CALLEES)
<hangup_user> ::= <user> := random.choice(SIP_HANGUP_CALLEES or SIP_CALLEES)
<auth_user> ::= <user> := SIP_AUTH_USER
<wrong_user> ::= <user> := 'x' + ''.join(random.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(7))
<domain_host> ::= <host> := SIP_DOMAIN
<sip_uri_domain> ::= 'sip:' <domain_host>
<sip_uri_aor> ::= 'sip:' <aor_user> '@' <domain_host>
<sip_uri_hangup> ::= 'sip:' <hangup_user> '@' <domain_host>
<sip_uri_callee> ::= 'sip:' <callee_user> '@' <domain_host>
<sip_uri_auth> ::= 'sip:' <auth_user> '@' <domain_host>
<sip_uri_wrong> ::= 'sip:' <wrong_user> '@' <domain_host>
<client_host> ::= <host> := CLIENT_HOST
<client_port> ::= <port> := CLIENT_PORT
<client_sent_by> ::= <client_host> ':' <client_port>
<client_hostport> ::= <client_host> ':' <client_port>
<reg_port> ::= <port> := CLIENT_REG_PORT
<reg_hostport> ::= <client_host> ':' <reg_port>
<sent_protocol_udp> ::= 'SIP/2.0/UDP'
<via_rport_sent> ::= 'rport'                                       # RFC 3581 3: rport in requests has no value
<via_parm_sent> ::= <sent_protocol_udp> <lws> <client_sent_by> <semi> <via_branch_sent> (<semi> <via_rport_sent>)?
<h_via_sent> ::= <hn_via> <hcolon> <via_parm_sent> <crlf>
<mf_value> ::= r'(7[0-9]|[89][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])'
<h_max_forwards_sent> ::= 'Max-Forwards' <hcolon> <mf_value> <crlf>
<tag_param_sent> ::= 'tag' '=' <tag_value_sent>
# TODO: rfc3261.txt 25.1 at <display_name_sent>: sent display names are narrowed to quoted alphanumerics or one alphanumeric token. Left out:
#       token lists with the characters ' * % ~ ! ` and quoted strings with escapes/non-ASCII. Asterisk (pjsip) silently dropped some
#       requests with such display names, so only the narrowed form leads on to deeper states.
<display_name_sent> ::= '"' r'[A-Za-z0-9 .]{1,16}' '"' <sp> | r'[A-Za-z0-9]{1,10}' <sp>
<name_addr_aor> ::= <display_name_sent>? '<' <sip_uri_aor> '>'
<name_addr_auth> ::= <display_name_sent>? '<' <sip_uri_auth> '>'
<name_addr_wrong> ::= <display_name_sent>? '<' <sip_uri_wrong> '>'
<name_addr_hangup> ::= <display_name_sent>? '<' <sip_uri_hangup> '>'
<name_addr_callee> ::= <display_name_sent>? '<' <sip_uri_callee> '>'
# F90 (RFC 8217, RFC 3261 25.1): From, To and Contact are name-addr (angle brackets, optional display name) or a bare addr-spec; a bare URI has no `;`, `,` or `?` of its own (the
# parameters after it belong to the header field), a URI with URI parameters or headers is a name-addr (the breakers <h_from_bare_semicolon>, <h_contact_bare_params> break this).
# TODO: rfc3261.txt 25.1 at <addr_from_aor>, <addr_to_aor>, <addr_to_callee>: in every request From, To and Contact are a name-addr whose URI has no parameters or headers, or a bare addr-spec;
#       a name-addr whose URI carries URI parameters or headers is sent in From and To of one request of its own, <req_options_name_addr_params> (<exch_options_name_addr_params>), built from the
#       shared rules <sip_uri_params> / <sip_uri_hdrs> (<uri_param_sent>), and in the Contact of <req_options> (<h_contact_client_params>). Left out: that form in the other requests. Reason:
#       Asterisk (pjsip) answers such a request with a From and a To without the URI parameters and headers (check_echo_from, check_echo_to fail: 22 and 7 of 67 sessions of a run measured
#       with the form in every request), the violation ends the session at its first response, so only the narrowed form leads on to deeper states; a bare addr-spec has no display name and no
#       parameters or headers of its own (a `;` or `?` there belongs to the header, RFC 8217).
<addr_spec_aor> ::= <sip_uri_aor>
<addr_spec_callee> ::= <sip_uri_callee>
<name_addr_aor_param> ::= <display_name_sent>? '<' (<sip_uri_params> | <sip_uri_hdrs>) '>'
<addr_from_aor> ::= <name_addr_aor> | <addr_spec_aor>
<addr_to_aor> ::= <name_addr_aor> | <addr_spec_aor>
<addr_to_callee> ::= <name_addr_callee> | <addr_spec_callee>
<h_from_aor_params> ::= <hn_from> <hcolon> <name_addr_aor_param> <semi> <tag_param_sent> <crlf>
<h_to_aor_params> ::= <hn_to> <hcolon> <name_addr_aor_param> <crlf>
<req_options_name_addr_params> ::= <m_options> <sp> <request_uri_aor_or_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor_params> <h_to_aor_params> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_name_addr_params> ::= <TimerControl:quiet_start> <Client:req_options_name_addr_params> <quiet_reply>
<h_from_aor> ::= <hn_from> <hcolon> <addr_from_aor> <semi> <tag_param_sent> <crlf>
<h_from_auth> ::= <hn_from> <hcolon> <name_addr_auth> <semi> <tag_param_sent> <crlf>
<h_from_wrong> ::= <hn_from> <hcolon> <name_addr_wrong> <semi> <tag_param_sent> <crlf>
<h_to_aor> ::= <hn_to> <hcolon> <addr_to_aor> <crlf>
<h_to_auth> ::= <hn_to> <hcolon> <name_addr_auth> <crlf>
<h_to_wrong> ::= <hn_to> <hcolon> <name_addr_wrong> <crlf>
<h_to_hangup> ::= <hn_to> <hcolon> <name_addr_hangup> <crlf>
<h_to_callee> ::= <hn_to> <hcolon> <addr_to_callee> <crlf>
<callid_sent> ::= r'[A-Za-z0-9]{16}'
<h_call_id_sent> ::= <hn_call_id> <hcolon> <callid_sent> <crlf>
<cseq_start> ::= r'(?:0|[1-9][0-9]{0,5})'
<h_cseq_options> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_options> <crlf>
<h_cseq_register> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_register> <crlf>
<h_cseq_message> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_message> <crlf>
<h_cseq_invite> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_invite> <crlf>
<h_cseq_ack> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_ack> <crlf>
<h_cseq_cancel> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_cancel> <crlf>
<h_cseq_bye> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_bye> <crlf>
<h_cseq_invite_next> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_invite> <crlf>
<h_cseq_register_next> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_register> <crlf>
<contact_user> ::= r'[a-z0-9]{6,10}'
<name_addr_contact> ::= <display_name_sent>? '<' 'sip:' <contact_user> '@' <client_hostport> '>'
<name_addr_contact_reg> ::= <display_name_sent>? '<' 'sip:' <contact_user> '@' <reg_hostport> '>'
<addr_spec_contact> ::= 'sip:' <contact_user> '@' <client_hostport>
<addr_spec_contact_reg> ::= 'sip:' <contact_user> '@' <reg_hostport>
<addr_contact> ::= <name_addr_contact> | <addr_spec_contact>
<addr_contact_reg> ::= <name_addr_contact_reg> | <addr_spec_contact_reg>
<h_contact_client> ::= <hn_contact> <hcolon> <addr_contact> <crlf>
# F90 (RFC 8217): a URI with a parameter is written in the name-addr form, in angle brackets, so that the parameter belongs to the URI and not to the header field value
<h_contact_client_params> ::= <hn_contact> <hcolon> '<' 'sip:' <contact_user> '@' <client_hostport> <semi> 'transport=udp' '>' <crlf>
# the Contact of a request in a dialog (or to a redirected target) has the scheme of the Request-URI and of the top Route: sips when either is SIPS (RFC 3261 8.1.1.8, RFC 5630 5.1.1.2)
<h_contact_dialog> ::= <hn_contact> <hcolon> <addr_contact_dialog> <crlf>
<name_addr_contact_dialog> ::= <display_name_sent>? '<' <contact_scheme> ':' <contact_user> '@' <client_hostport> '>'
<addr_spec_contact_dialog> ::= <contact_scheme> ':' <contact_user> '@' <client_hostport>
<addr_contact_dialog> ::= <name_addr_contact_dialog> | <addr_spec_contact_dialog>
<contact_scheme> ::= <contact_scheme_sip> | <contact_scheme_sips>
<contact_scheme_sip> ::= 'sip'
<contact_scheme_sips> ::= 'sips'
<expires_sent> ::= r'[1-9][0-9]{1,3}'
<h_contact_client_expires> ::= <hn_contact> <hcolon> <addr_contact_reg> <semi> 'expires' '=' <expires_sent> <crlf>
<h_contact_client_remove> ::= <hn_contact> <hcolon> <addr_contact_reg> <semi> 'expires' '=' '0' <crlf>
<h_contact_star> ::= <hn_contact> <hcolon> <star> <crlf>
<h_expires_sent> ::= 'Expires' <hcolon> <expires_sent> <crlf>
<h_expires_zero> ::= 'Expires' <hcolon> '0' <crlf>
<h_content_length_0> ::= <hn_content_length> <hcolon> '0' <crlf>
<h_content_length_sent> ::= <hn_content_length> <hcolon> <cl_value> <crlf>
<cl_value> ::= <digits>
<option_tag_std> ::= '100rel' | 'timer' | 'replaces' | 'path' | 'norefersub' | 'outbound' | 'gruu'
<h_supported_sent> ::= <hn_supported> <hcolon> <option_tag_std> (<comma> <option_tag_std>)* <crlf>
# optional header fields of requests (RFC 3261 20): each reuses the shared field rule
<h_user_agent_sent> ::= 'User-Agent' <hcolon> <product> <crlf>
<h_allow_sent> ::= 'Allow' <hcolon> <m_invite> <comma> <m_ack> <comma> <m_cancel> <comma> <m_bye> <comma> <m_options> <comma> <m_message> <crlf>
# the sent Accept is built from the shared rule <h_accept> (media ranges with parameters)
<h_accept_sent> ::= <h_accept>
<h_accept_language_sent> ::= 'Accept-Language' <hcolon> 'en' <crlf>
<h_priority_sent> ::= 'Priority' <hcolon> <priority_value> <crlf>
<priority_value> ::= 'emergency' | 'urgent' | 'normal' | 'non-urgent'
<h_organization_sent> ::= 'Organization' <hcolon> r'[A-Za-z0-9 ]{1,20}' <crlf>
<h_subject_sent> ::= <hn_subject> <hcolon> r'[A-Za-z0-9 ]{1,20}' <crlf>
# TODO: rfc3261.txt 25.1 (extension-header) at <h_extension_sent>: sent extension fields are 'X-' names with short printable values; folded or
#       non-ASCII values are not sent (pjsip dropped requests that carried them).
<h_extension_sent> ::= 'X-' r'[A-Za-z0-9\-]{1,12}' ': ' r'[A-Za-z0-9 .,;=/_\-]{1,30}' <crlf>
# Subject and Priority are applicable to INVITE only (RFC 3261 20, Table 2), so only the INVITE requests carry them (<req_invite_extras>)
<req_extra_headers> ::= <h_supported_sent>? <h_user_agent_sent>? <h_allow_sent>? <h_accept_sent>? <h_accept_language_sent>? <h_organization_sent>? <h_date>? <h_extension_sent>*
# RFC 3261 8.2.6.1: a 100 (Trying) MUST copy the request's Timestamp (checked by check_status_fields); the sent value has no delay part
# RFC 3326: Reason on CANCEL and BYE; several Reason values (C231) carry different protocol values
# F74 (RFC 3326): the sent Reason values are built from the shared <h_reason> rules (protocol, <reason_cause>, <reason_text>); a value, or a SIP and a Q.850 value
<h_reason_sent> ::= 'Reason' <hcolon> <reason_value_sip_sent> <crlf> \
                  | 'Reason' <hcolon> <reason_value_q850_sent> <crlf> \
                  | 'Reason' <hcolon> <reason_value_sip_sent> <comma> <reason_value_q850_sent> <crlf>
<reason_value_sip_sent> ::= <reason_protocol_sip> <semi> <reason_cause> (<semi> <reason_text>)?
<reason_value_q850_sent> ::= <reason_protocol_q850> <semi> <reason_cause> (<semi> <reason_text>)?
<h_timestamp_sent> ::= 'Timestamp' <hcolon> r'[0-9]{1,6}' ('.' r'[0-9]{1,3}')? <crlf>
# a pre-existing route set (RFC 3261 8.1.1.1): the INVITE may carry a Route field with a loose-routing URI of the server; CANCEL and the ACK for a non-2xx response repeat it
# (9.1, 17.1.1.3). TODO: rfc3261.txt 12.2.1.1, 8.1.1.1 at <h_route_sent>: only a loose-routing route (;lr) of the server itself is sent; a strict-routing route (no lr)
#       and routes to other hosts (a third party) are left out; a UAS that does not accept the Route may answer with an error: every reply is accepted.
# TODO: rules for building (possibly empty fields are repetitions, no empty alternative) at <route_copy>: the Route rows an ACK for a non-2xx, a CANCEL and a credential INVITE repeat
#       from the INVITE (RFC 3261 9.1, 17.1.1.3, C163). The form that keeps the rule, `<route_copy> ::= <h_route_sent>*` (also with a `<route_copy_row>*` of one row regex),
#       made every request whose INVITE had no Route slow to generate: median 3.7 s (credential INVITEs and ACKs, 58 requests, 37 over 2 s) against 0.2 s for the form with a
#       terminal empty alternative (0 of 50 over 2 s) in the same session type; the 8 s ring timer then expired during the generation and the session derailed (`unexpected party
#       Server`, SYNTAX). The grammar takes the fastest form that derives and parses the same rows: one or more shared <h_route_sent> rows, or the empty string.
<route_copy> ::= <route_copy_lines> | <route_copy_none>
<route_copy_lines> ::= <h_route_sent>+
<route_copy_none> ::= ''
<req_invite_extras> ::= <h_route_sent>? <h_subject_sent>? <h_priority_sent>? <h_timestamp_sent>?

# --- OPTIONS (RFC 3261 11)
<req_options> ::= <m_options> <sp> <request_uri_aor_or_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> (<h_contact_client> | <h_contact_client_params>)? <req_extra_headers> <h_content_length_0> <crlf>
<request_uri_aor_or_domain> ::= <sip_uri_aor> | <sip_uri_domain>

# --- REGISTER (RFC 3261 10.2): bindings are added, removed, fetched
<req_register_head> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent>
<req_register_add> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <req_extra_headers> <h_content_length_0> <crlf>
<req_register_fetch> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <req_extra_headers> <h_content_length_0> <crlf>
<req_register_remove_all> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_star> <h_expires_zero> <h_content_length_0> <crlf>
<req_register_remove> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_remove> <h_content_length_0> <crlf>
# the registration that the credentials-flow starts with (the valid user, so the server can challenge it)
<req_register_auth_start> ::= <req_register_head> <h_from_auth> <h_to_auth> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_content_length_0> <crlf>
<req_register_wrong_user_start> ::= <req_register_head> <h_from_wrong> <h_to_wrong> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_content_length_0> <crlf>

# --- MESSAGE (RFC 3428): no Contact (C249); body text/plain
<req_message> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_text> <h_content_length_sent> <crlf> <im_body>
<h_content_type_text> ::= <hn_content_type> <hcolon> <media_type_text_plain> <crlf>
<media_type_text_plain> ::= 'text' <slash> 'plain'
<im_body> ::= r'[A-Za-z0-9 .,!?]{1,60}'
where forall <m> in <req_message>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<im_body>)))
# F86 (RFC 5621 3.2): a binary payload is sent as it is (binary transfer encoding, no base64): application/octet-stream with octets outside ASCII text, 0x00 and CR LF included.
# A server that cannot handle the type may refuse with 415 (RFC 3261 21.4.13): every reply is accepted.
<h_content_type_octet> ::= <hn_content_type> <hcolon> 'application' <slash> 'octet-stream' <crlf>
<binary_body_sent> ::= r'[\x00-\xff]{4,40}'
<req_message_binary> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_octet> <h_content_length_sent> <crlf> <binary_body_sent>
where forall <m> in <req_message_binary>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<binary_body_sent>)))

# --- INVITE (RFC 3261 13): dialog-creating request with an SDP offer (RFC 8866); exactly one Contact (C28)
<h_content_type_sdp> ::= <hn_content_type> <hcolon> 'application/sdp' <crlf>
<client_ip4> ::= r'(?!0\.0\.0\.0(?![0-9.]))[0-9]{1,3}(\.[0-9]{1,3}){3}' := CLIENT_HOST
<sdp_origin_offer> ::= 'o=' '-' <sp> <sdp_sess_id_sent> <sp> <sdp_sess_version_sent> <sp> <sdp_in> <sp> <sdp_ip4> <sp> <client_ip4> <crlf>
<sdp_connection_offer> ::= 'c=' <sdp_in> <sp> <sdp_ip4> <sp> <client_ip4> <crlf>
<sdp_session_name_offer> ::= 's=' r'[A-Za-z0-9\-]{1,12}' <crlf>
<sdp_time_offer> ::= 't=0 0' <crlf>
# an even port: RTCP uses the next one (RFC 8866 5.14; the odd-port request is <req_sdp_odd_rtp_port>)
<sdp_rtp_port> ::= r'(?:[1-9][0-9]{2}[02468]|[1-5][0-9]{3}[02468]|6[0-4][0-9]{2}[02468])'
<sdp_attr_dir_sent> ::= 'a=' (<sdp_dir_sendrecv> | <sdp_dir_sendonly> | <sdp_dir_recvonly> | <sdp_dir_inactive>) <crlf>
<sdp_media_offer> ::= <sdp_media_pcmu> | <sdp_media_pcma> | <sdp_media_pcmu_pcma> | <sdp_media_pcma_pcmu_dtmf>
<sdp_media_pcmu> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 0' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf>
<sdp_media_pcma> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 8' <crlf> 'a=rtpmap:8 PCMA/8000' <crlf>
<sdp_media_pcmu_pcma> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 0 8' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf> 'a=rtpmap:8 PCMA/8000' <crlf>
<sdp_media_pcma_pcmu_dtmf> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 8 0 101' <crlf> 'a=rtpmap:8 PCMA/8000' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf> 'a=rtpmap:101 telephone-event/8000' <crlf> 'a=fmtp:101 0-15' <crlf>
# The offer (RFC 8866 5): every line type of the session description in a few valid forms, built from the shared leaf rules (<sdp_in>, <sdp_ip4>, <sdp_ip6>,
# <sdp_dir_*>, <crlf>). The forms are narrowed to values a server can act on: the spec requires UTF-8 text (<sdp_text_sent>), valid ports, rtpmap lines for the
# formats, addresses that parse; the servers answer 488 / ignore the call for offers with other forms. TODO: rfc8866.txt 5 at <sdp_offer>: left out are other
# nettypes and address types, typed-time offsets other than the ones below, k= (a MUST NOT of RFC 8866 5.12), further media types than audio and video (application,
# text, message), the protocols udp, RTP/AVPF and TCP/RTP/AVP, formats other than PCMU, PCMA, telephone-event and H264, a port count on audio and several audio sections (the
# tested servers have no way to negotiate them and answer 488 or decline the stream, which the forms above already show).
<sdp_offer> ::= <sdp_version_sent> <sdp_origin_sent> <sdp_session_name_sent> <sdp_info_sent>? <sdp_uri_sent>? <sdp_email_sent>? <sdp_phone_sent>? <sdp_connection_sent> <sdp_bandwidth_sent>? <sdp_time_sent> <sdp_attr_session_sent>? <sdp_media_sent> \
              | <sdp_version_sent> <sdp_origin_sent> <sdp_session_name_sent> <sdp_time_sent> <sdp_audio_conn_sent>
<sdp_username_sent> ::= '-' | r'[a-z]{3,8}'
<sdp_origin_sent> ::= 'o=' <sdp_username_sent> <sp> <sdp_sess_id_sent> <sp> <sdp_sess_version_sent> <sp> <sdp_in> <sp> <sdp_addr_sent> <crlf>
<sdp_addr_sent> ::= <sdp_ip4> <sp> <client_ip4> | <sdp_ip6> <sp> <sdp_ip6_sent> | <sdp_ip4> <sp> <sdp_fqdn_sent>
<sdp_ip6_sent> ::= r'(::1|2001:db8::[0-9a-f]{1,3})'
<sdp_fqdn_sent> ::= r'[a-z]{3,10}\.example\.(com|org)'
<sdp_text_sent> ::= r'[A-Za-z0-9][A-Za-z0-9 .,\-]{0,30}' | r'[A-Za-z0-9 ]{1,10}\xc3[\xa0-\xbf]'
<sdp_session_name_sent> ::= 's=' <sdp_text_sent> <crlf>
<sdp_info_sent> ::= 'i=' <sdp_text_sent> <crlf>
<sdp_uri_sent> ::= 'u=' r'(http|https)://[a-z]{3,8}\.example\.com/[a-z]{1,8}' <crlf>
<sdp_email_sent> ::= 'e=' <sdp_email_value> <crlf>
<sdp_email_value> ::= r'[a-z]{3,8}@example\.com' | r'[a-z]{3,8}@example\.com \([A-Za-z ]{3,10}\)' | r'[A-Za-z]{3,10} <[a-z]{3,8}@example\.com>'
<sdp_phone_sent> ::= 'p=' r'(\+[0-9]{1,2}[ \-][0-9]{3}[ \-][0-9]{4}|[0-9]{3}[ \-][0-9]{4})' <crlf>
<sdp_connection_sent> ::= 'c=' <sdp_in> <sp> <sdp_conn_addr_sent> <crlf>
<sdp_conn_addr_sent> ::= <sdp_ip4> <sp> <client_ip4> | <sdp_ip4> <sp> <sdp_fqdn_sent> | <sdp_ip4> <sp> '0.0.0.0' | <sdp_ip6> <sp> <sdp_ip6_sent> \
                       | <sdp_ip4> <sp> r'22[4-9]\.(0|[1-9][0-9]{0,1})\.(0|[1-9][0-9]{0,1})\.[1-9]/(1|15|63|127)'
<sdp_bandwidth_sent> ::= 'b=' <sdp_bwtype_sent> ':' r'[1-9][0-9]{1,4}' <crlf>
<sdp_bwtype_sent> ::= <sdp_bwtype_ct> | <sdp_bwtype_as> | <sdp_bwtype_tias>
<sdp_bwtype_ct> ::= 'CT'
<sdp_bwtype_as> ::= 'AS'
<sdp_bwtype_tias> ::= 'TIAS'
<sdp_time_sent> ::= <sdp_time_zero> | <sdp_time_bounded> | <sdp_time_bounded> <sdp_repeat_sent> | <sdp_time_bounded> <sdp_repeat_sent> <sdp_zone_sent> | <sdp_time_bounded> <sdp_time_zero>
<sdp_time_zero> ::= 't=0 0' <crlf>
<sdp_time_bounded> ::= 't=' r'30[0-9]{8}' ' ' r'31[0-9]{8}' <crlf>
<sdp_repeat_sent> ::= 'r=' r'(604800|86400)' ' ' r'(3600|1h)' ' ' r'(0|1d)' ' 90000' <crlf>
<sdp_zone_sent> ::= 'z=' r'30[0-9]{8}' ' -1h ' r'30[0-9]{8}' ' 0' <crlf>
<sdp_attr_session_sent> ::= <sdp_attr_dir_sent> | <sdp_attr_prop_sent> | <sdp_attr_dir_sent> <sdp_attr_prop_sent>
<sdp_attr_prop_sent> ::= 'a=' ('ptime:' r'(10|20|30)' | 'maxptime:' r'(40|60)' | 'tool:' r'[a-z]{3,8}') <crlf>
# F97 (RFC 8866 5.7): a media description may carry its own c= (also layered multicast: IPv4 address/ttl/number of addresses, IPv6 address/number of addresses) and several c= lines;
# the session level allows one address only (a MUST NOT), so these forms are media-level only
<sdp_connection_media_sent> ::= <sdp_connection_sent> | <sdp_connection_layered_sent> | <sdp_connection_multi_sent>
<sdp_connection_layered_sent> ::= 'c=' <sdp_in> <sp> <sdp_ip4> <sp> r'233\.252\.0\.[1-9]/(1|63|127)/[2-4]' <crlf> | 'c=' <sdp_in> <sp> <sdp_ip6> <sp> r'ff15::db8:0:[1-9a-f]{1,2}/[2-4]' <crlf>
<sdp_connection_multi_sent> ::= 'c=' <sdp_in> <sp> <sdp_ip4> <sp> '233.252.0.1/127' <crlf> 'c=' <sdp_in> <sp> <sdp_ip4> <sp> '233.252.0.2/127' <crlf>
<sdp_media_opt_lines> ::= <sdp_info_sent> <sdp_connection_media_sent>? <sdp_bandwidth_sent>? | <sdp_connection_media_sent> <sdp_bandwidth_sent>? | <sdp_bandwidth_sent>
<sdp_media_tail_sent> ::= <sdp_attr_dir_sent> | <sdp_attr_prop_sent> | <sdp_attr_prop_sent> <sdp_attr_dir_sent>
<sdp_media_sent> ::= <sdp_audio_sent> | <sdp_audio_sent> <sdp_video_sent> | <sdp_video_live_sent> | <sdp_video_live_sent> <sdp_audio_sent> | <sdp_audio_hold_sent> | <sdp_audio_secure_sent> | <sdp_audio_unsupported_sent>
# F103 (RFC 8866 5.14): a video-only offer, video before audio, an audio section with port 0 (the stream is declined), the secure RTP profiles RTP/SAVP and RTP/SAVPF (the servers
# have no keys: they may answer 488 or decline the stream), and a format list with an unsupported format alone or before a supported one (the first acceptable format decides)
<sdp_video_live_sent> ::= 'm=video ' <sdp_rtp_port> ' RTP/AVP 99' <crlf> 'a=rtpmap:99 H264/90000' <crlf>
<sdp_audio_hold_sent> ::= 'm=audio 0 RTP/AVP 0' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf>
<sdp_audio_secure_sent> ::= 'm=audio ' <sdp_rtp_port> ' RTP/SAVP 0' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf> | 'm=audio ' <sdp_rtp_port> ' RTP/SAVPF 0 8' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf> 'a=rtpmap:8 PCMA/8000' <crlf>
<sdp_audio_unsupported_sent> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 96' <crlf> 'a=rtpmap:96 x-nocodec/8000' <crlf> | 'm=audio ' <sdp_rtp_port> ' RTP/AVP 96 0' <crlf> 'a=rtpmap:96 x-nocodec/8000' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf>
<sdp_audio_sent> ::= <sdp_audio_pcmu> | <sdp_audio_pcma> | <sdp_audio_pcmu_pcma> | <sdp_audio_dtmf>
<sdp_audio_pcmu> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 0' <crlf> <sdp_media_opt_lines>? 'a=rtpmap:0 PCMU/8000' <crlf> <sdp_media_tail_sent>?
<sdp_audio_pcma> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 8' <crlf> <sdp_media_opt_lines>? 'a=rtpmap:8 PCMA/8000' <crlf> <sdp_media_tail_sent>?
<sdp_audio_pcmu_pcma> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 0 8' <crlf> <sdp_media_opt_lines>? 'a=rtpmap:0 PCMU/8000' <crlf> 'a=rtpmap:8 PCMA/8000' <crlf> <sdp_media_tail_sent>?
<sdp_audio_dtmf> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 8 0 101' <crlf> <sdp_media_opt_lines>? 'a=rtpmap:8 PCMA/8000' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf> 'a=rtpmap:101 telephone-event/8000' <crlf> 'a=fmtp:101 0-15' <crlf> <sdp_media_tail_sent>?
<sdp_video_sent> ::= 'm=video 0 RTP/AVP 99' <crlf> 'a=rtpmap:99 H264/90000' <crlf> | 'm=video ' <sdp_rtp_port> '/2 RTP/AVP 99' <crlf> 'a=rtpmap:99 H264/90000' <crlf>
<sdp_audio_conn_sent> ::= 'm=audio ' <sdp_rtp_port> ' RTP/AVP 0' <crlf> <sdp_connection_media_sent> 'a=rtpmap:0 PCMU/8000' <crlf> <sdp_attr_dir_sent>?
# an INVITE without an offer: the 2xx carries the offer and the ACK the answer (RFC 3261 13.2.1)
<req_invite_offerless> ::= <req_invite_head> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_length_0> <crlf>
<req_invite_head> ::= <m_invite> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent>
<req_invite_hangup> ::= <m_invite> <sp> <sip_uri_hangup> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_hangup> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_hangup>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
# the same INVITE from the configured user of the credentials: a hang-up target that challenges (FreeSWITCH auth-calls, Asterisk endpoint alice) is answered with the credentials
<req_invite_hangup_auth> ::= <m_invite> <sp> <sip_uri_hangup> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_auth> <h_to_hangup> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_hangup_auth>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
<req_invite> ::= <req_invite_head> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
<req_invite_auth_user> ::= <req_invite_head> <h_from_auth> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
where forall <m> in <req_invite_auth_user>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))

# --- requests derived from an earlier INVITE: ACK (13.2.2.4, 17.1.1.3), CANCEL (9.1), BYE (15.1.1)
<ruri_dialog> ::= <request_uri>
# the route set of the dialog (RFC 3261 12.2.1.1): empty unless the 2xx recorded a route
<route_dialog> ::= <h_route>?
<h_from_dialog> ::= <h_from>
<h_to_dialog> ::= <h_to>
<h_call_id_dialog> ::= <h_call_id>
<ack_credentials> ::= (<h_authorization> | <h_proxy_authorization>)?
# the end of the ACK for a 2xx: empty body, or the SDP answer when the INVITE carried no offer (RFC 3261 13.2.1)
<ack_entity> ::= <h_content_length_0> <crlf> | <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_session>
<req_ack_2xx> ::= <m_ack> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_ack> <ack_credentials> <ack_entity>
# ACK for a non-2xx final response: same branch as the INVITE (17.1.1.3), To of the response
<h_via_copy> ::= <h_via>
<ruri_invite> ::= <request_uri>
<req_ack_non2xx> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx>: <r>.<route_copy> == route_lines(last_invite(<r>))
<req_cancel> ::= <m_cancel> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_cancel> <h_reason_sent>? <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_cancel>: <r>.<route_copy> == route_lines(last_invite(<r>))
<req_bye> ::= <m_bye> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_bye> <h_reason_sent>? <h_content_length_0> <crlf>

# ===================================================================================================
# PROTOCOL STATES AND EXCHANGES (client = UAC). One nonterminal per state; one alternative per transition.
# ===================================================================================================
# One alternative per transition out of the idle state. A session has at least one exchange: <start> takes the transitions without
# <session_end>; <state_idle> adds the unsolicited messages (a tested server sends none before the first exchange) and the end.
# The client waits SIP_STARTUP_WAIT seconds first (a timer, Fandango's only clock): a server needs a moment between binding its UDP port, which is
# when the driver starts the session, and answering requests (FreeSWITCH answers "503 Maximum Calls In Progress" for about 1.3 s after binding 5060).
<start> ::= <TimerControl:warmup_start> <TimerEvent:warmup_expired> <idle_transition>
<warmup_start> ::= <timer_start>
<warmup_expired> ::= <timer_expired>
where <warmup_start>..<timer_id> == "3"
where <warmup_start>..<timer_timeout> == SIP_STARTUP_WAIT
where <warmup_expired>..<timer_id> == "3"
<idle_transition> ::= <exch_options> <state_replied> \
               | <exch_register> <state_idle> \
               | <exch_register_bind> <state_registered> \
               | <exch_message> <state_replied> \
               | <exch_options_name_addr_params> <state_idle> \
               | <exch_invite_unanswered> <state_idle> \
               | <exch_invite_provisional_100> <state_proceeding> \
               | <exch_invite_provisional_18x> <state_early> \
               | <exch_invite_2xx> <state_dialog_fresh> \
               | <exch_invite_failure> <state_acked_non2xx> \
               | <exch_invite_redirect> <state_redirected> \
               | <exch_invite_hangup> \
               | <exch_invite_hangup_auth> \
               | <idle_breaking_invite> \
               | <exch_register_auth> \
               | <exch_register_wrong_user> \
               | <exch_invite_auth_unanswered> <state_idle> \
               | <exch_invite_auth_provisional_100> <state_proceeding> \
               | <exch_invite_auth_provisional_18x> <state_early> \
               | <exch_invite_auth_2xx> <state_dialog_fresh> \
               | <exch_invite_auth_failure> <state_acked_non2xx> \
               | <exch_invite_challenge_401> <state_invite_challenged_401> \
               | <exch_invite_challenge_407> <state_invite_challenged_407> \
               | <exch_options_cseq_mismatch> <state_idle> \
               | <exch_options_require_unknown> <state_idle> \
               | <exch_options_proxy_require_unknown> <state_idle> \
               | <exch_unknown_method> <state_idle> \
               | <exch_invite_unsupported_body> <state_acked_non2xx> \
               | <exch_bye_no_dialog> <state_idle> \
               | <exch_cancel_unknown> <state_idle> \
               | <exch_register_star_expires> \
               | <exch_register_star_extra_contact> \
               | <exch_register_sips_contact> \
               | <exch_register_sip_and_sips_contact> \
               | <exch_options_no_cookie> <state_idle> \
               | <exch_options_max_forwards_zero> <state_idle> \
               | <exch_options_bad_version> <state_idle> \
               | <idle_breaking>

# no pending transaction, no dialog (RFC 3261 17.1, 12)
<state_idle> ::= <unsolicited> <state_idle> \
               | <unsolicited_bye> <state_idle> \
               | <idle_transition> \
               | <session_end>

# INVITE transaction in Proceeding (a provisional response was received); early dialog (RFC 3261 17.1.1, 12.1)
<state_proceeding> ::= <unsolicited_request> <state_proceeding> \
                     | <Server:resp_100> <state_proceeding> \
                     | <Server:resp_18x> <state_early> \
                     | <exch_proceeding_2xx> <state_dialog_fresh> \
                     | <exch_proceeding_failure> <state_acked_non2xx> \
                     | <exch_proceeding_redirect> <state_redirected> \
                     | <exch_proceeding_challenge_401> <state_invite_challenged_401> \
                     | <exch_proceeding_challenge_407> <state_invite_challenged_407> \
                     | <exch_cancel_start> <state_cancelling> \
                     | <exch_cancel_crossed_2xx> <state_dialog_fresh> \
                     | <exch_cancel_crossed_failure> <state_acked_non2xx> \
                     | <TimerEvent:ring_expired> <exch_cancel_start> <state_cancelling> \
                     | <TimerEvent:ring_expired> <exch_cancel_crossed_2xx> <state_dialog_fresh> \
                     | <TimerEvent:ring_expired> <exch_cancel_crossed_failure> <state_acked_non2xx> \
                     | <TimerEvent:ring_expired> <exch_proceeding_2xx> <state_dialog_fresh> \
                     | <TimerEvent:ring_expired> <exch_proceeding_failure> <state_acked_non2xx> \
                     | <TimerEvent:ring_expired> <exch_proceeding_redirect> <state_redirected> \
                     | <TimerEvent:ring_expired> <exch_proceeding_challenge_401> <state_invite_challenged_401> \
                     | <TimerEvent:ring_expired> <exch_proceeding_challenge_407> <state_invite_challenged_407>

# early dialog (RFC 3261 12.1): a provisional response with a To tag was received. The client may end it with a BYE (RFC 3261 15, the UAS answers the BYE with a 200 and the
# INVITE with a 487) or send a second INVITE in it, which the UAS refuses with a 500 and a Retry-After of 0 to 10 s (RFC 3261 14.2, C119); the first INVITE stays pending.
<state_early> ::= <unsolicited_request> <state_early> \
                | <Server:resp_100> <state_early> \
                | <Server:resp_18x> <state_early> \
                | <exch_proceeding_2xx> <state_dialog_fresh> \
                | <exch_proceeding_failure> <state_acked_non2xx> \
                | <exch_proceeding_redirect> <state_redirected> \
                | <exch_proceeding_challenge_401> <state_invite_challenged_401> \
                | <exch_proceeding_challenge_407> <state_invite_challenged_407> \
                | <exch_cancel_start_early> <state_cancelling> \
                | <exch_cancel_crossed_2xx> <state_dialog_fresh> \
                | <exch_cancel_crossed_failure> <state_acked_non2xx> \
                | <Client:req_invite_early> <state_early_invite> \
                | <TimerEvent:ring_expired> <exch_cancel_start_early> <state_cancelling> \
                | <TimerEvent:ring_expired> <exch_cancel_crossed_2xx> <state_dialog_fresh> \
                | <TimerEvent:ring_expired> <exch_cancel_crossed_failure> <state_acked_non2xx> \
                | <TimerEvent:ring_expired> <exch_proceeding_2xx> <state_dialog_fresh> \
                | <TimerEvent:ring_expired> <exch_proceeding_failure> <state_acked_non2xx> \
                | <TimerEvent:ring_expired> <exch_proceeding_redirect> <state_redirected> \
                | <TimerEvent:ring_expired> <exch_proceeding_challenge_401> <state_invite_challenged_401> \
                | <TimerEvent:ring_expired> <exch_proceeding_challenge_407> <state_invite_challenged_407>
# the BYE of the early dialog ends like a CANCEL: a 200 for it and a final response (487) for the INVITE, <state_cancelling>
<exch_cancel_start_early> ::= <ring_stop> <cancel_prov>* (<Client:req_cancel> | <Client:req_cancel_no_route> | <Client:req_bye_early>)
<state_early_invite> ::= <cancel_prov> <state_early_invite> \
                       | <invite_failure_response> <late_item>* <Client:req_ack_non2xx> <ring_stop> <TimerControl:ring_start> <state_early>
<req_bye_early> ::= <m_bye> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_bye> <h_reason_sent>? <h_content_length_0> <crlf>
<req_invite_early> ::= <m_invite> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_invite_next> <h_contact_dialog> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_early>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_early>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_dialog>), str(<r>.<route_dialog>))
where forall <r> in <req_bye_early>: <r>.<ruri_dialog> == early_ruri(<r>)
where forall <r> in <req_invite_early>: <r>.<ruri_dialog> == early_ruri(<r>)
where forall <r> in <req_bye_early>: <r>.<route_dialog> == early_route_row(<r>)
where forall <r> in <req_invite_early>: <r>.<route_dialog> == early_route_row(<r>)
where forall <r> in <req_bye_early>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_invite_early>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_bye_early>: <r>.<h_to_dialog> == header_line(early_response(<r>), "to", "t")
where forall <r> in <req_invite_early>: <r>.<h_to_dialog> == header_line(early_response(<r>), "to", "t")
where forall <r> in <req_bye_early>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_invite_early>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_bye_early>: <r>.<h_cseq_bye>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
where forall <r> in <req_invite_early>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)

# confirmed dialog (RFC 3261 12.1)
<state_dialog> ::= <unsolicited> <state_dialog> \
                 | <exch_options_dialog> <dialog_reply_pending> \
                 | <exch_message_dialog> <dialog_pending> \
                 | <exch_reinvite> <reinvite_pending> \
                 | <exch_dialog_break> <dialog_pending> \
                 | <exch_bye> <state_idle> \
                 | <unsolicited_bye> <state_idle> \
                 | <session_end>
<session_end> ::= ''

# Messages the server sends on its own initiative: requests (answered by one valid reply) and retransmitted responses
# Retransmissions of the server (its request again, a response that is still repeated) can already be queued when the client's reply is due (the
# planning of a step takes up to a second, the server repeats a request after 0.5 s: RFC 3261 17.1.2.2); they are taken in before the reply
<unsolicited_request> ::= <Server:request_in> <req_noise>* <Client:resp_ok_sent> \
                        | <Server:request_invite_in> <req_noise>* <Client:resp_invite_in_sent> \
                        | <Server:request_ack_in>
<req_noise> ::= <Server:resp_late_other> | <Server:request_in> | <Server:request_invite_in>
<bye_noise> ::= <Server:resp_late_other> | <Server:request_bye_in> | <bye_noise_final_inv>
# F1, F9, F29, F30 (RFC 3261 13.2.2.4, 17.1.1.2, RFC 6026 7.2): a final response to the client's INVITE that the server repeats while the reply to its BYE is planned (FreeSWITCH hangs up
# before the ACK and repeats its 200) is taken only together with its ACK (the ACK of a 2xx, or of a failure); the BYE of the server and the responses to other methods that arrive
# while the ACK is planned belong to the same group. A state that still waits for its first ACK takes the plain 2xx (<unsolicited_bye_ackwait>).
<bye_noise_final_inv> ::= <Server:resp_2xx_inv> <bye_noise_group>* <Client:req_ack_2xx> \
                        | <invite_failure_response_inv> <bye_noise_group>* <Client:req_ack_non2xx>
<bye_noise_group> ::= <Server:resp_late> | <Server:request_bye_in>
<unsolicited> ::= <unsolicited_request> | <unsolicited_response>
# F1, F2, F9, F29, F30 (RFC 3261 13.2.2.4, 17.1.1.2, 17.1.1.3, RFC 6026 7.2): a final response to an INVITE of the client that arrives at an unsolicited position (late, or repeated by the server
# until it gets the ACK: Completed / Accepted) is answered with the ACK; a 2xx with the ACK of a 2xx, any other final response with the ACK of a non-2xx. Every other response (a 1xx, a final
# response to another method) needs no reply. A response whose CSeq method is INVITE has no parse without the ACK (<resp_late_other> excludes it by its CSeq header). Responses that the server repeats
# before the ACK is planned are absorbed by the same group (one ACK answers them).
<unsolicited_response> ::= <Server:resp_late_other> | <unsolicited_final_inv>
<unsolicited_final_inv> ::= <Server:resp_2xx_inv> <final_inv_noise>* <Client:req_ack_2xx> \
                          | <invite_failure_response_inv> <final_inv_noise>* <Client:req_ack_non2xx>
# while the ACK is planned the server may repeat its response again, or hang up (a BYE of the server is answered with its 200 first, the ACK follows)
<final_inv_noise> ::= <Server:resp_late> | <unsolicited_bye>
<invite_failure_response_inv> ::= <Server:resp_3xx_inv> | <Server:resp_4xx_inv> | <Server:resp_401_inv> | <Server:resp_407_inv> | <Server:resp_5xx_inv> | <Server:resp_6xx_inv>
<resp_late_other> ::= <resp_100> | <resp_18x> | <resp_2xx_ninv> | <resp_3xx_ninv> | <resp_4xx_ninv> | <resp_401_ninv> | <resp_407_ninv> | <resp_5xx_ninv> | <resp_6xx_ninv>
# a BYE of the server ends the dialog (RFC 3261 15.1.2): the reply is a 200 and the session goes on without a dialog; a BYE that
# crosses a request of the client inside an exchange is answered the same way
# The ACK of the INVITE's 2xx is already sent in the states that take <unsolicited_bye>: a 2xx the server repeats while the 200 is planned (FreeSWITCH hangs up before the ACK, then repeats
# its 200: verify run 3) is acknowledged again, inside <bye_noise_final_inv>.
<unsolicited_bye> ::= <Server:request_bye_in> <bye_noise>* <Client:resp_ok_sent>
# The states that still wait for the first ACK of the 2xx (<ack_wait_before>, <ack_wait_after>, <hang_ack_before>, <hang_ack_after>, <hang_bye_before>, <hang_bye_after>) take the repeated 2xx
# plainly: the ACK follows in the state itself.
<bye_noise_ackwait> ::= <Server:resp_late_other> | <Server:request_bye_in> | <Server:resp_2xx_inv>
<unsolicited_bye_ackwait> ::= <Server:request_bye_in> <bye_noise_ackwait>* <Client:resp_ok_sent>
<unsolicited_in_dialog> ::= <unsolicited_request> | <unsolicited_bye>
<resp_late> ::= <resp_100> | <resp_18x> | <resp_2xx> | <resp_3xx> | <resp_4xx> | <resp_401> | <resp_407> | <resp_5xx> | <resp_6xx>

# non-INVITE transactions: at most a 100 (RFC 4320 4.1), then one final response
# Trying and Proceeding (RFC 3261 17.1.2.2): until the final response arrives the client retransmits the request (Timer E) byte for byte
<non_invite_reply> ::= <ni_wait>* <Server:resp_final>
# only a 100 is waited for: a Client retransmission planned here is sent at once (before the answer is parsed) and its duplicate answer arrives after the final response of the exchange
<ni_wait> ::= <Server:resp_100> | <final_inv_ack>
# The reply to a non-INVITE request is a response whose CSeq method is not INVITE (<resp_*_ninv>); a final response to the client's INVITE that arrives meanwhile is taken only together with its
# ACK (<ni_wait>, F1, F29, F30; RFC 3261 13.2.2.4, 17.1.1.2, RFC 6026 7.2).
<resp_final> ::= <resp_2xx_ninv> | <resp_3xx_ninv> | <resp_4xx_ninv> | <resp_401_ninv> | <resp_407_ninv> | <resp_5xx_ninv> | <resp_6xx_ninv>
# Retransmissions (RFC 3261 17.1.1.2, 17.1.2.2): <req_retransmit> repeats the last request of the client byte for byte, <req_retransmit_invite> repeats
# the INVITE (a `where` equality). They are sent once the server transaction is in Completed / Confirmed (after the final response, or after the ACK),
# where the server passes its final response again or absorbs the ACK (RFC 3261 17.2.1, 17.2.2); the server's answer is an unsolicited response.
# F5, F37, F38, F40, F41 (RFC 3261 17.1.2.2, 17.2.2): the client retransmits the request while no final response has arrived (Timer E): in Trying (before any response) and in
# Proceeding (after a 100), byte for byte (<req_retransmit>, a `where` equality). A server in Trying discards the retransmission, a server in Proceeding passes its last
# provisional response again, so the replies after it are the 100s and the final response; a second copy of the final response (to the retransmission) is accepted.
# The alternatives of the reply start with different symbols (the request, a 100 or a final response), so the answer that arrives first selects the path.
<exch_options> ::= <TimerControl:quiet_start> <Client:req_options> <options_reply>
<options_reply> ::= <Client:req_retransmit> <options_reply_repeated> | <ni_wait> <options_proceeding> | <options_final>
<options_proceeding> ::= <Client:req_retransmit> <options_reply_repeated> | <ni_wait> <options_proceeding> | <options_final>
<options_final> ::= <Server:resp_final> <quiet_late>* <quiet_stop> <quiet_late>* | <TimerEvent:quiet_expired>
<options_reply_repeated> ::= <ni_wait>* <Server:resp_final> <Server:resp_late_other>? <quiet_late>* <quiet_stop> <quiet_late>* | <TimerEvent:quiet_expired>
# a non-INVITE server transaction in Completed passes the same final response again when the request is retransmitted (RFC 3261 17.2.2); the
# response to the retransmission is the unsolicited response of <state_idle>
<state_replied> ::= <Client:req_retransmit> <state_idle> | <exch_options_callid_reused> <state_idle> | <exch_options_branch_reused> <state_idle> | <state_idle>
<exch_message> ::= <TimerControl:quiet_start> (<Client:req_message> | <Client:req_message_multipart> | <Client:req_message_mixed> | <Client:req_message_binary>) <quiet_reply>
# A binding added by a REGISTER (10.2.1) is refreshed (10.2.4) or removed (10.2.2) by a REGISTER with the same Contact, Call-ID and From; the CSeq rises
# (10.2) and a lower CSeq under the same Call-ID gets a 500 from the registrar (10.3). The expiry is stated in the Contact parameter, in the Expires
# header field or not at all (10.2.1.1); several Contact values may carry a q preference (10.2.1.2).
<h_contact_client_plain> ::= <hn_contact> <hcolon> <addr_contact_reg> <crlf>
<h_contact_client_q> ::= <hn_contact> <hcolon> <addr_contact_reg> <semi> 'q=0.' r'[0-9]' <crlf>
<req_register_add_expires_header> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_plain> <h_expires_sent> <h_content_length_0> <crlf>
<req_register_add_default> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_plain> <h_content_length_0> <crlf>
<req_register_add_multi> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_q> <h_contact_client_q> <h_content_length_0> <crlf>
# F56 (RFC 3327 5.1: the UA may include Path), F71 (RFC 3261 8.2.2.3, 20.32: Require with an option tag): REGISTER requests that use the option, separate from the negotiation
# in <h_supported_sent>. The registrar answers 2xx (it may repeat Path), or 420 (Bad Extension) with Unsupported when it does not know the tag; both are accepted.
<path_value_sent> ::= '<' 'sip:' <domain_host> ':' <sip_port_sent> ';lr' '>'
<h_path_sent> ::= 'Path' <hcolon> <path_value_sent> (<comma> <path_value_sent>)* <crlf>
# C232 (RFC 3327 4): a Path value without the lr parameter
<h_path_no_lr> ::= 'Path' <hcolon> '<' 'sip:' <domain_host> ':' <sip_port_sent> '>' <crlf>
<h_require_std> ::= 'Require' <hcolon> <option_tag_std> (<comma> <option_tag_std>)* <crlf>
<req_register_path> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_path_sent> <h_content_length_0> <crlf>
<req_register_path_no_lr> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_path_no_lr> <h_content_length_0> <crlf>
<req_register_require_std> ::= <req_register_head> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_require_std> <h_content_length_0> <crlf>
<exch_register_bind> ::= <TimerControl:quiet_start> <Client:req_register_add> <quiet_reply> \
                       | <TimerControl:quiet_start> <Client:req_register_path> <quiet_reply> \
                       | <TimerControl:quiet_start> <Client:req_register_path_no_lr> <quiet_reply> \
                       | <TimerControl:quiet_start> <Client:req_register_require_std> <quiet_reply> \
                       | <TimerControl:quiet_start> <Client:req_register_add_expires_header> <quiet_reply> \
                       | <TimerControl:quiet_start> <Client:req_register_add_default> <quiet_reply> \
                       | <TimerControl:quiet_start> <Client:req_register_add_multi> <quiet_reply>
<h_contact_bound> ::= <h_contact_any>+
<h_contact_any> ::= <hn_contact> <hcolon> <name_addr_contact_reg> (<semi> <generic_param>)* <crlf>
<req_register_refresh> ::= <req_register_head> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_bound> <h_content_length_0> <crlf>
<req_register_unbind> ::= <req_register_head> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_bound> <h_content_length_0> <crlf>
<req_register_cseq_low> ::= <req_register_head> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_same> <h_contact_bound> <h_content_length_0> <crlf>
where forall <r> in <req_register_refresh>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_refresh>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_refresh>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_refresh>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_refresh>: <r>.<h_contact_bound> == contact_lines_expires(last_sent(<r>, "REGISTER"), "1800")
where forall <r> in <req_register_unbind>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_unbind>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_unbind>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_unbind>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_unbind>: <r>.<h_contact_bound> == contact_lines_expires(last_sent(<r>, "REGISTER"), "0")
where forall <r> in <req_register_cseq_low>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_cseq_low>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_cseq_low>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_cseq_low>: <r>.<h_cseq_register_same>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")))
where forall <r> in <req_register_cseq_low>: <r>.<h_contact_bound> == contact_lines_expires(last_sent(<r>, "REGISTER"), "1800")
<exch_register_refresh> ::= <TimerControl:quiet_start> <Client:req_register_refresh> <quiet_reply>
<exch_register_unbind> ::= <TimerControl:quiet_start> <Client:req_register_unbind> <quiet_reply>
# F54 (RFC 3261 10.2.1.1, 10.2.2): expiry 0 stated by an Expires field that applies to the Contact values without an expires parameter
<req_register_unbind_expires_header> ::= <req_register_head> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_bound> <h_expires_zero> <h_content_length_0> <crlf>
where forall <r> in <req_register_unbind_expires_header>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_unbind_expires_header>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_unbind_expires_header>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_unbind_expires_header>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_unbind_expires_header>: <r>.<h_contact_bound> == contact_lines_plain(last_sent(<r>, "REGISTER"))
<exch_register_unbind_expires_header> ::= <TimerControl:quiet_start> <Client:req_register_unbind_expires_header> <quiet_reply>
# C71 (RFC 3261 10.2, 10.3): a REGISTER whose CSeq does not rise under the same Call-ID (the registrar answers 500 or ignores it)
<exch_register_cseq_low> ::= <TimerControl:quiet_start> <Client:req_register_cseq_low> <quiet_reply>
<state_registered> ::= <exch_register_refresh> <state_registered> \
                     | <exch_register_unbind> <state_idle> \
                     | <exch_register_unbind_expires_header> <state_idle> \
                     | <exch_register_cseq_low> <state_idle> \
                     | <exch_register_cseq_gap> <state_idle> \
                     | <state_idle>
<exch_register> ::= <TimerControl:quiet_start> <Client:req_register_fetch> <quiet_reply> \
                  | <TimerControl:quiet_start> <Client:req_register_remove_all> <quiet_reply> \
                  | <TimerControl:quiet_start> <Client:req_register_remove> <quiet_reply>
<exch_bye> ::= <Client:req_bye> <unsolicited_in_dialog>* <non_invite_reply>

# INVITE client transaction: final responses are retransmitted by the server until the ACK arrives.
# A timer (started before the request it guards) bounds how long the client waits for a final response (RFC 3261 9.1, 13.2.2).
# Calling (RFC 3261 17.1.1.2): until a response arrives the client retransmits the INVITE (Timer A) byte for byte; the server passes its last response again
<invite_request> ::= (<Client:req_invite> | <Client:req_invite_offerless>) <Client:req_retransmit_invite>?
<exch_invite_unanswered> ::= <TimerControl:ring_start> <invite_request> <TimerEvent:ring_expired>
<exch_invite_provisional_100> ::= <TimerControl:ring_start> <invite_request> <Server:resp_100>
<exch_invite_provisional_18x> ::= <TimerControl:ring_start> <invite_request> <Server:resp_18x>
<exch_invite_2xx> ::= <TimerControl:ring_start> <invite_request> <Server:resp_2xx> <ack_wait_before>
<exch_invite_failure> ::= <TimerControl:ring_start> <invite_request> <invite_failure_response_no3xx> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<invite_failure_response> ::= <Server:resp_3xx> | <Server:resp_4xx> | <Server:resp_401> | <Server:resp_407> | <Server:resp_5xx> | <Server:resp_6xx>
# INVITE client / server transaction states Calling, Proceeding, Completed, Confirmed, Accepted with a retransmitted request or ACK (RFC 3261 17, RFC 6026)
<state_calling> ::= <Server:resp_100> <state_proceeding> \
                  | <Server:resp_18x> <state_early> \
                  | <exch_proceeding_2xx> <state_dialog_fresh> \
                  | <exch_proceeding_failure> <state_acked_non2xx> \
                  | <exch_proceeding_redirect> <state_redirected> \
                  | <exch_proceeding_challenge_401> <state_invite_challenged_401> \
                  | <exch_proceeding_challenge_407> <state_invite_challenged_407> \
                  | <TimerEvent:ring_expired> <state_idle>
# in Confirmed the server absorbs a repeated ACK (RFC 3261 17.2.1)
# the final response of the INVITE is repeated by the server until the ACK reaches it: every repetition that arrives after the client's ACK is acknowledged again (RFC 3261
# 17.1.1.2, Completed: the ACK is retransmitted byte for byte); the server absorbs a repeated ACK (17.2.1, Confirmed)
<state_acked_non2xx> ::= <unsolicited_response> <state_acked_non2xx> \
                       | <ack_non2xx_bad> <state_acked_non2xx> \
                       | <Client:req_retransmit> <state_idle> \
                       | <Client:req_retransmit_invite> <state_idle> \
                       | <unsolicited_request> <state_idle> \
                       | <unsolicited_bye> <state_idle> \
                       | <idle_transition> \
                       | <session_end>
# a 2xx that is repeated after the ACK is acknowledged again (RFC 3261 13.2.2.4: an ACK for every 2xx; 17.1.1.2 and RFC 6026 7.2, the Accepted state)
<state_dialog_fresh> ::= <ack_2xx_bad> <state_dialog_fresh> | <state_dialog>
<invite_failure_response_no3xx> ::= <Server:resp_4xx> | <Server:resp_401> | <Server:resp_407> | <Server:resp_5xx> | <Server:resp_6xx>
<invite_failure_response_nochallenge> ::= <Server:resp_3xx> | <Server:resp_4xx> | <Server:resp_5xx> | <Server:resp_6xx>
<invite_failure_response_plain> ::= <Server:resp_4xx> | <Server:resp_5xx> | <Server:resp_6xx>
# a 3xx: the client follows its Contact with a new INVITE (RFC 3261 8.1.3.4)
# an INVITE to a target that hangs up by itself: the 2xx is acknowledged and the BYE of the server follows (answered with a 200, RFC 3261 15.1.2)
<exch_invite_hangup> ::= <TimerControl:ring_start> <Client:req_invite_hangup> <state_hangup_calling>
<state_hangup_calling> ::= <Server:resp_100> <state_hangup_calling> \
                         | <Server:resp_18x> <state_hangup_calling> \
                         | <hang_after_2xx> \
                         | <exch_hangup_failure> <state_acked_non2xx> \
                         | <TimerEvent:ring_expired> <state_idle>
# the hang-up INVITE of the configured user: a 401 / 407 is answered with the credentials to the same hang-up URI (RFC 3261 22.2), then the 2xx, the ACK and the server's BYE follow as above
<exch_invite_hangup_auth> ::= <TimerControl:ring_start> <Client:req_invite_hangup_auth> <state_hangup_calling_auth>
<state_hangup_calling_auth> ::= <Server:resp_100> <state_hangup_calling_auth> \
                              | <Server:resp_18x> <state_hangup_calling_auth> \
                              | <hang_after_2xx> \
                              | <exch_proceeding_failure> <state_acked_non2xx> \
                              | <exch_proceeding_redirect> <state_redirected> \
                              | <exch_proceeding_challenge_401> <state_hangup_challenged_401> \
                              | <exch_proceeding_challenge_407> <state_hangup_challenged_407> \
                              | <TimerEvent:ring_expired> <state_idle>
<state_hangup_challenged_401> ::= <unsolicited> <state_hangup_challenged_401> \
                                | <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred> <state_hangup_calling> \
                                | <session_end>
<state_hangup_challenged_407> ::= <unsolicited> <state_hangup_challenged_407> \
                                | <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred> <state_hangup_calling> \
                                | <session_end>
<exch_hangup_failure> ::= <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
# the wait for the BYE starts right after the ACK (the server hangs up about 2 s after it answered, so the ACK is out before the BYE). It is not placed before the ACK:
# two TimerControl messages in a row after a received retransmission (<hang_start>, <ring_stop>) left Fandango without sending the second one for the rest of
# the session in 4 of 7 sessions of the Asterisk callee 202 (the retransmitted 200 then arrived as `unexpected party`).
# a BYE of the server that arrives before the ACK (FreeSWITCH hangs up 2.5 s after it answered, the ACK of a slow plan can come later) ends the dialog: the ACK is still sent and the session
# goes on in <state_idle> without waiting for another BYE (a <hang_start> then would wait for a BYE that never comes: `Timed out while waiting for message from remote party`)
# F1, F29, F30: what the server repeats of the challenged INVITE before the credentialed INVITE is out (a plain provisional response or response to another method, or a final
# response to the INVITE together with its ACK)
<icred_late> ::= <Server:resp_late_other> | <final_inv_ack>
<final_inv_ack> ::= <Server:resp_2xx_inv> <Client:req_ack_2xx> | <invite_failure_response_inv> <Client:req_ack_non2xx>
<hang_after_2xx> ::= <Server:resp_2xx> <hang_ack_before>
<hang_ack_before> ::= <late_item> <hang_ack_before> | <unsolicited_bye_ackwait> <hang_bye_before> | <ring_stop> <hang_ack_after>
<hang_ack_after> ::= <late_item> <hang_ack_after> | <unsolicited_bye_ackwait> <hang_bye_after> | <Client:req_ack_2xx> <hangup_next>
<hang_bye_before> ::= <late_item> <hang_bye_before> | <unsolicited_bye_ackwait> <hang_bye_before> | <ring_stop> <hang_bye_after>
<hang_bye_after> ::= <late_item> <hang_bye_after> | <unsolicited_bye_ackwait> <hang_bye_after> | <Client:req_ack_2xx> <state_idle>
# the server's BYE (or a retransmitted 2xx) can be on its way before the client has sent <hang_start> (Asterisk hangs up within 10 ms of the ACK when the ACK was late)
<hangup_next> ::= <unsolicited_response> <hangup_next> \
                | <Server:request_bye_in> <bye_noise>* <Client:resp_ok_sent> <state_idle> \
                | <TimerControl:hang_start> <hangup_outcome>
# a retransmitted 2xx can still be on its way when the ACK is out (<resp_late>), so it is accepted while the client waits for the BYE; a BYE that the server repeats while the reply is planned (0.5 s
# after the first one) is accepted after the reply as well (`unexpected party` otherwise: the grammar would wait for the TimerControl)
<hangup_outcome> ::= <unsolicited_response> <hangup_outcome> \
                   | <Server:request_bye_in> <bye_noise>* <Client:resp_ok_sent> <bye_noise>* <TimerControl:hang_cancel> <state_idle> \
                   | <TimerEvent:hang_expired> <state_dialog>
<hang_start> ::= <timer_start>
<hang_cancel> ::= <timer_cancel>
<hang_expired> ::= <timer_expired>
where <hang_start>..<timer_id> == "4"
where <hang_start>..<timer_timeout> == SIP_HANGUP_WAIT
where <hang_cancel>..<timer_id> == "4"
where <hang_expired>..<timer_id> == "4"
<exch_invite_redirect> ::= <TimerControl:ring_start> <invite_request> <exch_redirect_response>
<exch_redirect_response> ::= <Server:resp_3xx> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_proceeding_redirect> ::= <exch_redirect_response>
<state_redirected> ::= <unsolicited> <state_redirected> \
    | <exch_followed_dropped> <state_calling> \
    | <exch_followed_unanswered> <state_idle> \
    | <exch_followed_provisional_100> <state_proceeding> \
    | <exch_followed_provisional_18x> <state_early> \
    | <exch_followed_2xx> <state_dialog_fresh> \
    | <exch_followed_failure> <state_acked_non2xx> \
    | <exch_followed_redirect> <state_redirected> \
    | <session_end>
# C182, C184 (RFC 3261 19.1.5): the request formed from the Contact URI of a 3xx drops its parameters (transport, maddr, ttl, user and unknown parameters; without parameters the
# request equals the valid one). The server issued the 3xx; every reply is accepted (<state_calling>).
<ruri_redirect_dropped> ::= <request_uri>
<req_invite_redirected_dropped> ::= <m_invite> <sp> <ruri_redirect_dropped> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_redirected_dropped>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_redirected_dropped>: <r>.<ruri_redirect_dropped> == redirect_target_dropped(last_redirect(<r>), request_target(last_sent(<r>, "INVITE")))
where forall <r> in <req_invite_redirected_dropped>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_redirect_dropped>), "")
where forall <r> in <req_invite_redirected_dropped>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_redirected_dropped>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_redirected_dropped>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_redirected_dropped>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
<exch_followed_dropped> ::= <TimerControl:ring_start> <Client:req_invite_redirected_dropped>
<exch_followed_unanswered> ::= <TimerControl:ring_start> <Client:req_invite_redirected> <TimerEvent:ring_expired>
<exch_followed_provisional_100> ::= <TimerControl:ring_start> <Client:req_invite_redirected> <Server:resp_100>
<exch_followed_provisional_18x> ::= <TimerControl:ring_start> <Client:req_invite_redirected> <Server:resp_18x>
<exch_followed_2xx> ::= <TimerControl:ring_start> <Client:req_invite_redirected> <Server:resp_2xx> <ack_wait_before>
<exch_followed_failure> ::= <TimerControl:ring_start> <Client:req_invite_redirected> <invite_failure_response_no3xx> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_followed_redirect> ::= <TimerControl:ring_start> <Client:req_invite_redirected> <exch_redirect_response>
<exch_proceeding_2xx> ::= <Server:resp_2xx> <ack_wait_before> 
# a server that hangs up at once after the 2xx (FreeSWITCH after a failed media negotiation: 200, then BYE) sends its BYE before the ACK is out: the dialog is
# confirmed by the 2xx (RFC 3261 12.1), so the BYE is answered with a 200 (RFC 3261 15.1.2) and the ACK still follows
<ack_wait_before> ::= <late_item> <ack_wait_before> | <unsolicited_bye_ackwait> <ack_wait_before> | <ring_stop> <ack_wait_after>
<ack_wait_after> ::= <late_item> <ack_wait_after> | <unsolicited_bye_ackwait> <ack_wait_after> | <Client:req_ack_2xx>
<exch_proceeding_failure> ::= <invite_failure_response_plain> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
# a 100 (or 18x) and then a 401 / 407: the usual shape of an INVITE challenge (the credentials follow from the challenge, RFC 3261 22.2)
<exch_proceeding_challenge_401> ::= <Server:resp_401> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_proceeding_challenge_407> ::= <Server:resp_407> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
# CANCEL (RFC 3261 9.1, 9.2): the UAS answers the CANCEL with a 200, or with a 481 when no INVITE transaction matches; the INVITE gets a 487 (or another final
# response that crossed the CANCEL); provisional responses of the INVITE may still arrive in between (RFC 3261 17.1.1, RFC 4320 4.1)
<cancel_prov> ::= <Server:resp_100> | <Server:resp_18x>
# the client decides to cancel (<ring_stop>) and plans the CANCEL, which takes up to a second: the final response of the INVITE (or a provisional one) can arrive in the meantime
<exch_cancel_start> ::= <ring_stop> <cancel_prov>* (<Client:req_cancel> | <Client:req_cancel_no_route>)
<exch_cancel_crossed_2xx> ::= <ring_stop> <Server:resp_2xx> <ack_wait_after>
<exch_cancel_crossed_failure> ::= <ring_stop> <invite_failure_response_no3xx> <Server:resp_late>* <Client:req_ack_non2xx>
<state_cancelling> ::= <cancel_prov> <state_cancelling> \
                     | <cancel_outcome> <state_idle> \
                     | <cancel_race_2xx> <state_dialog_fresh> \
                     | <cancel_error_2xx> <state_dialog_fresh> \
                     | <Server:resp_2xx_inv> <Client:req_ack_2xx> <state_dialog_fresh> \
                     | <Server:resp_2xx_ninv> <session_end> \
                     | <invite_failure_response_ninv> <session_end>
# The two final responses after a CANCEL are told apart by the method of their CSeq (<resp_*_inv>: the INVITE's, <resp_*_ninv>: the CANCEL's), so that a 2xx and a failure have one reading each.
# C155, F4, F11 (RFC 3261 9.1, 9.2, 16.10): the CANCEL is answered with a 200 or, when it matches no transaction (the INVITE was answered with a 2xx before) or for another reason of the general
# processing of 8.2, with an error (481 SHOULD); the 200 is mandatory only for a stateful proxy with a matching response context (16.10), which nothing in the session shows, so every
# reply is accepted for the CANCEL, before or after the final response of the INVITE. The INVITE's own final response selects the ACK and the state that follows.
# a proxy forwards the CANCEL and answers the INVITE with 487 only when the downstream element answers it (RFC 3261 16.10); a registered contact that does not answer leaves the INVITE open (up to Timer C), so the 200 to the CANCEL can be the last message
<cancel_outcome> ::= <Server:resp_2xx_ninv> <cancel_prov>* <invite_failure_response_inv> <Server:resp_late>* <Client:req_ack_non2xx> \
                   | <invite_failure_response_inv> <Server:resp_2xx_ninv> <Server:resp_late>* <Client:req_ack_non2xx> \
                   | <invite_failure_response_ninv> <invite_failure_response_inv> <Server:resp_late>* <Client:req_ack_non2xx> \
                   | <invite_failure_response_inv> <invite_failure_response_ninv> <Server:resp_late>* <Client:req_ack_non2xx>
# the final response of the INVITE crossed the CANCEL: the dialog exists and is confirmed (RFC 3261 9.1); the CANCEL gets a 200 or an error (481 for no matching transaction, 9.2), in either order
<cancel_race_2xx> ::= <Server:resp_2xx_inv> <Server:resp_2xx_ninv> <Server:resp_late>* <Client:req_ack_2xx> \
                    | <Server:resp_2xx_ninv> <Server:resp_2xx_inv> <Server:resp_late>* <Client:req_ack_2xx>
<cancel_error_2xx> ::= <invite_failure_response_ninv> <Server:resp_2xx_inv> <Server:resp_late>* <Client:req_ack_2xx> \
                     | <Server:resp_2xx_inv> <invite_failure_response_ninv> <Server:resp_late>* <Client:req_ack_2xx>
<invite_failure_response_ninv> ::= <Server:resp_3xx_ninv> | <Server:resp_4xx_ninv> | <Server:resp_401_ninv> | <Server:resp_407_ninv> | <Server:resp_5xx_ninv> | <Server:resp_6xx_ninv>
<ring_start> ::= <timer_start>
<ring_cancel> ::= <timer_cancel>
# a timer that expired just as the final response arrived is dropped by cancelling it
<ring_stop> ::= <TimerControl:ring_cancel>
<late_item> ::= <Server:resp_late> | <TimerEvent:ring_expired>
<ring_expired> ::= <timer_expired>
where <ring_start>..<timer_id> == "1"
where <ring_start>..<timer_timeout> == SIP_RING_WAIT
where <ring_cancel>..<timer_id> == "1"
where <ring_expired>..<timer_id> == "1"

# Non-INVITE requests that the server may leave unanswered (RFC 3261 17.1.2.2 Timer F; RFC 3428 7: a MESSAGE is answered only "SHOULD
# immediately"; no reaction is mandatory for a request that breaks a requirement of the sender): a timer, started before the
# request, bounds the wait. Its expiry is the transition to the idle/dialog state; a reply that arrives first cancels it.
<quiet_start> ::= <timer_start>
<quiet_cancel> ::= <timer_cancel>
<quiet_expired> ::= <timer_expired>
where <quiet_start>..<timer_id> == "2"
where <quiet_start>..<timer_timeout> == SIP_NON_INVITE_WAIT
where <quiet_cancel>..<timer_id> == "2"
where <quiet_expired>..<timer_id> == "2"
<quiet_stop> ::= <TimerControl:quiet_cancel>
# a response that arrives after the quiet timer is stopped is tolerated by <unsolicited> in <state_idle>; before it only the timer can fire (a loop of <Server:resp_late>
# here would be ambiguous with <unsolicited>)
<quiet_late> ::= <TimerEvent:quiet_expired>
<quiet_reply> ::= <ni_wait>* (<Server:resp_final> <final_twice>? <quiet_late>* <quiet_stop> <quiet_late>* | <TimerEvent:quiet_expired>)  # [PFB-SIP-T1] see README.md
<final_twice> ::= <Server:resp_late_other>  # [PFB-SIP-T1] see README.md
where forall <f> in <final_twice>: tolerated("final_reply_twice") and final_repeated(<f>)  # [PFB-SIP-T1] see README.md

# reply of the client to a request of the server (RFC 3261 8.2.6.2): 200 with the request's Via, From, To, Call-ID and CSeq
# TODO: rfc3261.txt 8.2.6.2 at <resp_ok_sent>: the building rule "one shared rule per field" is broken here on purpose. The 200 to a request of the server is one
#       <ok_text> set by a single equality to the text that ok_response_text() builds (Via values, From, To with tag, Call-ID, CSeq of the request, Content-Length: 0).
#       The form built from the field rules (<h_via>+ <h_from> <h_to> <h_call_id> <h_cseq> with five equalities) made Fandango stall for more than 10 s while it
#       solved them for the BYE of Asterisk's hang-up callee 202 (measured: three of seven BYE sessions got no reply, the server's BYE retransmissions and the
#       hang-up timer arrived as `unexpected party`), against 0.2 s with the single equality.
<resp_ok_sent> ::= <ok_text>
<ok_text> ::= r'[\x20-\x7e\r\n\t]+'

# --- values that requests repeat from earlier messages (RFC 3261 12.2.1.1, 13.2.2.4, 17.1.1.3, 9.1, 15.1.1)
# ACK for 2xx: request-URI = remote target (Contact of the 2xx), From/Call-ID of the INVITE, To of the 2xx, CSeq number of the INVITE
where forall <r> in <req_ack_2xx>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_ack_2xx>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_ack_2xx>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_2xx>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_ack_2xx>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_2xx>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# ACK for a 2xx carries the credentials of the INVITE (RFC 3261 13.2.2.4)
where forall <r> in <req_ack_2xx>: <r>.<ack_credentials> == credential_lines(last_invite(<r>))
where forall <r> in <req_ack_2xx>: <r>.<ack_entity> == ack_entity_text(last_invite(<r>), last_response(<r>, True, True, "INVITE"))
# ACK for a non-2xx final response: request-URI, branch, From, Call-ID, CSeq number of the INVITE; To of the response
where forall <r> in <req_ack_non2xx>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_ack_non2xx>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, False, "INVITE"), "to", "t")
where forall <r> in <req_ack_non2xx>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_non2xx>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# CANCEL: request-URI, branch, Call-ID, To, From and CSeq number of the INVITE
where forall <r> in <req_cancel>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_cancel>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_cancel>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_cancel>: <r>.<h_to_dialog> == header_line(last_invite(<r>), "to", "t")
where forall <r> in <req_cancel>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_cancel>: <r>.<h_cseq_cancel>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# BYE in the dialog: remote target, From/Call-ID of the INVITE, To of the 2xx, CSeq number above the INVITE's
where forall <r> in <req_bye>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_bye>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_bye>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_bye>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_bye>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_bye>: <r>.<h_cseq_bye>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
# reply to a server-initiated request
where forall <r> in <resp_ok_sent>: <r>.<ok_text> == ok_response_text(last_request_in(<r>))
# reply to an INVITE of the server (C120, RFC 3261 14.2): one text, 491 or 200, built by invite_in_response_text()
<resp_invite_in_sent> ::= <invite_in_text>
<invite_in_text> ::= r'[\x20-\x7e\r\n\t]+'
where forall <r> in <resp_invite_in_sent>: <r>.<invite_in_text> == invite_in_response_text(last_request_in(<r>), <r>)

# ===================================================================================================
# CREDENTIAL FLOWS (RFC 3261 22; valid credentials, and wrong ones as requests of their own)
# ===================================================================================================

# ---- Digest credentials sent after a 401/407 challenge (RFC 3261 22.2-22.4, RFC 7616 3.4)
<cred_realm> ::= r'[^\x22\\\r\n]+'
<cred_nonce> ::= r'[^\x22\\\r\n]+'
<cred_uri> ::= <request_uri>
<cred_response> ::= r'[0-9a-f]{32,128}'
<cred_cnonce> ::= r'[0-9a-f]{16}'
<d_username_sent> ::= 'username=' '"' <auth_user> '"'
<d_username_wrong> ::= 'username=' '"' <wrong_user> '"'
<d_realm_sent> ::= 'realm=' '"' <cred_realm> '"'
<d_nonce_sent> ::= 'nonce=' '"' <cred_nonce> '"'
<d_uri_sent> ::= 'uri=' '"' <cred_uri> '"'
<d_response_sent> ::= 'response=' '"' <cred_response> '"'
<d_cnonce_sent> ::= 'cnonce=' '"' <cred_cnonce> '"'
# qop, cnonce and nc are sent exactly when the challenge offered qop (RFC 3261 22.4, RFC 7616 3.4)
<digest_qop_part> ::= ', ' <d_cnonce_sent> ', qop=' ('auth-int' | 'auth' | <qop_auth_conf>) ', nc=00000001'
<qop_auth_conf> ::= 'auth-conf'      # a qop value no server offers: only the breaking requests <req_*_cred_qop_unoffered> carry it (RFC 7616 3.4)
# userhash=true and the hashed username are sent exactly when the challenge says userhash=true (RFC 7616 3.3, 3.4.4); none of the tested servers sets it
<cred_userhash> ::= ', ' 'userhash' <equal> <stale_true>
<cred_tail> ::= ', algorithm=' <algorithm_value> <digest_qop_part>? <cred_userhash>?
<digest_cred> ::= 'Digest ' <d_username_sent> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', ' <d_uri_sent> ', ' <d_response_sent> <cred_tail>
<digest_cred_wrong_user> ::= 'Digest ' <d_username_wrong> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', ' <d_uri_sent> ', ' <d_response_sent> <cred_tail>
<h_authorization_sent> ::= 'Authorization' <hcolon> <digest_cred> <crlf>
<h_authorization_wrong_user_sent> ::= 'Authorization' <hcolon> <digest_cred_wrong_user> <crlf>
<h_proxy_authorization_sent> ::= 'Proxy-Authorization' <hcolon> <digest_cred> <crlf>
<h_proxy_authorization_wrong_user_sent> ::= 'Proxy-Authorization' <hcolon> <digest_cred_wrong_user> <crlf>
<ruri_cred> ::= <request_uri>
# the INVITE that follows a 3xx response (RFC 3261 8.1.3.4): the Contact of the 3xx is the new Request-URI; new branch and CSeq, same Call-ID, From and To
<ruri_redirect> ::= <request_uri>
<req_invite_redirected> ::= <m_invite> <sp> <ruri_redirect> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_redirected>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_redirect>), "")
where forall <r> in <req_invite_redirected>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_redirected>: <r>.<ruri_redirect> == redirect_target(last_redirect(<r>), request_target(last_sent(<r>, "INVITE")))
where forall <r> in <req_invite_redirected>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_redirected>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_redirected>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_redirected>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
# a retransmission repeats the request byte for byte (RFC 3261 17.1.1.2, 17.1.2.2)
<req_retransmit_invite> ::= <retransmit_text>
where forall <r> in <req_retransmit_invite>: <r>.<retransmit_text> == last_sent(<r>, "INVITE")
<req_retransmit> ::= <retransmit_text>
<retransmit_text> ::= r'[\x20-\x7e\r\n\t]+'
where forall <r> in <req_retransmit>: <r>.<retransmit_text> == last_client_request(<r>)
<h_from_cred> ::= <h_from>
<h_to_cred> ::= <h_to>
<h_call_id_cred> ::= <h_call_id>

<req_register_401_cred> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_sent> <h_content_length_0> <crlf>
<req_register_401_cred_wrong_password> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_sent> <h_content_length_0> <crlf>
<req_register_401_cred_wrong_user> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_wrong_user_sent> <h_content_length_0> <crlf>
<req_invite_401_cred> ::= <m_invite> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <route_copy> <h_authorization_sent> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_401_cred>: <r>.<route_copy> == route_lines(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_401_cred>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_cred>), str(<r>.<route_copy>))  # C29: SIPS Contact for a SIPS Request-URI or top Route
<req_invite_401_cred_wrong_password> ::= <m_invite> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <route_copy> <h_authorization_sent> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<route_copy> == route_lines(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_401_cred_wrong_password>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_cred>), str(<r>.<route_copy>))  # C29: SIPS Contact for a SIPS Request-URI or top Route
<req_invite_401_cred_wrong_user> ::= <m_invite> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <route_copy> <h_authorization_wrong_user_sent> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<route_copy> == route_lines(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_401_cred_wrong_user>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_cred>), str(<r>.<route_copy>))  # C29: SIPS Contact for a SIPS Request-URI or top Route
<req_register_407_cred> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
<req_register_407_cred_wrong_password> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
<req_register_407_cred_wrong_user> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_wrong_user_sent> <h_content_length_0> <crlf>
<req_invite_407_cred> ::= <m_invite> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <route_copy> <h_proxy_authorization_sent> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_407_cred>: <r>.<route_copy> == route_lines(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_407_cred>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_cred>), str(<r>.<route_copy>))  # C29: SIPS Contact for a SIPS Request-URI or top Route
<req_invite_407_cred_wrong_password> ::= <m_invite> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <route_copy> <h_proxy_authorization_sent> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<route_copy> == route_lines(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_407_cred_wrong_password>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_cred>), str(<r>.<route_copy>))  # C29: SIPS Contact for a SIPS Request-URI or top Route
<req_invite_407_cred_wrong_user> ::= <m_invite> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_invite_next> <h_contact_dialog> <route_copy> <h_proxy_authorization_wrong_user_sent> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<route_copy> == route_lines(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_407_cred_wrong_user>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_cred>), str(<r>.<route_copy>))  # C29: SIPS Contact for a SIPS Request-URI or top Route
where forall <r> in <req_register_401_cred>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_401_cred>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
where forall <r> in <req_register_401_cred_wrong_password>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_wrong_password>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_wrong_password>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_wrong_password>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_wrong_password>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_wrong_password>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_wrong_password>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_wrong_password>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_wrong_password>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_401_cred_wrong_password>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_wrong_user>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_wrong_user>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_wrong_user>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_wrong_user>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_wrong_user>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_wrong_user>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_wrong_user>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_wrong_user>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_wrong_user>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_invite_401_cred>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_401_cred>: <r>.<ruri_cred> == request_target(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_401_cred>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_401_cred>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_401_cred>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_401_cred>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
where forall <r> in <req_invite_401_cred>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_invite_401_cred>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_invite_401_cred>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_invite_401_cred>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_invite_401_cred>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_invite_401_cred>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "INVITE", last_challenge(<r>))
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<ruri_cred> == request_target(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_401_cred_wrong_password>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
where forall <r> in <req_invite_401_cred_wrong_password>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_invite_401_cred_wrong_password>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_invite_401_cred_wrong_password>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_invite_401_cred_wrong_password>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_invite_401_cred_wrong_password>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<ruri_cred> == request_target(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_401_cred_wrong_user>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
where forall <r> in <req_invite_401_cred_wrong_user>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_invite_401_cred_wrong_user>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_invite_401_cred_wrong_user>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_invite_401_cred_wrong_user>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
where forall <r> in <req_register_407_cred_wrong_password>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_wrong_password>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_wrong_password>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_wrong_password>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_wrong_password>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_wrong_password>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_wrong_password>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_wrong_password>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_wrong_password>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred_wrong_password>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_wrong_user>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_wrong_user>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_wrong_user>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_wrong_user>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_wrong_user>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_wrong_user>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_wrong_user>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_wrong_user>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_wrong_user>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_invite_407_cred>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_407_cred>: <r>.<ruri_cred> == request_target(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_407_cred>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_407_cred>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_407_cred>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_407_cred>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
where forall <r> in <req_invite_407_cred>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_invite_407_cred>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_invite_407_cred>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_invite_407_cred>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_invite_407_cred>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_invite_407_cred>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "INVITE", last_challenge(<r>))
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<ruri_cred> == request_target(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_407_cred_wrong_password>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
where forall <r> in <req_invite_407_cred_wrong_password>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_invite_407_cred_wrong_password>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_invite_407_cred_wrong_password>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_invite_407_cred_wrong_password>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_invite_407_cred_wrong_password>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<ruri_cred> == request_target(last_sent(<r>, "INVITE"))
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<h_from_cred> == header_line(last_sent(<r>, "INVITE"), "from", "f")
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<h_to_cred> == header_line(last_sent(<r>, "INVITE"), "to", "t")
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "INVITE"), "call-id", "i")
where forall <r> in <req_invite_407_cred_wrong_user>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "INVITE")) + 1)
where forall <r> in <req_invite_407_cred_wrong_user>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_invite_407_cred_wrong_user>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_invite_407_cred_wrong_user>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_invite_407_cred_wrong_user>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))

<resp_final_nochallenge> ::= <resp_2xx_ninv> | <resp_3xx_ninv> | <resp_4xx_ninv> | <resp_5xx_ninv> | <resp_6xx_ninv>
# F8 (RFC 4320 4.1): a non-INVITE server transaction may send any number of 100 before its final response; the exchange continues in the state the reply leads to
<exch_register_auth> ::= <Client:req_register_auth_start> <ni_wait>* (<exch_register_auth_final> <state_idle> | <exch_register_challenge_401> <state_register_challenged_401> | <exch_register_challenge_407> <state_register_challenged_407>)
<exch_register_wrong_user> ::= <Client:req_register_wrong_user_start> <ni_wait>* (<exch_register_wrong_user_final> <state_idle> | <exch_register_wrong_user_challenge_401> <state_register_wrong_user_challenged_401> | <exch_register_wrong_user_challenge_407> <state_register_wrong_user_challenged_407>)
<exch_register_auth_final> ::= <Server:resp_final_nochallenge>
<exch_register_wrong_user_final> ::= <Server:resp_final_nochallenge>
# INVITE from the configured user: provisional / 2xx / failure replies, or a 401/407 challenge
<exch_invite_auth_unanswered> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <TimerEvent:ring_expired>
<exch_invite_auth_provisional_100> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <Server:resp_100>
<exch_invite_auth_provisional_18x> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <Server:resp_18x>
<exch_invite_auth_2xx> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <Server:resp_2xx> <late_item>* <ring_stop> <late_item>* <Client:req_ack_2xx>
<exch_invite_auth_failure> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <invite_failure_response_nochallenge> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>

<exch_register_challenge_401> ::= <Server:resp_401_ninv>
<exch_register_wrong_user_challenge_401> ::= <Server:resp_401_ninv>
<state_register_challenged_401> ::= <unsolicited> <state_register_challenged_401> \
    | <exch_register_401_cred_valid> <state_idle> \
    | <exch_register_401_cred_auth_int> <state_idle> \
    | <exch_register_401_cred_wrong_password> <state_register_rejected_401> \
    | <exch_register_401_cred_stale> \
    | <exch_register_cred_break_401> <state_idle> \
    | <session_end>
<exch_register_401_cred_valid> ::= <TimerControl:quiet_start> <Client:req_register_401_cred> <quiet_reply>
<exch_register_401_cred_wrong_password> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_wrong_password> <quiet_reply>
<state_register_wrong_user_challenged_401> ::= <unsolicited> <state_register_wrong_user_challenged_401> \
    | <exch_register_401_cred_wrong_user> <state_idle> \
    | <session_end>
<exch_register_401_cred_wrong_user> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_wrong_user> <quiet_reply>
<exch_invite_challenge_401> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <Server:resp_401> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_icred_401_unanswered> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred> <TimerEvent:ring_expired>
<exch_icred_401_valid_prov_100> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred> <Server:resp_100>
<exch_icred_401_valid_prov_18x> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred> <Server:resp_18x>
<exch_icred_401_valid_2xx> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred> <Server:resp_2xx> <late_item>* <ring_stop> <late_item>* <Client:req_ack_2xx>
<exch_icred_401_valid_fail> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred> <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_icred_401_wrong_password> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred_wrong_password> <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_icred_401_wrong_user> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_401_cred_wrong_user> <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<state_invite_challenged_401> ::= <unsolicited> <state_invite_challenged_401> \
    | <exch_icred_401_unanswered> <state_idle> \
    | <exch_icred_401_valid_prov_100> <state_proceeding> \
    | <exch_icred_401_valid_prov_18x> <state_early> \
    | <exch_icred_401_valid_2xx> <state_dialog_fresh> \
    | <exch_icred_401_valid_fail> <state_acked_non2xx> \
    | <exch_icred_401_wrong_password> <state_acked_non2xx> \
    | <exch_icred_401_wrong_user> <state_acked_non2xx> \
    | <session_end>
<exch_register_challenge_407> ::= <Server:resp_407_ninv>
<exch_register_wrong_user_challenge_407> ::= <Server:resp_407_ninv>
<state_register_challenged_407> ::= <unsolicited> <state_register_challenged_407> \
    | <exch_register_407_cred_valid> <state_idle> \
    | <exch_register_407_cred_auth_int> <state_idle> \
    | <exch_register_407_cred_wrong_password> <state_register_rejected_407> \
    | <exch_register_407_cred_stale> \
    | <exch_register_cred_break_407> <state_idle> \
    | <session_end>
<exch_register_407_cred_valid> ::= <TimerControl:quiet_start> <Client:req_register_407_cred> <quiet_reply>
<exch_register_407_cred_wrong_password> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_wrong_password> <quiet_reply>
<state_register_wrong_user_challenged_407> ::= <unsolicited> <state_register_wrong_user_challenged_407> \
    | <exch_register_407_cred_wrong_user> <state_idle> \
    | <session_end>
<exch_register_407_cred_wrong_user> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_wrong_user> <quiet_reply>
<exch_invite_challenge_407> ::= <TimerControl:ring_start> <Client:req_invite_auth_user> <Server:resp_407> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_icred_407_unanswered> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred> <TimerEvent:ring_expired>
<exch_icred_407_valid_prov_100> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred> <Server:resp_100>
<exch_icred_407_valid_prov_18x> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred> <Server:resp_18x>
<exch_icred_407_valid_2xx> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred> <Server:resp_2xx> <late_item>* <ring_stop> <late_item>* <Client:req_ack_2xx>
<exch_icred_407_valid_fail> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred> <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_icred_407_wrong_password> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred_wrong_password> <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<exch_icred_407_wrong_user> ::= <TimerControl:ring_start> <icred_late>? <Client:req_invite_407_cred_wrong_user> <invite_failure_response> <late_item>* <ring_stop> <late_item>* <Client:req_ack_non2xx>
<state_invite_challenged_407> ::= <unsolicited> <state_invite_challenged_407> \
    | <exch_icred_407_unanswered> <state_idle> \
    | <exch_icred_407_valid_prov_100> <state_proceeding> \
    | <exch_icred_407_valid_prov_18x> <state_early> \
    | <exch_icred_407_valid_2xx> <state_dialog_fresh> \
    | <exch_icred_407_valid_fail> <state_acked_non2xx> \
    | <exch_icred_407_wrong_password> <state_acked_non2xx> \
    | <exch_icred_407_wrong_user> <state_acked_non2xx> \
    | <session_end>

# ===================================================================================================
# REQUESTS IN A CONFIRMED DIALOG (RFC 3261 12.2, 14, RFC 6141) AND BREAKING REQUESTS
# ===================================================================================================
<h_cseq_options_dialog> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_options> <crlf>
<h_cseq_message_dialog> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_message> <crlf>
<req_options_dialog> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
<req_message_dialog> ::= <m_message> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_message_dialog> <h_content_type_text> <h_content_length_sent> <crlf> <im_body>
<req_reinvite_offerless> ::= <m_invite> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_invite_next> <h_contact_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_reinvite_offerless>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_dialog>), str(<r>.<route_dialog>))
<req_reinvite> ::= <m_invite> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_invite_next> <h_contact_dialog> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <r> in <req_reinvite>: <r>..<contact_scheme> == contact_scheme_for(str(<r>.<ruri_dialog>), str(<r>.<route_dialog>))
where forall <r> in <req_message_dialog>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body>)))
where forall <r> in <req_reinvite>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_offer>)))
# in-dialog requests repeat the dialog identifiers; the CSeq number rises by one per request (RFC 3261 12.2.1.1)
where forall <r> in <req_options_dialog>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_message_dialog>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_message_dialog>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_reinvite>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_reinvite>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_message_dialog>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_reinvite>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_message_dialog>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_reinvite>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_message_dialog>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_reinvite>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
where forall <r> in <req_message_dialog>: <r>.<h_cseq_message_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
where forall <r> in <req_reinvite>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
where forall <r> in <req_reinvite_offerless>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_reinvite_offerless>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_reinvite_offerless>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_reinvite_offerless>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_reinvite_offerless>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_reinvite_offerless>: <r>.<h_cseq_invite_next>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)

<exch_options_dialog> ::= <Client:req_options_dialog>
<exch_message_dialog> ::= <TimerControl:quiet_start> <Client:req_message_dialog>
# a BYE of the server that crosses a request of the client ends the dialog (RFC 3261 15.1.2): the exchange then ends in <state_idle> (<dialog_pending>, <reinvite_pending>)
<exch_reinvite> ::= (<Client:req_reinvite> | <Client:req_reinvite_offerless>)
<reinvite_pending> ::= <unsolicited_request> <reinvite_pending> | <reinvite_prov>* <reinvite_final> <state_dialog> | <unsolicited_bye> <reinvite_prov>* <reinvite_final> <state_idle>
# the valid in-dialog OPTIONS has to be answered (a FreeSWITCH reply that comes after the quiet timer would arrive as `unexpected party`; no answer at all is a finding)
<dialog_reply_pending> ::= <unsolicited_request> <dialog_reply_pending> | <non_invite_reply> <state_dialog> | <unsolicited_bye> <non_invite_reply> <state_idle>
<dialog_pending> ::= <unsolicited_request> <dialog_pending> | <quiet_reply> <state_dialog> | <unsolicited_bye> <quiet_reply> <state_idle>
<reinvite_prov> ::= <Server:resp_100> | <Server:resp_18x>
<reinvite_final> ::= <Server:resp_2xx> <Server:resp_late>* <Client:req_ack_2xx> | <invite_failure_response> <Server:resp_late>* <Client:req_ack_non2xx>

# --- requests that break a mandatory requirement of requests (each with the reaction the spec makes mandatory)
# RFC 3261 20.16: the CSeq method equals the request method (breaking: OPTIONS with a REGISTER CSeq)
<req_options_cseq_mismatch> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_content_length_0> <crlf>
# RFC 3261 8.2.2.3, 20.32: a Require tag the UAS does not understand yields 420 with Unsupported (breaking C33: a non-standards-track tag)
<option_tag_unknown> ::= 'x-no-such-ext' r'[a-z0-9]{3}'
<h_require_unknown> ::= 'Require' <hcolon> <option_tag_unknown> <crlf>
<h_proxy_require_unknown> ::= 'Proxy-Require' <hcolon> <option_tag_unknown> <crlf>
# RFC 3261 16.3, 20.29: a proxy answers an unknown Proxy-Require tag with 420 (Unsupported listing the tag); a UAS ignores the field, so every reply (or silence) is accepted
<req_options_proxy_require_unknown> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_proxy_require_unknown> <h_content_length_0> <crlf>
<req_options_require_unknown> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_require_unknown> <h_content_length_0> <crlf>
# RFC 3261 7.1 / 8.2.1: an unknown method (breaking nothing the sender must do; the reaction is 501/405)
<req_unknown_method> ::= 'FUZZ' <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_unknown> <h_content_length_0> <crlf>
<h_cseq_unknown> ::= 'CSeq' <hcolon> <cseq_start> <lws> 'FUZZ' <crlf>
# RFC 3261 8.2.3: a body of a type the UAS does not understand is rejected with 415 (breaking: the body type is not one the UAS accepts)
<h_content_type_unknown> ::= <hn_content_type> <hcolon> 'application/x-no-such-type' <crlf>
<req_invite_unsupported_body> ::= <req_invite_head> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <h_content_type_unknown> <h_content_length_sent> <crlf> <im_body>
where forall <r> in <req_invite_unsupported_body>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body>)))
# RFC 3261 12.2.2, 15: a BYE outside of any dialog gets 481 (breaking C121: BYE is only sent within a dialog)
<h_to_tagged> ::= <hn_to> <hcolon> <name_addr_callee> <semi> <tag_param_sent> <crlf>
<req_bye_no_dialog> ::= <m_bye> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_tagged> <h_call_id_sent> <h_cseq_bye_fresh> <h_content_length_0> <crlf>
<h_cseq_bye_fresh> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_bye> <crlf>
# RFC 3261 9.2: a CANCEL that matches no transaction gets 481
<req_cancel_unknown> ::= <m_cancel> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_cancel_fresh> <h_content_length_0> <crlf>
<h_cseq_cancel_fresh> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_cancel> <crlf>
# RFC 3261 10.2.2, 10.3: Contact * only together with Expires 0; otherwise the registrar answers 400 (after authentication)
<req_register_star_expires> ::= <req_register_head> <h_from_auth> <h_to_auth> <h_call_id_sent> <h_cseq_register> <h_contact_star> <h_expires_sent> <h_content_length_0> <crlf>
# RFC 3261 8.1.1.7: a Via branch without the magic cookie z9hG4bK (an RFC 2543 style request; every reply is allowed)
<h_via_no_cookie> ::= <hn_via> <hcolon> <sent_protocol_udp> <lws> <client_sent_by> <semi> 'branch' '=' <branch_random> <crlf>
<req_options_no_cookie> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_no_cookie> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
# RFC 3261 8.1.1.6, 16.3: Max-Forwards 0 (a proxy answers 483; a UAS may answer OPTIONS)
<h_max_forwards_zero> ::= 'Max-Forwards' <hcolon> '0' <crlf>
<req_options_max_forwards_zero> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_zero> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
# RFC 3261 7.1: a SIP version other than 2.0 (breaking C4)
<req_options_bad_version> ::= <m_options> <sp> <sip_uri_aor> <sp> 'SIP/3.0' <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>

<exch_options_cseq_mismatch> ::= <TimerControl:quiet_start> <Client:req_options_cseq_mismatch> <quiet_reply>
<exch_options_require_unknown> ::= <Client:req_options_require_unknown> <non_invite_reply>
<exch_options_proxy_require_unknown> ::= <TimerControl:quiet_start> <Client:req_options_proxy_require_unknown> <quiet_reply>
<exch_unknown_method> ::= <Client:req_unknown_method> <non_invite_reply>
<exch_invite_unsupported_body> ::= <Client:req_invite_unsupported_body> (<Server:resp_100> | <Server:resp_18x>)* <invite_failure_response> <Server:resp_late>* <Client:req_ack_non2xx>
<exch_bye_no_dialog> ::= <Client:req_bye_no_dialog> <non_invite_reply>
# RFC 3261 8.2.7: a stateless UAS ignores a CANCEL, so the request may stay unanswered (<quiet_reply> accepts the silence)
<exch_cancel_unknown> ::= <TimerControl:quiet_start> <Client:req_cancel_unknown> <quiet_reply>
# C79, C268, C269, C280 (RFC 3261 10.3, RFC 5630 5.2): a REGISTER the registrar must reject with 400 (Contact * with a non-zero expiry or with other Contacts; a SIPS Contact with a
# SIP Request-URI; the SIP and the SIPS version of one Contact). Authentication (401/407), 403 and 404 come before the 400 (10.3 steps 1-5): after a challenge the request is sent
# again with valid credentials (<req_register_copy_401_cred>, <req_register_copy_407_cred>), and then only 400, 403 and 404 are accepted. The request cannot be left unanswered.
<register_break_final> ::= <Server:resp_400_ninv> | <Server:resp_403_ninv> | <Server:resp_404_ninv>
<register_break_outcome> ::= <register_break_final> <state_idle> | <Server:resp_401_ninv> <state_register_copy_challenged_401> | <Server:resp_407_ninv> <state_register_copy_challenged_407>
<exch_register_star_expires> ::= <Client:req_register_star_expires> <ni_wait>* <register_break_outcome>
<exch_register_star_extra_contact> ::= <Client:req_register_star_extra_contact> <ni_wait>* <register_break_outcome>
<exch_register_sips_contact> ::= <Client:req_register_sips_contact> <ni_wait>* <register_sips_outcome>  # [PFB-SIP-T2] see README.md
<exch_register_sip_and_sips_contact> ::= <Client:req_register_sip_and_sips_contact> <ni_wait>* <register_sips_outcome>  # [PFB-SIP-T2] see README.md
<register_sips_outcome> ::= <register_break_outcome> | <sips_contact_accepted> <state_idle>  # [PFB-SIP-T2] see README.md
<sips_contact_accepted> ::= <Server:resp_2xx_ninv>  # [PFB-SIP-T2] see README.md
where forall <a> in <sips_contact_accepted>: tolerated("sips_contact_over_sip")  # [PFB-SIP-T2] see README.md
<state_register_copy_challenged_401> ::= <unsolicited> <state_register_copy_challenged_401> \
    | <exch_register_copy_401_cred> \
    | <session_end>
<state_register_copy_challenged_407> ::= <unsolicited> <state_register_copy_challenged_407> \
    | <exch_register_copy_407_cred> \
    | <session_end>
where forall <r> in <req_register_copy_401_cred>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_copy_401_cred>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_copy_401_cred>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_copy_401_cred>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_copy_401_cred>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_copy_401_cred>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_copy_401_cred>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_copy_401_cred>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_copy_401_cred>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_copy_401_cred>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_copy_401_cred>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
where forall <r> in <req_register_copy_401_cred>: <r>.<reg_copy_rows> == all_header_lines(last_sent(<r>, "REGISTER"), "contact", "m", "expires")
# F78 (RFC 7616 3.4): the credentials answer qop=auth-int when the challenge offers it next to auth (the request is the valid one when only auth is offered)
<req_register_401_cred_auth_int> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_auth_int>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_auth_int>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_auth_int>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_auth_int>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_auth_int>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_auth_int>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_auth_int>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_auth_int>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_auth_int>: <r>..<cred_tail> == credential_tail_auth_int(last_challenge(<r>))
where forall <r> in <req_register_401_cred_auth_int>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_auth_int>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_auth_int> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_auth_int> <quiet_reply>
# F78 (RFC 7616 3.4): the credentials answer qop=auth-int when the challenge offers it next to auth (the request is the valid one when only auth is offered)
<req_register_407_cred_auth_int> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_auth_int>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_auth_int>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_auth_int>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_auth_int>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_auth_int>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_auth_int>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_auth_int>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_auth_int>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_auth_int>: <r>..<cred_tail> == credential_tail_auth_int(last_challenge(<r>))
where forall <r> in <req_register_407_cred_auth_int>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_auth_int>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_auth_int> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_auth_int> <quiet_reply>
<exch_register_copy_401_cred> ::= <Client:req_register_copy_401_cred> <ni_wait>* <register_break_final> <state_idle>
where forall <r> in <req_register_copy_407_cred>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_copy_407_cred>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_copy_407_cred>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_copy_407_cred>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_copy_407_cred>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_copy_407_cred>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_copy_407_cred>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_copy_407_cred>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_copy_407_cred>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_copy_407_cred>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_copy_407_cred>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
where forall <r> in <req_register_copy_407_cred>: <r>.<reg_copy_rows> == all_header_lines(last_sent(<r>, "REGISTER"), "contact", "m", "expires")
<exch_register_copy_407_cred> ::= <Client:req_register_copy_407_cred> <ni_wait>* <register_break_final> <state_idle>
# the request of the credentials: the rejected REGISTER again (Request-URI, From, To, Call-ID, Contact and Expires rows) with the next CSeq and valid credentials
<reg_copy_rows> ::= <reg_copy_row>+
<reg_copy_row> ::= r'(Contact|m|Expires)[ \t]*:[\x20-\x7e]+\r\n'
<req_register_copy_401_cred> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <reg_copy_rows> <h_authorization_sent> <h_content_length_0> <crlf>
<req_register_copy_407_cred> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <reg_copy_rows> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
<exch_options_no_cookie> ::= <Client:req_options_no_cookie> <non_invite_reply>
<exch_options_max_forwards_zero> ::= <Client:req_options_max_forwards_zero> <non_invite_reply>
<exch_options_bad_version> ::= <TimerControl:quiet_start> <Client:req_options_bad_version> <quiet_reply>

# ===================================================================================================
# BREAKING REQUESTS (generated by tools/gen_breakers.py): one request per mandatory requirement on sent requests, each a nonterminal of its
# own with its own exchange; the reaction is every reply or silence (a timer bounds the wait): the spec makes no reaction mandatory for them.
# ===================================================================================================
<lf> ::= '\n'
<h_via_no_branch> ::= <hn_via> <hcolon> <sent_protocol_udp> <lws> <client_sent_by> <crlf>
<h_via_bad_protocol> ::= <hn_via> <hcolon> 'SIP/1.0/UDP' <lws> <client_sent_by> <semi> <via_branch_sent> <crlf>
<h_via_rport_value> ::= <hn_via> <hcolon> <sent_protocol_udp> <lws> <client_sent_by> <semi> <via_branch_sent> <semi> 'rport' '=' <client_port> <crlf>
<h_from_two_tags> ::= <hn_from> <hcolon> <name_addr_aor> <semi> <tag_param_sent> <semi> <tag_param_sent> <crlf>
<h_from_no_tag> ::= <hn_from> <hcolon> <name_addr_aor> <crlf>
<tag_short> ::= r'[a-z]'
<h_from_short_tag> ::= <hn_from> <hcolon> <name_addr_aor> <semi> 'tag' '=' <tag_short> <crlf>
<h_cseq_overflow> ::= 'CSeq' <hcolon> '4294967296' <lws> <m_options> <crlf>
<h_supported_unknown> ::= 'Supported' <hcolon> <option_tag_unknown> <crlf>
<h_content_length_nonzero_sent> ::= <hn_content_length> <hcolon> r'[1-9]' <crlf>
<h_to_tel> ::= <hn_to> <hcolon> '<' <tel_uri_sent> '>' <crlf>
<h_to_sips_aor> ::= <hn_to> <hcolon> '<' 'sips:' <aor_user> '@' <domain_host> '>' <crlf>
<contact_sips> ::= '<' 'sips:' <contact_user> '@' <client_hostport> '>'
<contact_sips_reg> ::= '<' 'sips:' <contact_user> '@' <reg_hostport> '>'
<h_contact_sips> ::= <hn_contact> <hcolon> <contact_sips_reg> <semi> 'expires' '=' <expires_sent> <crlf>
# C268 (RFC 5630 5.1.1.1): the SIP Contact and the SIPS version of the SAME Contact (the SIPS field is a copy of the SIP field with the scheme sips:, by a `where`)
<h_contact_sip_part> ::= <hn_contact> <hcolon> <name_addr_contact_reg> <semi> 'expires' '=' <expires_sent> <crlf>
<h_contact_sips_part> ::= <hn_contact> <hcolon> <contact_sips_reg> <semi> 'expires' '=' <expires_sent> <crlf>
<h_contact_sip_and_sips> ::= <h_contact_sip_part> <h_contact_sips_part>
<h_contact_star_and_client> ::= <h_contact_star> <h_contact_client_expires>
<h_content_encoding_sent> ::= <hn_content_encoding> <hcolon> 'gzip' <crlf>
<h_transfer_encoding_chunked> ::= 'Transfer-Encoding' <hcolon> 'chunked' <crlf>
<h_route_sent> ::= 'Route' <hcolon> '<' 'sip:' <domain_host> ':' <sip_port_sent> ';lr' '>' <crlf>
<sip_port_sent> ::= <port> := SIP_PORT
<im_body_large> ::= r'[A-Za-z0-9]{1301,1320}'
<h_cseq_cancel_as_invite> ::= 'CSeq' <hcolon> <cseq_start> <lws> <m_invite> <crlf>
<sip_uri_space> ::= 'sip:' <aor_user> ' x@' <domain_host>
<sip_uri_unescaped> ::= 'sip:' <aor_user> '"x@' <domain_host>
<sip_uri_angle> ::= '<' <sip_uri_aor> '>'
<sip_uri_empty_user> ::= 'sip:@' <domain_host>
<sip_uri_dup_param> ::= <sip_uri_aor> ';transport=udp;transport=udp'
<sips_uri_udp> ::= 'sips:' <aor_user> '@' <domain_host> ';transport=udp'
<sip_uri_ttl_only> ::= <sip_uri_aor> ';ttl=5'
<sip_uri_transport_tls> ::= <sip_uri_aor> ';transport=tls'
<sip_uri_method_param> ::= <sip_uri_aor> ';method=INVITE'

# C1 (RFC 3261 7): the start-line ends in a bare LF
<req_options_lf_start_line> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <lf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_lf_start_line> ::= <TimerControl:quiet_start> <Client:req_options_lf_start_line> <quiet_reply>
# C2 (RFC 3261 7): no empty line after the last header field
<req_options_no_blank_line> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0>
<exch_options_no_blank_line> ::= <TimerControl:quiet_start> <Client:req_options_no_blank_line> <quiet_reply>
# C3 (RFC 3261 7.1): the Request-URI is enclosed in <>
<req_options_ruri_angle> ::= <m_options> <sp> <sip_uri_angle> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_angle> ::= <TimerControl:quiet_start> <Client:req_options_ruri_angle> <quiet_reply>
# C3, C177 (RFC 3261 7.1, 19.1.2): an unescaped space in the Request-URI
<req_options_ruri_space> ::= <m_options> <sp> <sip_uri_space> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_space> ::= <TimerControl:quiet_start> <Client:req_options_ruri_space> <quiet_reply>
# C178 (RFC 3261 19.1.2): a character the user BNF does not allow unescaped
<req_options_ruri_unescaped> ::= <m_options> <sp> <sip_uri_unescaped> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_unescaped> ::= <TimerControl:quiet_start> <Client:req_options_ruri_unescaped> <quiet_reply>
# C5 (RFC 3261 7.1): the SIP version in lower case
<req_options_lower_version> ::= <m_options> <sp> <sip_uri_aor> <sp> 'sip/2.0' <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_lower_version> ::= <TimerControl:quiet_start> <Client:req_options_lower_version> <quiet_reply>
# C6 (RFC 3261 7.3.1): two Max-Forwards rows (a single-value field is not combinable)
<req_options_duplicate_header> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_max_forwards_sent> <h_content_length_0> <crlf>
<exch_options_duplicate_header> ::= <TimerControl:quiet_start> <Client:req_options_duplicate_header> <quiet_reply>
# C7, C192 (RFC 3261 7.3.1, 20.7): two credentials combined in one Authorization row
<req_options_combined_auth> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> 'Authorization' <hcolon> <digest_cred> ', ' <digest_cred> <crlf> <h_content_length_0> <crlf>
<exch_options_combined_auth> ::= <TimerControl:quiet_start> <Client:req_options_combined_auth> <quiet_reply>
# C8 (RFC 3261 7.3.1): the tag parameter twice in From
<req_options_two_tags> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_two_tags> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_two_tags> ::= <TimerControl:quiet_start> <Client:req_options_two_tags> <quiet_reply>
# C197 (RFC 3261 20.14): Content-Length is not zero although there is no body
<req_options_cl_mismatch> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_nonzero_sent> <crlf>
<exch_options_cl_mismatch> ::= <TimerControl:quiet_start> <Client:req_options_cl_mismatch> <quiet_reply>
# C21, C199 (RFC 3261 8.1.1.5, 20.16): a CSeq number above 2**32
<req_options_cseq_overflow> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_overflow> <h_content_length_0> <crlf>
<exch_options_cseq_overflow> ::= <TimerControl:quiet_start> <Client:req_options_cseq_overflow> <quiet_reply>
# C234 (RFC 3581 3): rport with a value in a request
<req_options_rport_value> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_rport_value> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_rport_value> ::= <TimerControl:quiet_start> <Client:req_options_rport_value> <quiet_reply>
# C187 (RFC 3261 20, Table 2): a field that is not applicable to OPTIONS
<req_options_subject> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_subject_sent> <h_content_length_0> <crlf>
<exch_options_subject> ::= <TimerControl:quiet_start> <Client:req_options_subject> <quiet_reply>
# C14, C22, C189 (RFC 3261 8.1.1.6): no Max-Forwards
<req_options_no_max_forwards> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_no_max_forwards> ::= <TimerControl:quiet_start> <Client:req_options_no_max_forwards> <quiet_reply>
# C14, C23 (RFC 3261 8.1.1.7): no Via
<req_options_no_via> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_no_via> ::= <TimerControl:quiet_start> <Client:req_options_no_via> <quiet_reply>
# C25 (RFC 3261 8.1.1.7): a Via without a branch parameter
<req_options_via_no_branch> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_no_branch> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_via_no_branch> ::= <TimerControl:quiet_start> <Client:req_options_via_no_branch> <quiet_reply>
# C24 (RFC 3261 8.1.1.7): a Via protocol version other than 2.0
<req_options_via_bad_protocol> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_bad_protocol> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_via_bad_protocol> ::= <TimerControl:quiet_start> <Client:req_options_via_bad_protocol> <quiet_reply>
# C14 (RFC 3261 8.1.1.2): no To
<req_options_no_to> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_no_to> ::= <TimerControl:quiet_start> <Client:req_options_no_to> <quiet_reply>
# C14, C189 (RFC 3261 8.1.1.3): no From
<req_options_no_from> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_no_from> ::= <TimerControl:quiet_start> <Client:req_options_no_from> <quiet_reply>
# C14, C189 (RFC 3261 8.1.1.4): no Call-ID
<req_options_no_call_id> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_no_call_id> ::= <TimerControl:quiet_start> <Client:req_options_no_call_id> <quiet_reply>
# C14, C189 (RFC 3261 8.1.1.5): no CSeq
<req_options_no_cseq> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_content_length_0> <crlf>
<exch_options_no_cseq> ::= <TimerControl:quiet_start> <Client:req_options_no_cseq> <quiet_reply>
# C17 (RFC 3261 8.1.1.3): a From without a tag
<req_options_from_no_tag> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_no_tag> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_from_no_tag> ::= <TimerControl:quiet_start> <Client:req_options_from_no_tag> <quiet_reply>
# C186 (RFC 3261 19.3): a From tag with fewer than 32 bits of randomness
<req_options_short_tag> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_short_tag> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_short_tag> ::= <TimerControl:quiet_start> <Client:req_options_short_tag> <quiet_reply>
# C30, C202 (RFC 3261 8.1.1.9, 20.37): a Supported tag that is not standards-track
<req_options_supported_unknown> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_supported_unknown> <h_content_length_0> <crlf>
<exch_options_supported_unknown> ::= <TimerControl:quiet_start> <Client:req_options_supported_unknown> <quiet_reply>
# C172 (RFC 3261 19.1.1): an empty user before the @
<req_options_ruri_empty_user> ::= <m_options> <sp> <sip_uri_empty_user> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_empty_user> ::= <TimerControl:quiet_start> <Client:req_options_ruri_empty_user> <quiet_reply>
# C173 (RFC 3261 19.1.1): a URI parameter twice
<req_options_ruri_dup_param> ::= <m_options> <sp> <sip_uri_dup_param> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_dup_param> ::= <TimerControl:quiet_start> <Client:req_options_ruri_dup_param> <quiet_reply>
# C174 (RFC 3261 19.1.1): a SIPS URI with an unreliable transport
<req_options_ruri_sips_udp> ::= <m_options> <sp> <sips_uri_udp> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_sips_udp> ::= <TimerControl:quiet_start> <Client:req_options_ruri_sips_udp> <quiet_reply>
# C175 (RFC 3261 19.1.1): the ttl parameter without a multicast maddr
<req_options_ruri_ttl_only> ::= <m_options> <sp> <sip_uri_ttl_only> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_ttl_only> ::= <TimerControl:quiet_start> <Client:req_options_ruri_ttl_only> <quiet_reply>
# C265 (RFC 5630 5.1.1): transport=tls in a URI
<req_options_ruri_transport_tls> ::= <m_options> <sp> <sip_uri_transport_tls> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_transport_tls> ::= <TimerControl:quiet_start> <Client:req_options_ruri_transport_tls> <quiet_reply>
# C183 (RFC 3261 19.1.5): the method parameter in the Request-URI
<req_options_ruri_method_param> ::= <m_options> <sp> <sip_uri_method_param> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_method_param> ::= <TimerControl:quiet_start> <Client:req_options_ruri_method_param> <quiet_reply>
# C10, C198 (RFC 3261 7.4.1, 20.15): a body without Content-Type
<req_message_no_content_type> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message>  <h_content_length_sent> <crlf> <im_body>
where forall <r> in <req_message_no_content_type>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body>)))
<exch_message_no_content_type> ::= <TimerControl:quiet_start> <Client:req_message_no_content_type> <quiet_reply>
# C11 (RFC 3261 7.4.1): Content-Encoding although no encoding is applied
<req_message_content_encoding> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_encoding_sent> <h_content_type_text>  <h_content_length_sent> <crlf> <im_body>
where forall <r> in <req_message_content_encoding>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body>)))
<exch_message_content_encoding> ::= <TimerControl:quiet_start> <Client:req_message_content_encoding> <quiet_reply>
# C13 (RFC 3261 7.4.2): chunked transfer encoding
<req_message_transfer_encoding> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_transfer_encoding_chunked> <h_content_type_text>  <h_content_length_sent> <crlf> <im_body>
where forall <r> in <req_message_transfer_encoding>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body>)))
<exch_message_transfer_encoding> ::= <TimerControl:quiet_start> <Client:req_message_transfer_encoding> <quiet_reply>
# C249 (RFC 3428 4): a Contact in a MESSAGE
<req_message_contact> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_contact_client> <h_content_type_text>  <h_content_length_sent> <crlf> <im_body>
where forall <r> in <req_message_contact>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body>)))
<exch_message_contact> ::= <TimerControl:quiet_start> <Client:req_message_contact> <quiet_reply>
# C253 (RFC 3428 8): an out-of-session MESSAGE above 1300 bytes
<req_message_oversize> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_text>  <h_content_length_sent> <crlf> <im_body_large>
where forall <r> in <req_message_oversize>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<im_body_large>)))
<exch_message_oversize> ::= <TimerControl:quiet_start> <Client:req_message_oversize> <quiet_reply>
<sdp_no_session_name_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer>
# C308 (RFC 8866 5.3): no s= line
<req_sdp_no_session_name> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_no_session_name_body>
where forall <r> in <req_sdp_no_session_name>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_no_session_name_body>)))
<exch_sdp_no_session_name> ::= <TimerControl:quiet_start> <Client:req_sdp_no_session_name> <quiet_reply>
<sdp_origin_space_body> ::= <sdp_version_sent> 'o=a b 1 1 IN IP4 ' <client_ip4> <crlf> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer>
# C309 (RFC 8866 5.2): an o= username with a space
<req_sdp_origin_space> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_origin_space_body>
where forall <r> in <req_sdp_origin_space>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_origin_space_body>)))
<exch_sdp_origin_space> ::= <TimerControl:quiet_start> <Client:req_sdp_origin_space> <quiet_reply>
<sdp_email_after_media_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer> 'e=j@example.com (J Doe)' <crlf>
# C310 (RFC 8866 5.6): an e= line after the first media description
<req_sdp_email_after_media> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_email_after_media_body>
where forall <r> in <req_sdp_email_after_media>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_email_after_media_body>)))
<exch_sdp_email_after_media> ::= <TimerControl:quiet_start> <Client:req_sdp_email_after_media> <quiet_reply>
<sdp_email_no_parens_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> 'e=j@example.com J Doe' <crlf> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer>
# C311 (RFC 8866 5.6): e= free text without parentheses
<req_sdp_email_no_parens> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_email_no_parens_body>
where forall <r> in <req_sdp_email_no_parens>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_email_no_parens_body>)))
<exch_sdp_email_no_parens> ::= <TimerControl:quiet_start> <Client:req_sdp_email_no_parens> <quiet_reply>
<sdp_no_connection_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_time_offer> <sdp_media_offer>
# C312 (RFC 8866 5.7): no c= line at all
<req_sdp_no_connection> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_no_connection_body>
where forall <r> in <req_sdp_no_connection>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_no_connection_body>)))
<exch_sdp_no_connection> ::= <TimerControl:quiet_start> <Client:req_sdp_no_connection> <quiet_reply>
<sdp_ttl_range_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> 'c=IN IP4 224.2.1.1/300' <crlf> <sdp_time_offer> <sdp_media_offer>
# C313 (RFC 8866 5.7): an IP4 multicast TTL above 255
<req_sdp_ttl_range> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_ttl_range_body>
where forall <r> in <req_sdp_ttl_range>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_ttl_range_body>)))
<exch_sdp_ttl_range> ::= <TimerControl:quiet_start> <Client:req_sdp_ttl_range> <quiet_reply>
<sdp_ip6_multicast_ttl_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> 'c=IN IP6 ff15::101/127/3' <crlf> <sdp_time_offer> <sdp_media_offer>
# C314 (RFC 8866 5.7): a TTL with an IP6 multicast address
<req_sdp_ip6_multicast_ttl> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_ip6_multicast_ttl_body>
where forall <r> in <req_sdp_ip6_multicast_ttl>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_ip6_multicast_ttl_body>)))
<exch_sdp_ip6_multicast_ttl> ::= <TimerControl:quiet_start> <Client:req_sdp_ip6_multicast_ttl> <quiet_reply>
<sdp_session_multi_address_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> 'c=IN IP4 224.2.1.1/127/3' <crlf> <sdp_time_offer> <sdp_media_offer>
# C315 (RFC 8866 5.7): several addresses in a session-level c=
<req_sdp_session_multi_address> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_session_multi_address_body>
where forall <r> in <req_sdp_session_multi_address>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_session_multi_address_body>)))
<exch_sdp_session_multi_address> ::= <TimerControl:quiet_start> <Client:req_sdp_session_multi_address> <quiet_reply>
<sdp_unicast_slash_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> 'c=IN IP4 ' <client_ip4> '/2' <crlf> <sdp_time_offer> <sdp_media_offer>
# C316 (RFC 8866 5.7): slash notation for a unicast address
<req_sdp_unicast_slash> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_unicast_slash_body>
where forall <r> in <req_sdp_unicast_slash>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_unicast_slash_body>)))
<exch_sdp_unicast_slash> ::= <TimerControl:quiet_start> <Client:req_sdp_unicast_slash> <quiet_reply>
<sdp_key_line_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> 'k=clear:secret' <crlf> <sdp_media_offer>
# C317 (RFC 8866 5.12): a k= line
<req_sdp_key_line> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_key_line_body>
where forall <r> in <req_sdp_key_line>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_key_line_body>)))
<exch_sdp_key_line> ::= <TimerControl:quiet_start> <Client:req_sdp_key_line> <quiet_reply>
<sdp_attr_name_non_ascii_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer> 'a=' r'[\xe0-\xfe]{3}' <crlf>
# C318 (RFC 8866 5.13): an attribute name with non-ASCII bytes
<req_sdp_attr_name_non_ascii> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_attr_name_non_ascii_body>
where forall <r> in <req_sdp_attr_name_non_ascii>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_attr_name_non_ascii_body>)))
<exch_sdp_attr_name_non_ascii> ::= <TimerControl:quiet_start> <Client:req_sdp_attr_name_non_ascii> <quiet_reply>
<sdp_odd_rtp_port_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> 'm=audio ' r'[1-9][0-9]{3}[13579]' ' RTP/AVP 0' <crlf> 'a=rtpmap:0 PCMU/8000' <crlf>
# C319 (RFC 8866 5.14): an odd RTP port without a=rtcp
<req_sdp_odd_rtp_port> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_odd_rtp_port_body>
where forall <r> in <req_sdp_odd_rtp_port>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_odd_rtp_port_body>)))
<exch_sdp_odd_rtp_port> ::= <TimerControl:quiet_start> <Client:req_sdp_odd_rtp_port> <quiet_reply>
<sdp_udp_fmt_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> 'm=audio 4000 udp 0' <crlf>
# C320 (RFC 8866 5.14): proto udp with a fmt that is no media subtype
<req_sdp_udp_fmt> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_udp_fmt_body>
where forall <r> in <req_sdp_udp_fmt>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_udp_fmt_body>)))
<exch_sdp_udp_fmt> ::= <TimerControl:quiet_start> <Client:req_sdp_udp_fmt> <quiet_reply>
<sdp_no_rtpmap_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> 'm=audio 4000 RTP/AVP 96' <crlf>
# C321 (RFC 8866 8.2.3): a dynamic payload type without a=rtpmap
<req_sdp_no_rtpmap> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_no_rtpmap_body>
where forall <r> in <req_sdp_no_rtpmap>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_no_rtpmap_body>)))
<exch_sdp_no_rtpmap> ::= <TimerControl:quiet_start> <Client:req_sdp_no_rtpmap> <quiet_reply>
<sdp_bad_domain_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> 'c=IN IP4 -bad_name..example' <crlf> <sdp_time_offer> <sdp_media_offer>
# C322 (RFC 8866 5): a domain name that is no RFC 1034 name
<req_sdp_bad_domain> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_bad_domain_body>
where forall <r> in <req_sdp_bad_domain>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_bad_domain_body>)))
<exch_sdp_bad_domain> ::= <TimerControl:quiet_start> <Client:req_sdp_bad_domain> <quiet_reply>
<sdp_non_utf8_name_body> ::= <sdp_version_sent> <sdp_origin_offer> 's=' r'[\x80-\xbf]{2}' <crlf> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer>
# C323 (RFC 8866 5.3): an s= text that is not UTF-8 and no charset attribute
<req_sdp_non_utf8_name> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_non_utf8_name_body>
where forall <r> in <req_sdp_non_utf8_name>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_non_utf8_name_body>)))
<exch_sdp_non_utf8_name> ::= <TimerControl:quiet_start> <Client:req_sdp_non_utf8_name> <quiet_reply>
<sdp_nul_byte_body> ::= <sdp_version_sent> <sdp_origin_offer> 's=a' r'\x00' 'b' <crlf> <sdp_connection_offer> <sdp_time_offer> <sdp_media_offer>
# C324 (RFC 8866 6.10): a NUL byte in the session name
<req_sdp_nul_byte> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_nul_byte_body>
where forall <r> in <req_sdp_nul_byte>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_nul_byte_body>)))
<exch_sdp_nul_byte> ::= <TimerControl:quiet_start> <Client:req_sdp_nul_byte> <quiet_reply>
<sdp_charset_unregistered_body> ::= <sdp_version_sent> <sdp_origin_offer> <sdp_session_name_offer> <sdp_connection_offer> <sdp_time_offer> 'a=charset:x-no-such-charset' <crlf> <sdp_media_offer>
# C325 (RFC 8866 6.10): a charset that is not in the IANA registry
<req_sdp_charset_unregistered> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_sdp>  <h_content_length_sent> <crlf> <sdp_charset_unregistered_body>
where forall <r> in <req_sdp_charset_unregistered>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<sdp_charset_unregistered_body>)))
<exch_sdp_charset_unregistered> ::= <TimerControl:quiet_start> <Client:req_sdp_charset_unregistered> <quiet_reply>
# C68 (RFC 3261 10.2): a REGISTER without To
<req_register_no_to> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_content_length_0> <crlf>
<exch_register_no_to> ::= <TimerControl:quiet_start> <Client:req_register_no_to> <quiet_reply>
# C69 (RFC 3261 10.2): userinfo and @ in the REGISTER Request-URI
<req_register_ruri_userinfo> ::= <m_register> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_content_length_0> <crlf>
<exch_register_ruri_userinfo> ::= <TimerControl:quiet_start> <Client:req_register_ruri_userinfo> <quiet_reply>
# C70 (RFC 3261 10.2): a To that is no SIP or SIPS address of record
<req_register_to_tel> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_tel> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_content_length_0> <crlf>
<exch_register_to_tel> ::= <TimerControl:quiet_start> <Client:req_register_to_tel> <quiet_reply>
# C79 (RFC 3261 10.2.2): Contact * together with other Contact values
<req_register_star_extra_contact> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_auth> <h_to_auth> <h_call_id_sent> <h_cseq_register> <h_contact_star_and_client> <h_expires_zero> <h_content_length_0> <crlf>
# C269, C280 (RFC 5630 5.1.1.1, 5.2): a SIPS Contact with SIP address of record and SIP Request-URI
<req_register_sips_contact> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_sips> <h_content_length_0> <crlf>
# C270, C271 (RFC 5630 5.1.1.1, Appendix A): a SIPS address of record in To with a SIP Contact
<req_register_sips_aor> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_sips_aor> <h_call_id_sent> <h_cseq_register> <h_contact_client_expires> <h_content_length_0> <crlf>
<exch_register_sips_aor> ::= <TimerControl:quiet_start> <Client:req_register_sips_aor> <quiet_reply>
# C268 (RFC 5630 5.1.1.1): the SIP and the SIPS version of a Contact in one REGISTER
<req_register_sip_and_sips_contact> ::= <m_register> <sp> <sip_uri_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_register> <h_contact_sip_and_sips> <h_content_length_0> <crlf>
where forall <r> in <req_register_sip_and_sips_contact>: <r>.<h_contact_sips_part> == sips_copy(str(<r>.<h_contact_sip_part>))
# C67 (RFC 3261 9.1): a CANCEL with a Require field
<req_cancel_require> ::= <m_cancel> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_cancel_fresh> <h_require_unknown> <h_content_length_0> <crlf>
<exch_cancel_require> ::= <TimerControl:quiet_start> <Client:req_cancel_require> <quiet_reply>
# C65 (RFC 3261 9.1): a CANCEL whose CSeq method is not CANCEL
<req_cancel_cseq_method> ::= <m_cancel> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_cancel_as_invite> <h_content_length_0> <crlf>
# The reply to a request whose CSeq names another method echoes that CSeq (RFC 3261 8.2.6.2): the reply to this CANCEL carries the method INVITE (<resp_*_inv>), so it is the reply of the exchange here,
# not a response to the INVITE of the client (no INVITE exists in the session at this point, no ACK follows); a reply without that CSeq (<resp_final>, a 400 may leave it out) is accepted too
<exch_cancel_cseq_method> ::= <TimerControl:quiet_start> <Client:req_cancel_cseq_method> <quiet_reply_cseq_inv>
<quiet_reply_cseq_inv> ::= <Server:resp_100>* (<Server:resp_final_inv> <quiet_late>* <quiet_stop> <quiet_late>* | <Server:resp_final> <quiet_late>* <quiet_stop> <quiet_late>* | <TimerEvent:quiet_expired>)
<resp_final_inv> ::= <resp_2xx_inv> | <resp_3xx_inv> | <resp_4xx_inv> | <resp_401_inv> | <resp_407_inv> | <resp_5xx_inv> | <resp_6xx_inv>
# RFC 3261 11, 19.1, 20.34: OPTIONS with a Route field and with other forms of the Request-URI (URI parameters and headers, port, SIPS, tel)
<sip_uri_port> ::= 'sip:' <aor_user> '@' <domain_host> ':' <sip_port_sent>
<uri_param_sent> ::= <up_transport_udp> | <up_user_phone> | <up_lr> | <up_maddr> | <up_maddr_ttl> | <up_other_sent>
<up_transport_udp> ::= 'transport=' <tp_udp>
<up_user_phone> ::= 'user=' <up_phone>
<up_lr> ::= <lr_param>
# RFC 3261 19.1.1: ttl is used only with a multicast maddr (the sent URI meets it; unique_uri_parameters checks it on every URI that a server echoes)
<up_maddr> ::= 'maddr=' <domain_host>
<up_maddr_ttl> ::= 'maddr=' <multicast_maddr_sent> ';ttl=5'
<multicast_maddr_sent> ::= '239.' r'[0-9]{1,2}' '.' r'[0-9]{1,2}' '.' r'[1-9][0-9]?'
<up_other_sent> ::= 'x-p' r'[a-z]{2}' '=' r'[a-z0-9]{3}'
<sip_uri_params> ::= <sip_uri_aor> ';' <uri_param_sent>
<sip_uri_hdrs> ::= <sip_uri_aor> '?Subject=' r'[a-z]{3,8}'
<sips_uri_aor> ::= 'sips:' <aor_user> '@' <domain_host>
<sip_uri_password> ::= 'sip:' <aor_user> ':' r'[a-z]{4}' '@' <domain_host>
# F89: the sent tel URIs are built from the shared rules above: a global number with the parameters isub / ext, phone-context and one other parameter in the order RFC 3966 3
# requires, and a local number, which always carries phone-context (C294)
<tel_uri_sent> ::= 'tel:' <tel_number_global> | 'tel:' <tel_number_global> <tel_isub> | 'tel:' <tel_number_global> <tel_ext> <tel_context> | 'tel:' <tel_number_global> <tel_parameter> \
                 | 'tel:' <tel_number_local> <tel_context> | 'tel:' <tel_number_local> <tel_ext> <tel_context> <tel_parameter>
<ruri_form> ::= <sip_uri_port> | <sip_uri_params> | <sip_uri_hdrs> | <sips_uri_aor> | <sip_uri_password> | <tel_uri_sent>
<req_options_uri_form> ::= <m_options> <sp> <ruri_form> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <req_extra_headers> <h_content_length_0> <crlf>
<req_options_route> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_route_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_uri_form> ::= <TimerControl:quiet_start> <Client:req_options_uri_form> <quiet_reply>
<exch_options_route> ::= <TimerControl:quiet_start> <Client:req_options_route> <quiet_reply>
<exch_break_syntax> ::= <exch_options_lf_start_line> | <exch_options_no_blank_line> | <exch_options_ruri_angle> | <exch_options_ruri_space> | <exch_options_ruri_unescaped> | <exch_options_lower_version> | <exch_options_duplicate_header> | <exch_options_combined_auth> | <exch_options_two_tags> | <exch_options_cl_mismatch> | <exch_options_cseq_overflow> | <exch_options_rport_value> | <exch_options_subject>
<exch_break_headers> ::= <exch_options_no_max_forwards> | <exch_options_no_via> | <exch_options_via_no_branch> | <exch_options_via_bad_protocol> | <exch_options_no_to> | <exch_options_no_from> | <exch_options_no_call_id> | <exch_options_no_cseq> | <exch_options_from_no_tag> | <exch_options_short_tag> | <exch_options_supported_unknown>
<exch_break_uri> ::= <exch_options_ruri_empty_user> | <exch_options_ruri_dup_param> | <exch_options_ruri_sips_udp> | <exch_options_ruri_ttl_only> | <exch_options_ruri_transport_tls> | <exch_options_ruri_method_param>
<exch_break_message> ::= <exch_message_no_content_type> | <exch_message_content_encoding> | <exch_message_transfer_encoding> | <exch_message_contact> | <exch_message_oversize>
<exch_break_sdp> ::= <exch_sdp_no_session_name> | <exch_sdp_origin_space> | <exch_sdp_email_after_media> | <exch_sdp_email_no_parens> | <exch_sdp_no_connection> | <exch_sdp_ttl_range> | <exch_sdp_ip6_multicast_ttl> | <exch_sdp_session_multi_address> | <exch_sdp_unicast_slash> | <exch_sdp_key_line> | <exch_sdp_attr_name_non_ascii> | <exch_sdp_odd_rtp_port> | <exch_sdp_udp_fmt> | <exch_sdp_no_rtpmap> | <exch_sdp_bad_domain> | <exch_sdp_non_utf8_name> | <exch_sdp_nul_byte> | <exch_sdp_charset_unregistered>
<exch_break_register> ::= <exch_register_no_to> | <exch_register_ruri_userinfo> | <exch_register_to_tel> | <exch_register_sips_aor>
<exch_break_cancel> ::= <exch_cancel_require> | <exch_cancel_cseq_method>
<exch_forms> ::= <exch_options_uri_form> | <exch_options_route>
<idle_breaking> ::= <exch_break_syntax> <state_idle> | <exch_break_headers> <state_idle> | <exch_break_uri> <state_idle> | <exch_break_message> <state_idle> | <exch_break_sdp> <state_idle> | <exch_break_register> <state_idle> | <exch_break_cancel> <state_idle> | <exch_forms> <state_idle> | <exch_break3> <state_idle>

# BEGIN BREAKING REQUESTS 2 (generated by tools/gen_breakers2.py)
# --- helpers of the breaking requests
<h_cseq_register_same> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_register> <crlf>
# C28, C91 (RFC 3261 8.1.1.8, 12.1.2): an INVITE without Contact
<req_invite_no_contact> ::= <req_invite_head> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_no_contact>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
# C28 (RFC 3261 8.1.1.8): an INVITE with two Contact fields
<req_invite_two_contacts> ::= <req_invite_head> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_two_contacts>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
# C17 (RFC 3261 8.1.1.3): an INVITE whose From has no tag
<req_invite_from_no_tag> ::= <req_invite_head> <h_from_no_tag> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_from_no_tag>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
# the replies the spec defines for such INVITEs are final responses, a 2xx included (acknowledged), or silence (the INVITE times out)
<exch_invite_no_contact> ::= <TimerControl:ring_start> <Client:req_invite_no_contact>
<exch_invite_two_contacts> ::= <TimerControl:ring_start> <Client:req_invite_two_contacts>
<exch_invite_from_no_tag> ::= <TimerControl:ring_start> <Client:req_invite_from_no_tag>
# C272 (RFC 5630 5.1.1.2): a dialog-creating INVITE with a sip: Request-URI, no Route and a SIPS Contact (no reaction is mandatory: every reply is accepted)
<h_contact_sips_invite> ::= <hn_contact> <hcolon> <contact_sips> <crlf>
<req_invite_sips_contact> ::= <req_invite_head> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_sips_invite> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_sips_contact>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
# C29 (RFC 3261 8.1.1.8): an INVITE whose Request-URI is a SIPS URI and whose Contact is a sip: URI
<sip_uri_sips_callee> ::= 'sips:' <callee_user> '@' <domain_host>
<req_invite_sips_ruri> ::= <m_invite> <sp> <sip_uri_sips_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_invite> <h_contact_client> <req_invite_extras> <h_content_type_sdp> <h_content_length_sent> <crlf> <sdp_offer>
where forall <m> in <req_invite_sips_ruri>: <m>.<h_content_length_sent>.<cl_value> == str(len(bytes(<m>.<sdp_offer>)))
<exch_invite_sips_contact> ::= <TimerControl:ring_start> <Client:req_invite_sips_contact>
<exch_invite_sips_ruri> ::= <TimerControl:ring_start> <Client:req_invite_sips_ruri>
<idle_breaking_invite> ::= <exch_invite_sips_contact> <state_calling> | <exch_invite_sips_ruri> <state_calling> | <exch_invite_no_contact> <state_calling> | <exch_invite_two_contacts> <state_calling> | <exch_invite_from_no_tag> <state_calling>
# C66 (RFC 3261 9.1): a CANCEL that leaves out the Route values of the INVITE it cancels (the INVITE carries a Route when <req_invite_extras> has <h_route_sent>; without a Route
# the request equals the valid CANCEL). It is an alternative of the request in <exch_cancel_start>; every reply of <state_cancelling> is accepted.
<req_cancel_no_route> ::= <m_cancel> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_cancel> <h_content_length_0> <crlf>
where forall <r> in <req_cancel_no_route>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_cancel_no_route>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_cancel_no_route>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_cancel_no_route>: <r>.<h_to_dialog> == header_line(last_invite(<r>), "to", "t")
where forall <r> in <req_cancel_no_route>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_cancel_no_route>: <r>.<h_cseq_cancel>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# C163 (RFC 3261 17.1.1.3): an ACK for a non-2xx that leaves out the Route values of the INVITE (sent after the valid ACK, like the other broken ACKs)
<req_ack_non2xx_no_route> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx_no_route>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx_no_route>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_ack_non2xx_no_route>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx_no_route>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, False, "INVITE"), "to", "t")
where forall <r> in <req_ack_non2xx_no_route>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_non2xx_no_route>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# C162 (RFC 3261 17.1.1.3): an ACK for a non-2xx whose CSeq number differs from the INVITE's
<req_ack_non2xx_cseq> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx_cseq>: <r>.<route_copy> == route_lines(last_invite(<r>))
where forall <r> in <req_ack_non2xx_cseq>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx_cseq>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_ack_non2xx_cseq>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx_cseq>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, False, "INVITE"), "to", "t")
where forall <r> in <req_ack_non2xx_cseq>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_non2xx_cseq>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)) + 1)
# C160 (RFC 3261 17.1.1.3): an ACK for a non-2xx whose To is not the To of the response (the tag is left out)
<req_ack_non2xx_to> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx_to>: <r>.<route_copy> == route_lines(last_invite(<r>))
where forall <r> in <req_ack_non2xx_to>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx_to>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_ack_non2xx_to>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx_to>: <r>.<h_to_dialog> == header_line(last_invite(<r>), "to", "t")
where forall <r> in <req_ack_non2xx_to>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_non2xx_to>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# C159 (RFC 3261 17.1.1.3): an ACK for a non-2xx with another Call-ID
<req_ack_non2xx_call_id> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx_call_id>: <r>.<route_copy> == route_lines(last_invite(<r>))
where forall <r> in <req_ack_non2xx_call_id>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx_call_id>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_ack_non2xx_call_id>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx_call_id>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, False, "INVITE"), "to", "t")
where forall <r> in <req_ack_non2xx_call_id>: <r>.<h_call_id_dialog> == other_value_line(header_line(last_invite(<r>), "call-id", "i"))
where forall <r> in <req_ack_non2xx_call_id>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# C161 (RFC 3261 17.1.1.3): an ACK for a non-2xx with a Via branch other than the INVITE's
<req_ack_non2xx_via> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx_via>: <r>.<route_copy> == route_lines(last_invite(<r>))
where forall <r> in <req_ack_non2xx_via>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx_via>: <r>.<h_via_copy> == other_branch_line(header_line(last_invite(<r>), "via", "v"))
where forall <r> in <req_ack_non2xx_via>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx_via>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, False, "INVITE"), "to", "t")
where forall <r> in <req_ack_non2xx_via>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_non2xx_via>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# the valid ACK comes first: it ends the server's retransmissions of its final response (RFC 3261 17.2.1), which would otherwise arrive while the client generates its
# next message (`unexpected party`); the broken ACK that follows matches no transaction
# the broken ACKs come after the valid one (it stops the retransmissions of the response); they match no transaction. They are not an optional
# part of the exchange (`'' | ...` right after the ACK left Fandango without a Server message in its forecast: a retransmitted final response then ended the session as `unexpected party`)
<ack_non2xx_bad> ::= <Client:req_ack_non2xx_no_route> | <Client:req_ack_non2xx_cseq> | <Client:req_ack_non2xx_to> | <Client:req_ack_non2xx_call_id> | <Client:req_ack_non2xx_via> | <Client:req_ack_non2xx_require>
# C98, C106 (RFC 3261 12.2.1.1, 12.2.2): an in-dialog request whose CSeq is below the previous one (a UAS answers 500)
<req_options_dialog_cseq_low> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_cseq_low>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_cseq_low>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_cseq_low>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_cseq_low>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_cseq_low>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_cseq_low>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(max(cseq_number(last_nonack_request(<r>)) - 1, 0))
<exch_options_dialog_cseq_low> ::= <TimerControl:quiet_start> <Client:req_options_dialog_cseq_low>
# C93 (RFC 3261 12.2.1.1): an in-dialog request whose To tag is not the remote tag
<req_options_dialog_to_tag> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_to_tag>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_to_tag>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_to_tag>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_to_tag>: <r>.<h_to_dialog> == other_tag_line(header_line(last_response(<r>, True, True, "INVITE"), "to", "t"))
where forall <r> in <req_options_dialog_to_tag>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_to_tag>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 7)
<exch_options_dialog_to_tag> ::= <TimerControl:quiet_start> <Client:req_options_dialog_to_tag>
# C95 (RFC 3261 12.2.1.1): an in-dialog request whose From tag is not the local tag
<req_options_dialog_from_tag> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_from_tag>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_from_tag>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_from_tag>: <r>.<h_from_dialog> == other_tag_line(header_line(last_invite(<r>), "from", "f"))
where forall <r> in <req_options_dialog_from_tag>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_from_tag>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_from_tag>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 7)
<exch_options_dialog_from_tag> ::= <TimerControl:quiet_start> <Client:req_options_dialog_from_tag>
# C97 (RFC 3261 12.2.1.1): an in-dialog request with another Call-ID
<req_options_dialog_call_id> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_call_id>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_call_id>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_call_id>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_call_id>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_call_id>: <r>.<h_call_id_dialog> == other_value_line(header_line(last_invite(<r>), "call-id", "i"))
where forall <r> in <req_options_dialog_call_id>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 7)
<exch_options_dialog_call_id> ::= <TimerControl:quiet_start> <Client:req_options_dialog_call_id>
# C92 (RFC 3261 12.2.1.1): an in-dialog request whose To URI is not the remote URI
<req_options_dialog_to_uri> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_to_uri>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_to_uri>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_to_uri>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_to_uri>: <r>.<h_to_dialog> == other_uri_line(header_line(last_response(<r>, True, True, "INVITE"), "to", "t"))
where forall <r> in <req_options_dialog_to_uri>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_to_uri>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
<exch_options_dialog_to_uri> ::= <TimerControl:quiet_start> <Client:req_options_dialog_to_uri>
# C94 (RFC 3261 12.2.1.1): an in-dialog request whose From URI is not the local URI
<req_options_dialog_from_uri> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_from_uri>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_from_uri>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_from_uri>: <r>.<h_from_dialog> == other_uri_line(header_line(last_invite(<r>), "from", "f"))
where forall <r> in <req_options_dialog_from_uri>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_from_uri>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_from_uri>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
<exch_options_dialog_from_uri> ::= <TimerControl:quiet_start> <Client:req_options_dialog_from_uri>
<exch_dialog_break> ::= <exch_dialog_break3> | <exch_options_dialog_cseq_low> | <exch_options_dialog_to_tag> | <exch_options_dialog_from_tag> | <exch_options_dialog_call_id> | <exch_options_dialog_to_uri> | <exch_options_dialog_from_uri>
# C217 (RFC 3261 22.2): the request that answers a 401 repeats the CSeq number
<h_authorization_same_cseq> ::= 'Authorization' <hcolon> <digest_cred> <crlf>
<req_register_401_cred_same_cseq> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_same> <h_contact_client_expires> <h_authorization_same_cseq> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_same_cseq>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_same_cseq>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_same_cseq>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_same_cseq>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_same_cseq>: <r>.<h_cseq_register_same>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")))
where forall <r> in <req_register_401_cred_same_cseq>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_same_cseq>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_same_cseq>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_same_cseq>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_401_cred_same_cseq>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_same_cseq>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_same_cseq> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_same_cseq> <quiet_reply>
# C221 (RFC 3261 22.4): the uri parameter of the credentials is not in quotation marks (answer to a 401)
<h_authorization_uri_unquoted> ::= 'Authorization' <hcolon> 'Digest ' <d_username_sent> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', uri=' <cred_uri> ', ' <d_response_sent> <cred_tail> <crlf>
<req_register_401_cred_uri_unquoted> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_uri_unquoted> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_uri_unquoted>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_uri_unquoted> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_uri_unquoted> <quiet_reply>
# C222 (RFC 3261 22.4): the credentials carry a cnonce although no qop is used (answer to a 401)
<h_authorization_cnonce_no_qop> ::= 'Authorization' <hcolon> 'Digest ' <d_username_sent> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', ' <d_uri_sent> ', ' <d_response_sent> ', cnonce="0a4f113b0a4f113b"' <crlf>
<req_register_401_cred_cnonce_no_qop> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_cnonce_no_qop> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_cnonce_no_qop>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_cnonce_no_qop> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_cnonce_no_qop> <quiet_reply>
# C298 (RFC 7616 3.4): username and username* are both sent (answer to a 401)
<h_authorization_username_star> ::= 'Authorization' <hcolon> 'Digest ' <d_username_sent> ', ' <d_username_ext> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', ' <d_uri_sent> ', ' <d_response_sent> <cred_tail> <crlf>
<req_register_401_cred_username_star> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_username_star> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_username_star>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_username_star>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_username_star>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_username_star>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_username_star>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_username_star>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_username_star>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_username_star>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_username_star>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_401_cred_username_star>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_username_star> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_username_star> <quiet_reply>
# C217 (RFC 3261 22.2): the request that answers a 407 repeats the CSeq number
<h_proxy_authorization_same_cseq> ::= 'Proxy-Authorization' <hcolon> <digest_cred> <crlf>
<req_register_407_cred_same_cseq> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_same> <h_contact_client_expires> <h_proxy_authorization_same_cseq> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_same_cseq>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_same_cseq>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_same_cseq>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_same_cseq>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_same_cseq>: <r>.<h_cseq_register_same>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")))
where forall <r> in <req_register_407_cred_same_cseq>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_same_cseq>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_same_cseq>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_same_cseq>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred_same_cseq>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_same_cseq>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_same_cseq> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_same_cseq> <quiet_reply>
# C221 (RFC 3261 22.4): the uri parameter of the credentials is not in quotation marks (answer to a 407)
<h_proxy_authorization_uri_unquoted> ::= 'Proxy-Authorization' <hcolon> 'Digest ' <d_username_sent> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', uri=' <cred_uri> ', ' <d_response_sent> <cred_tail> <crlf>
<req_register_407_cred_uri_unquoted> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_uri_unquoted> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_uri_unquoted>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_uri_unquoted> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_uri_unquoted> <quiet_reply>
# C222 (RFC 3261 22.4): the credentials carry a cnonce although no qop is used (answer to a 407)
<h_proxy_authorization_cnonce_no_qop> ::= 'Proxy-Authorization' <hcolon> 'Digest ' <d_username_sent> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', ' <d_uri_sent> ', ' <d_response_sent> ', cnonce="0a4f113b0a4f113b"' <crlf>
<req_register_407_cred_cnonce_no_qop> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_cnonce_no_qop> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_cnonce_no_qop>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_cnonce_no_qop> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_cnonce_no_qop> <quiet_reply>
# C298 (RFC 7616 3.4): username and username* are both sent (answer to a 407)
<h_proxy_authorization_username_star> ::= 'Proxy-Authorization' <hcolon> 'Digest ' <d_username_sent> ', ' <d_username_ext> ', ' <d_realm_sent> ', ' <d_nonce_sent> ', ' <d_uri_sent> ', ' <d_response_sent> <cred_tail> <crlf>
<req_register_407_cred_username_star> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_username_star> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_username_star>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_username_star>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_username_star>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_username_star>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_username_star>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_username_star>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_username_star>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_username_star>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_username_star>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred_username_star>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_username_star> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_username_star> <quiet_reply>
<d_username_ext> ::= "username*=UTF-8''" <auth_user>
<exch_register_cred_break_401> ::= <exch_register_401_cred_basic> | <exch_register_401_cred_no_qop> | <exch_register_401_cred_qop_unoffered> | <exch_register_401_cred_same_cseq> | <exch_register_401_cred_uri_unquoted> | <exch_register_401_cred_cnonce_no_qop> | <exch_register_401_cred_username_star>
<exch_register_cred_break_407> ::= <exch_register_407_cred_basic> | <exch_register_407_cred_no_qop> | <exch_register_407_cred_qop_unoffered> | <exch_register_407_cred_same_cseq> | <exch_register_407_cred_uri_unquoted> | <exch_register_407_cred_cnonce_no_qop> | <exch_register_407_cred_username_star>
# END BREAKING REQUESTS 2

# END BREAKING REQUESTS
# BEGIN BREAKING REQUESTS 3 (generated by tools/gen_breakers3.py)
# C98 (RFC 3261 12.2.1.1): an in-dialog request whose CSeq repeats the previous one (it does not rise by one)
<req_options_dialog_cseq_same> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_cseq_same>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_cseq_same>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_cseq_same>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_cseq_same>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_cseq_same>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_cseq_same>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)))
<exch_options_dialog_cseq_same> ::= <TimerControl:quiet_start> <Client:req_options_dialog_cseq_same>
# C99, C101, C102 (RFC 3261 12.2.1.1): an in-dialog request whose Request-URI is not what the route set and the remote target give
<req_options_dialog_ruri> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_ruri>: <r>.<ruri_dialog> == other_ruri(dialog_ruri(dialog_response(<r>), remote_target_source(<r>)))
where forall <r> in <req_options_dialog_ruri>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_ruri>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_ruri>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_ruri>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_ruri>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
<exch_options_dialog_ruri> ::= <TimerControl:quiet_start> <Client:req_options_dialog_ruri>
# C100, C101, C103, C104 (RFC 3261 12.2.1.1): an in-dialog request whose Route fields are not the route set (a Route although the set is empty, no Route although it is not)
<req_options_dialog_route> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_route>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_route>: <r>.<route_dialog> == wrong_route_row(dialog_response(<r>))
where forall <r> in <req_options_dialog_route>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_route>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_route>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_route>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 1)
<exch_options_dialog_route> ::= <TimerControl:quiet_start> <Client:req_options_dialog_route>
<exch_dialog_break3> ::= <exch_options_dialog_cseq_same> | <exch_options_dialog_ruri> | <exch_options_dialog_route> | <exch_options_dialog_cseq_gap>
# C98 (RFC 3261 12.2.1.1): an in-dialog request whose CSeq rises by two (the numbers of a dialog are contiguous)
<req_options_dialog_cseq_gap> ::= <m_options> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_options_dialog> <h_content_length_0> <crlf>
where forall <r> in <req_options_dialog_cseq_gap>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_cseq_gap>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_options_dialog_cseq_gap>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_options_dialog_cseq_gap>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_options_dialog_cseq_gap>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_options_dialog_cseq_gap>: <r>.<h_cseq_options_dialog>.<cseq_number> == str(cseq_number(last_nonack_request(<r>)) + 2)
<exch_options_dialog_cseq_gap> ::= <TimerControl:quiet_start> <Client:req_options_dialog_cseq_gap>

# C43 (RFC 3261 8.2.2.3): an ACK for a 2xx with a Require the INVITE did not carry
<req_ack_2xx_require> ::= <m_ack> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_ack> <ack_credentials> <h_require_unknown> <ack_entity>
where forall <r> in <req_ack_2xx_require>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_ack_2xx_require>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_ack_2xx_require>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_2xx_require>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_ack_2xx_require>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_2xx_require>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
where forall <r> in <req_ack_2xx_require>: <r>.<ack_credentials> == credential_lines(last_invite(<r>))
where forall <r> in <req_ack_2xx_require>: <r>.<ack_entity> == ack_entity_text(last_invite(<r>), last_response(<r>, True, True, "INVITE"))
# C110, C114 (RFC 3261 13.2.1, 13.2.2.4): the ACK of a 2xx that carried an offer has no answer (an ACK for an INVITE with an offer is the same message, a repeated ACK)
<req_ack_2xx_no_answer> ::= <m_ack> <sp> <ruri_dialog> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <route_dialog> <h_cseq_ack> <ack_credentials> <ack_entity_none>
<ack_entity_none> ::= <h_content_length_0> <crlf>
where forall <r> in <req_ack_2xx_no_answer>: <r>.<ruri_dialog> == dialog_ruri(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_ack_2xx_no_answer>: <r>.<route_dialog> == dialog_route_row(dialog_response(<r>), remote_target_source(<r>))
where forall <r> in <req_ack_2xx_no_answer>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_2xx_no_answer>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, True, "INVITE"), "to", "t")
where forall <r> in <req_ack_2xx_no_answer>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_2xx_no_answer>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
where forall <r> in <req_ack_2xx_no_answer>: <r>.<ack_credentials> == credential_lines(last_invite(<r>))
# the valid ACK comes first (the server stops retransmitting its 2xx); the broken one repeats it with the fault
<ack_2xx_bad> ::= <Client:req_ack_2xx_require> | <Client:req_ack_2xx_no_answer>
# C42 (RFC 3261 8.2.2.3): an ACK for a non-2xx response with a Require
<req_ack_non2xx_require> ::= <m_ack> <sp> <ruri_invite> <sp> <sip_version_sent> <crlf> <h_via_copy> <h_max_forwards_sent> <h_from_dialog> <h_to_dialog> <h_call_id_dialog> <h_cseq_ack> <h_require_unknown> <route_copy> <h_content_length_0> <crlf>
where forall <r> in <req_ack_non2xx_require>: <r>.<route_copy> == route_lines(last_invite(<r>))
where forall <r> in <req_ack_non2xx_require>: <r>.<ruri_invite> == request_target(last_invite(<r>))
where forall <r> in <req_ack_non2xx_require>: <r>.<h_via_copy> == header_line(last_invite(<r>), "via", "v")
where forall <r> in <req_ack_non2xx_require>: <r>.<h_from_dialog> == header_line(last_invite(<r>), "from", "f")
where forall <r> in <req_ack_non2xx_require>: <r>.<h_to_dialog> == header_line(last_response(<r>, True, False, "INVITE"), "to", "t")
where forall <r> in <req_ack_non2xx_require>: <r>.<h_call_id_dialog> == header_line(last_invite(<r>), "call-id", "i")
where forall <r> in <req_ack_non2xx_require>: <r>.<h_cseq_ack>.<cseq_number> == str(cseq_number(last_invite(<r>)))
# C190, C193, C288, C289, F90 (RFC 3261 20, RFC 8217): a From whose bare addr-spec holds a semicolon, comma or question mark (it must be in angle brackets)
<h_from_bare_semicolon> ::= <hn_from> <hcolon> 'sip:' r'[a-z]{3,8}[;,?][a-z]{2,4}' '@' <domain_host> <semi> <tag_param_sent> <crlf>
<req_options_from_bare> ::= <m_options> <sp> <request_uri_aor_or_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_bare_semicolon> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_from_bare> ::= <TimerControl:quiet_start> <Client:req_options_from_bare> <quiet_reply>
# F90, C193 (RFC 3261 20.10, RFC 8217): a Contact whose bare addr-spec has a URI parameter (the semicolon makes it a header field parameter): the name-addr form is required
<h_contact_bare_params> ::= <hn_contact> <hcolon> 'sip:' <contact_user> '@' <client_hostport> <semi> 'transport=udp' <crlf>
<req_options_contact_bare_params> ::= <m_options> <sp> <request_uri_aor_or_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_contact_bare_params> <h_content_length_0> <crlf>
<exch_options_contact_bare_params> ::= <TimerControl:quiet_start> <Client:req_options_contact_bare_params> <quiet_reply>
# C231 (RFC 3326 2): two Reason values with the same protocol
<h_reason_dup> ::= 'Reason' <hcolon> <reason_value_sip_sent> <comma> <reason_value_sip_sent> <crlf>
<req_options_reason_dup> ::= <m_options> <sp> <request_uri_aor_or_domain> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_reason_dup> <h_content_length_0> <crlf>
<exch_options_reason_dup> ::= <TimerControl:quiet_start> <Client:req_options_reason_dup> <quiet_reply>
<exch_break3> ::= <exch_options_from_bare> | <exch_options_contact_bare_params> | <exch_options_reason_dup> | <exch_break4>

# --- multipart bodies that are sent (RFC 5621 8.2, 6.2; RFC 2046 5.1): the boundary is one constant of the run (MP_BOUNDARY), shared by the Content-Type and the delimiters
<mp_boundary_sent> ::= r'[0-9A-Za-z]{8,24}' := MP_BOUNDARY
<h_content_type_mixed> ::= <hn_content_type> <hcolon> 'multipart/mixed' <semi> 'boundary=' <mp_boundary_sent> <crlf>
<h_content_type_alternative> ::= <hn_content_type> <hcolon> 'multipart/alternative' <semi> 'boundary=' <mp_boundary_sent> <crlf>
<h_content_type_html> ::= <hn_content_type> <hcolon> 'text' <slash> 'html' <crlf>
<h_disposition_render_optional> ::= 'Content-Disposition' <hcolon> 'render' <semi> 'handling=optional' <crlf>
<h_disposition_session_optional> ::= 'Content-Disposition' <hcolon> 'session' <semi> 'handling=optional' <crlf>
<mp_delimiter_sent> ::= '--' <mp_boundary_sent> <crlf>
<mp_close_sent> ::= '--' <mp_boundary_sent> '--' <crlf>
<im_html> ::= r'<p>[A-Za-z0-9 .,!?]{1,40}</p>'
<mp_part_sdp_optional_sent> ::= <mp_delimiter_sent> <hn_content_type> <hcolon> <mp_ct_session> <crlf> <h_disposition_session_optional> <crlf> <sdp_offer> <crlf>
<mp_ct_session> ::= 'application/sdp' | 'application/xml'      # chosen by a `where` of the request (multipart_session_type)
<mp_part_text_sent> ::= <mp_delimiter_sent> <h_content_type_text> <h_disposition_render_optional> <crlf> <im_body> <crlf>
<mp_part_html_sent> ::= <mp_delimiter_sent> <h_content_type_html> <h_disposition_render_optional> <crlf> <im_html> <crlf>
<multipart_alternative_sent> ::= <mp_part_text_sent> <mp_part_html_sent> <mp_close_sent>
# MESSAGE bodies (RFC 3428) in multipart: alternative (two renderings of one text, one disposition type) and mixed (a required and an optional part). INVITE and re-INVITE use
# <sdp_offer> directly; a MESSAGE carries a session description in a multipart body only in <req_message_alt_session_dup> and <req_message_sdp_multipart>, both gated on the Accept
# fields of earlier responses (C12, accept_lacks_multipart).
<mp_part_text_required_sent> ::= <mp_delimiter_sent> <h_content_type_text> <h_disposition_render_required> <crlf> <im_body> <crlf>
<h_disposition_render_required> ::= 'Content-Disposition' <hcolon> 'render' <semi> 'handling=required' <crlf>
<multipart_mixed_sent> ::= <mp_part_text_required_sent> <mp_part_html_sent> <mp_close_sent>
<req_message_mixed> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_mixed> <h_disposition_render_optional> <h_content_length_sent> <crlf> <multipart_mixed_sent>
where forall <r> in <req_message_mixed>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_mixed_sent>)))
<req_message_multipart> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_alternative> <h_disposition_render_optional> <h_content_length_sent> <crlf> <multipart_alternative_sent>
where forall <r> in <req_message_multipart>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_alternative_sent>)))
# requests that break a mandatory requirement of the sender (RFC 5621): C256 two session parts of the same content type in a multipart/alternative; C260 a part whose
# disposition type differs from the one of the multipart/alternative body; C257 / C259 a handling parameter that is neither required nor optional
<multipart_alt_dup_sent> ::= <mp_part_sdp_optional_sent> <mp_part_sdp_optional_sent> <mp_close_sent>
<multipart_alt_disposition_sent> ::= <mp_part_text_sent> <mp_part_text_alert_sent> <mp_close_sent>
<mp_part_text_alert_sent> ::= <mp_delimiter_sent> <h_content_type_text> 'Content-Disposition' <hcolon> 'alert' <semi> 'handling=optional' <crlf> <crlf> <im_body> <crlf>
# C256 (RFC 5621 6.2): a multipart/alternative with the disposition session holds two body parts of the content type application/sdp
<req_message_alt_session_dup> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_alternative> <h_disposition_session_optional> <h_content_length_sent> <crlf> <multipart_alt_dup_sent>
where forall <r> in <req_message_alt_session_dup>: <r>..<mp_ct_session> == multipart_session_type(<r>, False)
where forall <r> in <req_message_alt_session_dup>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_alt_dup_sent>)))
# C260 (RFC 5621 8.2): a body part of a multipart/alternative with a disposition type (alert) that differs from the one of the multipart/alternative body (render)
<req_message_alt_disposition> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_alternative> <h_disposition_render_optional> <h_content_length_sent> <crlf> <multipart_alt_disposition_sent>
where forall <r> in <req_message_alt_disposition>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_alt_disposition_sent>)))
<h_disposition_handling_bad> ::= 'Content-Disposition' <hcolon> 'render' <semi> 'handling=' <handling_bad> <crlf>
<handling_bad> ::= 'maybe' | 'always' | 'none'
# C257, C259, C261 (RFC 5621 8.2): the handling parameter of a multipart body is neither required nor optional
<req_message_mp_handling> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_alternative> <h_disposition_handling_bad> <h_content_length_sent> <crlf> <multipart_alternative_sent>
where forall <r> in <req_message_mp_handling>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_alternative_sent>)))
<exch_message_alt_session_dup> ::= <TimerControl:quiet_start> <Client:req_message_alt_session_dup> <quiet_reply>
# C12 (RFC 5621 4.2): a session description in a multipart body although an earlier response showed an Accept without multipart (the spec makes no reaction mandatory: every reply or
# silence). Until a response shows such an Accept the first part is labeled application/xml (a valid MESSAGE that is no session description).
<multipart_sdp_text_sent> ::= <mp_part_sdp_optional_sent> <mp_part_text_sent> <mp_close_sent>
<req_message_sdp_multipart> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_mixed> <h_disposition_render_optional> <h_content_length_sent> <crlf> <multipart_sdp_text_sent>
where forall <r> in <req_message_sdp_multipart>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_sdp_text_sent>)))
where forall <r> in <req_message_sdp_multipart>: <r>..<mp_ct_session> == multipart_session_type(<r>, True)
<exch_message_sdp_multipart> ::= <TimerControl:quiet_start> <Client:req_message_sdp_multipart> <quiet_reply>
<exch_message_alt_disposition> ::= <TimerControl:quiet_start> <Client:req_message_alt_disposition> <quiet_reply>
<exch_message_mp_handling> ::= <TimerControl:quiet_start> <Client:req_message_mp_handling> <quiet_reply>
# C166 (RFC 3261 18.1.1): a Via header field without sent-by (the client transport must insert it)
<req_options_via_no_sent_by> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_no_sent_by> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<h_via_no_sent_by> ::= <hn_via> <hcolon> <sent_protocol_udp> <semi> <via_branch_sent> <crlf>
<exch_options_via_no_sent_by> ::= <TimerControl:quiet_start> <Client:req_options_via_no_sent_by> <quiet_reply>
# C167 (RFC 3261 18.2.1): a Via whose sent-by is a domain name, not the address the request comes from: the server adds a `received` parameter
<req_options_via_domain> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_domain> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<h_via_domain> ::= <hn_via> <hcolon> <sent_protocol_udp> <lws> <via_domain_name> ':' <client_port> <semi> <via_branch_sent> <semi> <via_rport_sent> <crlf>
<via_domain_name> ::= r'[a-z]{4,8}\.example\.org'
<exch_options_via_domain> ::= <TimerControl:quiet_start> <Client:req_options_via_domain> <quiet_reply>
<exch_break4> ::= <exch_break5> | <exch_message_alt_session_dup> | <exch_message_sdp_multipart> | <exch_message_alt_disposition> | <exch_message_mp_handling> | <exch_options_to_tag> | <exch_options_via_no_sent_by> | <exch_options_via_domain>

# C71 (RFC 3261 10.2): a REGISTER under the same Call-ID whose CSeq rises by two (it must rise by one)
<req_register_cseq_gap> ::= <req_register_head> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_gap> <h_contact_bound> <h_content_length_0> <crlf>
where forall <r> in <req_register_cseq_gap>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_cseq_gap>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_cseq_gap>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_cseq_gap>: <r>.<h_cseq_register_gap>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 2)
where forall <r> in <req_register_cseq_gap>: <r>.<h_contact_bound> == contact_lines_expires(last_sent(<r>, "REGISTER"), "1800")
<h_cseq_register_gap> ::= 'CSeq' <hcolon> <cseq_number> <lws> <m_register> <crlf>
<exch_register_cseq_gap> ::= <TimerControl:quiet_start> <Client:req_register_cseq_gap> <quiet_reply>
# C16 (RFC 3261 8.1.1.2): a request outside a dialog whose To header field carries a tag
<req_options_to_tag> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_tagged> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<h_to_tagged> ::= <hn_to> <hcolon> <name_addr_aor> <semi> <tag_param_sent> <crlf>
<exch_options_to_tag> ::= <TimerControl:quiet_start> <Client:req_options_to_tag> <quiet_reply>
# C19 and C26 (RFC 3261 8.1.1.6, 8.1.1.7): a new request after an earlier one that repeats its Call-ID (a new transaction of another method / CSeq under the same Call-ID is the
# method-specific case of REGISTER only) or its Via branch (the branch must be unique for every request); each is sent after an OPTIONS exchange (<exch_options>), the request it copies
<req_options_callid_reused> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_reused> <h_cseq_options> <h_content_length_0> <crlf>
<h_call_id_reused> ::= <h_call_id>
where forall <r> in <req_options_callid_reused>: <r>.<h_call_id_reused> == header_line(last_client_request(<r>), "call-id", "i")
<req_options_branch_reused> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_reused> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<h_via_reused> ::= <h_via>
where forall <r> in <req_options_branch_reused>: <r>.<h_via_reused> == header_line(last_client_request(<r>), "via", "v")
<exch_options_callid_reused> ::= <TimerControl:quiet_start> <Client:req_options_callid_reused> <quiet_reply>
<exch_options_branch_reused> ::= <TimerControl:quiet_start> <Client:req_options_branch_reused> <quiet_reply>
# a header of credentials that is no Digest (C209), and a stale nonce (F81)
<basic_cred> ::= r'[A-Za-z0-9+/]{8,32}={0,2}'
<h_resent_line> ::= r'[A-Za-z\-]+[ \t]*:[\x20-\x7e]+' <crlf>
<h_authorization_basic> ::= 'Authorization' <hcolon> 'Basic ' <basic_cred> <crlf>
# C209 (RFC 3261 22): credentials with the Basic scheme (answer to a 401)
<req_register_401_cred_basic> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_basic> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_basic>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_basic>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_basic>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_basic>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_basic>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
<exch_register_401_cred_basic> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_basic> <quiet_reply>
# C224 (RFC 3261 22.4): credentials without qop (and so without cnonce and nc) although the challenge offered qop (answer to a 401)
<req_register_401_cred_no_qop> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_no_qop>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_no_qop>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_no_qop>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_no_qop>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_no_qop>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_no_qop>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_no_qop>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_no_qop>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_no_qop>: <r>..<cred_tail> == credential_tail_without_qop(last_challenge(<r>))
where forall <r> in <req_register_401_cred_no_qop>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_no_qop>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_no_qop> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_no_qop> <quiet_reply>
# C299 (RFC 7616 3.4): credentials with a qop value the challenge did not offer (answer to a 401)
<req_register_401_cred_qop_unoffered> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>..<cred_tail> == credential_tail_other_qop(last_challenge(<r>))
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_qop_unoffered>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_qop_unoffered> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_qop_unoffered> <quiet_reply>
# F81 (RFC 7616 3.3): credentials with a nonce the server no longer accepts (answer to a 401); a challenge with stale=true in reply leads back to the challenged state
<req_register_401_cred_stale> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_stale>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_stale>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_stale>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_stale>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_stale>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_stale>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_401_cred_stale>: <r>..<cred_nonce> == other_nonce(challenge_param(last_challenge(<r>), "nonce"))
where forall <r> in <req_register_401_cred_stale>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_401_cred_stale>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_401_cred_stale>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_401_cred_stale>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_401_cred_stale> ::= <Client:req_register_401_cred_stale> <ni_wait>* (<exch_register_401_cred_stale_rechallenge> <state_register_challenged_401> | <exch_register_401_cred_stale_final> <state_idle>)
<exch_register_401_cred_stale_rechallenge> ::= <Server:resp_401_ninv>
<exch_register_401_cred_stale_final> ::= <Server:resp_final_nochallenge>
# C215 (RFC 3261 22.1): the credentials the server just rejected are sent again (a new request with the same Authorization field)
<h_authorization_resent> ::= <h_resent_line>
<req_register_401_cred_resent> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_authorization_resent> <h_content_length_0> <crlf>
where forall <r> in <req_register_401_cred_resent>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_401_cred_resent>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_401_cred_resent>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_401_cred_resent>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_401_cred_resent>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_401_cred_resent>: <r>.<h_authorization_resent> == header_line(last_sent(<r>, "REGISTER"), "authorization")
<exch_register_401_cred_resent> ::= <TimerControl:quiet_start> <Client:req_register_401_cred_resent> <quiet_reply>
<state_register_rejected_401> ::= <exch_register_401_cred_resent> <state_idle> | <state_idle>
<h_proxy_authorization_basic> ::= 'Proxy-Authorization' <hcolon> 'Basic ' <basic_cred> <crlf>
# C209 (RFC 3261 22): credentials with the Basic scheme (answer to a 407)
<req_register_407_cred_basic> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_basic> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_basic>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_basic>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_basic>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_basic>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_basic>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
<exch_register_407_cred_basic> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_basic> <quiet_reply>
# C224 (RFC 3261 22.4): credentials without qop (and so without cnonce and nc) although the challenge offered qop (answer to a 407)
<req_register_407_cred_no_qop> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_no_qop>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_no_qop>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_no_qop>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_no_qop>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_no_qop>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_no_qop>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_no_qop>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_no_qop>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_no_qop>: <r>..<cred_tail> == credential_tail_without_qop(last_challenge(<r>))
where forall <r> in <req_register_407_cred_no_qop>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_no_qop>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_no_qop> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_no_qop> <quiet_reply>
# C299 (RFC 7616 3.4): credentials with a qop value the challenge did not offer (answer to a 407)
<req_register_407_cred_qop_unoffered> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>..<cred_nonce> == challenge_param(last_challenge(<r>), "nonce")
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>..<cred_tail> == credential_tail_other_qop(last_challenge(<r>))
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_qop_unoffered>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_qop_unoffered> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_qop_unoffered> <quiet_reply>
# F81 (RFC 7616 3.3): credentials with a nonce the server no longer accepts (answer to a 407); a challenge with stale=true in reply leads back to the challenged state
<req_register_407_cred_stale> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_sent> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_stale>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_stale>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_stale>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_stale>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_stale>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_stale>: <r>..<cred_realm> == challenge_param(last_challenge(<r>), "realm")
where forall <r> in <req_register_407_cred_stale>: <r>..<cred_nonce> == other_nonce(challenge_param(last_challenge(<r>), "nonce"))
where forall <r> in <req_register_407_cred_stale>: <r>..<cred_uri> == request_target(str(<r>))
where forall <r> in <req_register_407_cred_stale>: <r>..<cred_tail> == credential_tail(last_challenge(<r>))
where forall <r> in <req_register_407_cred_stale>: <r>..<d_username_sent> == username_field(last_challenge(<r>), SIP_AUTH_USER)
where forall <r> in <req_register_407_cred_stale>: <r>..<cred_response> == credential_response(str(<r>), SIP_AUTH_USER, SIP_AUTH_PASSWORD, "REGISTER", last_challenge(<r>))
<exch_register_407_cred_stale> ::= <Client:req_register_407_cred_stale> <ni_wait>* (<exch_register_407_cred_stale_rechallenge> <state_register_challenged_407> | <exch_register_407_cred_stale_final> <state_idle>)
<exch_register_407_cred_stale_rechallenge> ::= <Server:resp_407_ninv>
<exch_register_407_cred_stale_final> ::= <Server:resp_final_nochallenge>
# C215 (RFC 3261 22.1): the credentials the server just rejected are sent again (a new request with the same Proxy-Authorization field)
<h_proxy_authorization_resent> ::= <h_resent_line>
<req_register_407_cred_resent> ::= <m_register> <sp> <ruri_cred> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_cred> <h_to_cred> <h_call_id_cred> <h_cseq_register_next> <h_contact_client_expires> <h_proxy_authorization_resent> <h_content_length_0> <crlf>
where forall <r> in <req_register_407_cred_resent>: <r>.<ruri_cred> == request_target(last_sent(<r>, "REGISTER"))
where forall <r> in <req_register_407_cred_resent>: <r>.<h_from_cred> == header_line(last_sent(<r>, "REGISTER"), "from", "f")
where forall <r> in <req_register_407_cred_resent>: <r>.<h_to_cred> == header_line(last_sent(<r>, "REGISTER"), "to", "t")
where forall <r> in <req_register_407_cred_resent>: <r>.<h_call_id_cred> == header_line(last_sent(<r>, "REGISTER"), "call-id", "i")
where forall <r> in <req_register_407_cred_resent>: <r>.<h_cseq_register_next>.<cseq_number> == str(cseq_number(last_sent(<r>, "REGISTER")) + 1)
where forall <r> in <req_register_407_cred_resent>: <r>.<h_proxy_authorization_resent> == header_line(last_sent(<r>, "REGISTER"), "proxy-authorization")
<exch_register_407_cred_resent> ::= <TimerControl:quiet_start> <Client:req_register_407_cred_resent> <quiet_reply>
<state_register_rejected_407> ::= <exch_register_407_cred_resent> <state_idle> | <state_idle>
# END BREAKING REQUESTS 3

# BEGIN BREAKING REQUESTS 5 (turn 4)
# C191 (RFC 3261 20.5): an Allow header field that lists INVITE but neither ACK nor CANCEL
<h_allow_no_ack> ::= 'Allow' <hcolon> <m_invite> <comma> <m_options> <crlf>
<req_options_allow_no_ack> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_allow_no_ack> <h_content_length_0> <crlf>
<exch_options_allow_no_ack> ::= <TimerControl:quiet_start> <Client:req_options_allow_no_ack> <quiet_reply>
# C179 (RFC 3261 19.1.2): reserved characters (; , @) in the value of a URI header field are not escaped
<sip_uri_hdr_reserved> ::= <sip_uri_aor> '?Subject=a;b,c@d'
<req_options_ruri_hdr_reserved> ::= <m_options> <sp> <sip_uri_hdr_reserved> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_hdr_reserved> ::= <TimerControl:quiet_start> <Client:req_options_ruri_hdr_reserved> <quiet_reply>
# C250 (RFC 3428 5): a Route header field with an IM URI
<h_route_im> ::= 'Route' <hcolon> '<im:' <aor_user> '@' <domain_host> '>' <crlf>
<req_options_route_im> ::= <m_options> <sp> <sip_uri_aor> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_route_im> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_route_im> ::= <TimerControl:quiet_start> <Client:req_options_route_im> <quiet_reply>
# F59, F65 (RFC 3261 16.3, 21.4.14): a Request-URI whose scheme the server does not support (a proxy answers 416)
<sip_uri_unsupported_scheme> ::= 'http://' <domain_host> '/x'
<req_options_ruri_unsupported_scheme> ::= <m_options> <sp> <sip_uri_unsupported_scheme> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_aor> <h_call_id_sent> <h_cseq_options> <h_content_length_0> <crlf>
<exch_options_ruri_unsupported_scheme> ::= <TimerControl:quiet_start> <Client:req_options_ruri_unsupported_scheme> <quiet_reply>
# C257 (RFC 5621 8.2): the handling parameter of a multipart/mixed body is neither required nor optional
<req_message_mixed_handling> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_mixed> <h_disposition_handling_bad> <h_content_length_sent> <crlf> <multipart_mixed_sent>
where forall <r> in <req_message_mixed_handling>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_mixed_sent>)))
<exch_message_mixed_handling> ::= <TimerControl:quiet_start> <Client:req_message_mixed_handling> <quiet_reply>
# C258 (RFC 5621 8.2): a top-level part of a multipart/mixed body without a handling parameter
<mp_part_text_nohandling_sent> ::= <mp_delimiter_sent> <h_content_type_text> <crlf> <im_body> <crlf>
<multipart_mixed_part_bad_sent> ::= <mp_part_text_nohandling_sent> <mp_part_html_sent> <mp_close_sent>
<req_message_mixed_part_handling> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_mixed> <h_disposition_render_optional> <h_content_length_sent> <crlf> <multipart_mixed_part_bad_sent>
where forall <r> in <req_message_mixed_part_handling>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_mixed_part_bad_sent>)))
<exch_message_mixed_part_handling> ::= <TimerControl:quiet_start> <Client:req_message_mixed_part_handling> <quiet_reply>
# C262 (RFC 5621 9.2): a body part that refers (cid:) to a body part that appears before it
<h_content_id_a> ::= 'Content-ID' <hcolon> '<a1@example.com>' <crlf>
<mp_part_cid_target_sent> ::= <mp_delimiter_sent> <h_content_id_a> <h_content_type_text> <h_disposition_render_optional> <crlf> <im_body> <crlf>
<mp_part_cid_ref_sent> ::= <mp_delimiter_sent> <h_content_type_text> <h_disposition_render_optional> <crlf> 'see cid:a1@example.com' <crlf>
<multipart_mixed_backref_sent> ::= <mp_part_cid_target_sent> <mp_part_cid_ref_sent> <mp_close_sent>
<req_message_backref> ::= <m_message> <sp> <sip_uri_callee> <sp> <sip_version_sent> <crlf> <h_via_sent> <h_max_forwards_sent> <h_from_aor> <h_to_callee> <h_call_id_sent> <h_cseq_message> <h_content_type_mixed> <h_disposition_render_optional> <h_content_length_sent> <crlf> <multipart_mixed_backref_sent>
where forall <r> in <req_message_backref>: <r>.<h_content_length_sent>.<cl_value> == str(len(bytes(<r>.<multipart_mixed_backref_sent>)))
<exch_message_backref> ::= <TimerControl:quiet_start> <Client:req_message_backref> <quiet_reply>
<exch_break5> ::= <exch_options_allow_no_ack> | <exch_options_ruri_hdr_reserved> | <exch_options_route_im> | <exch_options_ruri_unsupported_scheme> | <exch_message_mixed_handling> | <exch_message_mixed_part_handling> | <exch_message_backref>
# END BREAKING REQUESTS 5

# ===================================================================================================
# CHECKS ON RECEIVED MESSAGES (only mandatory requirements of RFC 3261; a violation ends the session)
# ===================================================================================================
where forall <t> in <message_tail>: check_echo_request(<t>)
where forall <t> in <message_tail>: check_echo_cseq(<t>)
where forall <t> in <message_tail>: check_echo_from(<t>)
where forall <t> in <message_tail>: check_echo_to(<t>)
where forall <t> in <message_tail>: check_echo_via(<t>)
where forall <t> in <message_tail>: check_unsupported_media(<t>)
where forall <t> in <message_tail>: check_status_fields(<t>)
where forall <t> in <message_tail>: check_timestamp(<t>)
where forall <t> in <message_tail>: check_dialog_response(<t>)
where forall <t> in <message_tail>: check_register_response(<t>)
where forall <t> in <message_tail>: check_challenge(<t>)
where forall <t> in <message_tail>: check_rport(<t>)
where forall <v> in <via_parm_rport_unreceived>: tolerated("rport_without_received") or via_rport_request_valued(<v>)
where forall <t> in <message_tail>: check_content_encoding(<t>)
where forall <t> in <message_tail>: check_redirect(<t>)
where forall <t> in <message_tail>: check_remote_target(<t>)
where forall <t> in <message_tail>: check_generic(<t>)
where forall <t> in <message_tail>: check_multipart(<t>)
where forall <t> in <message_tail_inv>: check_echo_request(<t>)
where forall <t> in <message_tail_ninv>: check_echo_request(<t>)
where forall <t> in <message_tail_inv>: check_echo_cseq(<t>)
where forall <t> in <message_tail_ninv>: check_echo_cseq(<t>)
where forall <t> in <message_tail_inv>: check_echo_from(<t>)
where forall <t> in <message_tail_ninv>: check_echo_from(<t>)
where forall <t> in <message_tail_inv>: check_echo_to(<t>)
where forall <t> in <message_tail_ninv>: check_echo_to(<t>)
where forall <t> in <message_tail_inv>: check_echo_via(<t>)
where forall <t> in <message_tail_ninv>: check_echo_via(<t>)
where forall <t> in <message_tail_inv>: check_unsupported_media(<t>)
where forall <t> in <message_tail_ninv>: check_unsupported_media(<t>)
where forall <t> in <message_tail_inv>: check_status_fields(<t>)
where forall <t> in <message_tail_ninv>: check_status_fields(<t>)
where forall <t> in <message_tail_inv>: check_timestamp(<t>)
where forall <t> in <message_tail_ninv>: check_timestamp(<t>)
where forall <t> in <message_tail_inv>: check_dialog_response(<t>)
where forall <t> in <message_tail_ninv>: check_dialog_response(<t>)
where forall <t> in <message_tail_inv>: check_register_response(<t>)
where forall <t> in <message_tail_ninv>: check_register_response(<t>)
where forall <t> in <message_tail_inv>: check_challenge(<t>)
where forall <t> in <message_tail_ninv>: check_challenge(<t>)
where forall <t> in <message_tail_inv>: check_rport(<t>)
where forall <t> in <message_tail_ninv>: check_rport(<t>)
where forall <t> in <message_tail_inv>: check_content_encoding(<t>)
where forall <t> in <message_tail_ninv>: check_content_encoding(<t>)
where forall <t> in <message_tail_inv>: check_redirect(<t>)
where forall <t> in <message_tail_ninv>: check_redirect(<t>)
where forall <t> in <message_tail_inv>: check_remote_target(<t>)
where forall <t> in <message_tail_ninv>: check_remote_target(<t>)
where forall <t> in <message_tail_inv>: check_generic(<t>)
where forall <t> in <message_tail_ninv>: check_generic(<t>)
where forall <t> in <message_tail_inv>: check_multipart(<t>)
where forall <t> in <message_tail_ninv>: check_multipart(<t>)
where forall <s> in <sdp_session>: sdp_ok_in_message(<s>)
where forall <u> in <sip_uri>: unique_uri_parameters(str(<u>))
where forall <u> in <sips_uri>: unique_uri_parameters(str(<u>))
where forall <u> in <tel_uri>: tel_uri_ok(str(<u>))
where forall <v> in <sip_version>: str(<v>) in ("SIP/2.0", "sip/2.0")  # [PFB-SIP-T3] see README.md

