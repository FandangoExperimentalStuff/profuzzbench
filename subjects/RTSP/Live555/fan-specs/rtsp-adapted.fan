# RTSP 1.0 (RFC 2326, with errata) - SDP bodies (RFC 8866), URIs (RFC 3986), HTTP syntax (RFC 9110/9112),
# Basic/Digest authentication (RFC 7617/7616).  Fandango plays "Client"; "Server" is the system under test.

# ===================================================================================================
# TEST SETUP: everything the test setup decides. Each value is read from an environment variable.
# ===================================================================================================
import os
import socket
import threading
import time
import random
import re
import base64
import hashlib

HOST = os.environ.get("RTSP_HOST", "127.0.0.1")                  # authority of request URLs
PORT = os.environ.get("RTSP_PORT", "8554")
# Targets the server setup offers (URL paths of presentations); each session picks one of them.
PATHS = [p for p in os.environ.get("RTSP_PATHS", "/stream").split(",") if p]
# Targets no server offers (answered with a refusal); each session picks one of them.
MISSING_PATHS = [p for p in os.environ.get("RTSP_MISSING_PATHS", "/nonexistent").split(",") if p]
# Targets a client may publish to (ANNOUNCE / RECORD); each session picks one of them.
RECORD_PATHS = [p for p in os.environ.get("RTSP_RECORD_PATHS", "/record").split(",") if p]
# Credentials the servers are configured with (none of the tested setups requires them).
USER = os.environ.get("RTSP_USER", "user")
PASSWORD = os.environ.get("RTSP_PASSWORD", "pass")
# Names of tolerated server deviations (see tolerances.json); empty by default.
TOLERATED = os.environ.get("TOLERATED", "")


def tolerated(name):
    return name in [t.strip() for t in TOLERATED.split(",") if t.strip()]


# ===================================================================================================
# Python helpers: session-local counters, targets, navigation in the derivation tree
# ===================================================================================================
class SessionState:
    wrong = None
    cseq = 0
    path = None
    missing = None
    record = None


def session_path():
    if SessionState.path is None:
        SessionState.path = random.choice(PATHS)
    return SessionState.path


def session_missing_path():
    if SessionState.missing is None:
        SessionState.missing = random.choice(MISSING_PATHS)
    return SessionState.missing


def record_uri():
    """URL of the presentation the session publishes to: the configured authority and the session's record path."""
    return "rtsp://%s:%s%s" % (HOST, PORT, session_record_path())


def session_record_path():
    if SessionState.record is None:
        SessionState.record = random.choice(RECORD_PATHS)
    return SessionState.record


def next_cseq():
    SessionState.cseq += 1
    return str(SessionState.cseq)


def reset_session():
    SessionState.cseq = 0
    SessionState.path = None
    SessionState.missing = None
    SessionState.record = None
    SessionState.wrong = None


def random_port():
    """An even UDP port number for the RTP stream of a transport offer (12.39)."""
    return str(random.randrange(10000, 60000, 2))


def random_channel():
    """An even interleaved channel number (10.12)."""
    return str(random.randrange(0, 250, 2))


def random_ttl():
    """A multicast time-to-live (12.39, 0..255)."""
    return str(random.randint(1, 255))


def random_layers():
    """A number of multicast layers (12.39)."""
    return str(random.randint(1, 3))


def unique_conference_id():
    """9.3: a conference identifier MUST be globally unique."""
    import uuid
    return "%s@%s" % (uuid.uuid4().hex[:20], HOST)


def require_ok(x):
    """12.32: a response to a request with a Require header names the options it does not support in an Unsupported
    header (negative acknowledgement): a 551 lists at least one required tag and only required tags."""
    if count_of(x, "code_551") == 0:
        return True
    required = set()
    for r in _trees(x, "hdr_require", root=False):
        required.update(t.strip() for t in str(r).split(":", 1)[1].split(","))
    listed = set()
    for u in _trees(x, "rh_unsupported", root=False):
        listed.update(t.strip() for t in str(u).split(":", 1)[1].split(","))
    return bool(listed) and listed <= required


def range_npt_ok(x):
    """12.29: a server that supports the Range header understands the NPT format.  Support is shown by an earlier
    response of the session that carried a Range header; after that a PLAY whose only parameter is a Range of one NPT
    specification (read from the request) is not refused as not understood (400, 451): a refusal of Scale, Speed, a list
    with other formats or a time parameter says nothing about NPT."""
    reqs = _trees(x, "req_play_range", root=False)
    if not reqs or not trees_before(x, "rh_range"):
        return True
    m = re.search(r"Range: ([^\r\n]*)", str(reqs[0]))
    if not m or "," in m.group(1) or ";" in m.group(1) or not re.match(r"(npt=)?[-0-9.:nw]", m.group(1)):
        return True
    if re.match(r"(clock|smpte)", m.group(1)):
        return True
    return count_of(x, "code_400") + count_of(x, "code_451") == 0


def scale_ok(x):
    """12.34: the response to a request with Scale MUST contain the actual scale value.  Support for Scale is shown by an
    earlier response of the session that carried a Scale header."""
    if not (_trees(x, "hdr_scale", root=False) and count_of(x, "reply_ok") and trees_before(x, "rh_scale")):
        return True
    return count_of(x, "rh_scale") > 0


def _set_parameter_exchanges(x):
    out = []
    for name in ("xchg_set_parameter_init_keep", "xchg_set_parameter_session_keep"):
        out.extend(e for e in trees_before(x, name))
    return out


def _body_lines(node):
    return [str(l) for l in _trees(node, "param_line_sent", root=False)]


def _set_parameter_uri(node):
    """Request-URI of the SET_PARAMETER request of an exchange (or of the request itself)."""
    m = re.search(r"SET_PARAMETER (\S+) RTSP", str(node))
    return m.group(1) if m else ""


def set_parameter_repeat_ok(x):
    """10.9: a server MUST allow the same parameter to be set repeatedly to the same value, and a SET_PARAMETER with
    several parameters is acted upon only if all can be set.  A parameter belongs to the presentation or stream the
    Request-URI names, so both are checked per Request-URI against earlier exchanges of the session:
    - a body a 2xx answer accepted earlier for this URI is answered 2xx again;
    - a request with several parameters, one of which an earlier single-parameter request to the same URI had refused,
      is not answered 2xx."""
    lines = _body_lines(x)
    uri = _set_parameter_uri(x)
    ok = count_of(x, "reply_ok") > 0
    accepted, refused = set(), set()
    for e in _set_parameter_exchanges(x):
        if _set_parameter_uri(e) != uri:
            continue
        ls = _body_lines(e)
        if count_of(e, "reply_ok"):
            accepted.add(tuple(ls))
        elif len(ls) == 1:
            refused.add(ls[0])
    if tuple(lines) in accepted and not ok:
        return False
    if len(lines) > 1 and ok and any(l in refused for l in lines):
        return False
    return True


def repeat_body(node):
    """Body of the earlier SET_PARAMETER to the same Request-URI that was answered 2xx (so it is set again to the same
    value), else the body of the latest earlier SET_PARAMETER to that URI, with a further parameter so that several
    parameters are set at once (10.9)."""
    uri = _set_parameter_uri(node)
    earlier = [e for e in _set_parameter_exchanges(node) if _set_parameter_uri(e) == uri]
    for e in reversed(earlier):
        if count_of(e, "reply_ok"):
            return "".join(_body_lines(e))
    for e in reversed(earlier):
        ls = _body_lines(e)
        if ls:
            return "".join(ls[:3]) + "extra_param\r\n"
    return "first_param: 1\r\nsecond_param: 2\r\n"


def has_reply(x):
    """True once the exchange `x` holds a reply of the server.  While Fandango builds the request the exchange holds none: a
    check of the reply must not fail then, or the request could never be built."""
    return any(count_of(x, n[1:-1]) for n in REPLY_NODES)


def timestamp_echo_ok(x):
    """12.38: the server MUST echo the exact Timestamp value of the request (optionally followed by a delay)."""
    sent = _trees(x, "hdr_timestamp", root=False)
    if not sent or not has_reply(x):
        return True
    value = str(sent[0]).split(":", 1)[1].strip()
    if tolerated("timestamp_not_echoed") and not _trees(x, "rh_timestamp", root=False):  # [PFB-RTSP-T3] see README.md
        return True  # [PFB-RTSP-T3] see README.md
    for g in _trees(x, "rh_timestamp", root=False):
        got = str(g).split(":", 1)[1].strip()
        if got == value or got.startswith(value + " "):
            return True
    return False


def describe_ok(x):
    """10.2: a 200 response to DESCRIBE carries a description; an SDP one carries the media initialization information
    (C.1: at least one media section); a description of another type (Accept lists rtsl, mheg) is opaque."""
    if count_of(x, "code_200") == 0:
        return True
    if count_of(x, "rh_ct_sdp"):
        return count_of(x, "sdp_media") >= 1
    return count_of(x, "rh_ct_other") + count_of(x, "rh_ct_params") > 0


def trees_before(node, name):
    """Nodes named `name` that come before `node` in the session tree (earlier messages of the session)."""
    symbol = NonTerminal("<%s>" % name)
    found, stack = [], [node.get_root()]
    while stack:
        n = stack.pop()
        if n is node:
            break
        if n.symbol.is_non_terminal and n.symbol == symbol:
            found.append(n)
        stack.extend(reversed(n.children))
    return found


def extension_ok(x):
    """10: a server that does not support a method MUST answer 501.  Whether the server supports the extension method
    is shown only by an earlier Public header of the session that does not list it (12.28); until then every reply is
    accepted."""
    method = re.match(r"(\S+)", str(x))
    publics = trees_before(x, "rh_public")
    if not method or not publics:
        return True
    listed = [t.strip() for t in re.split(r"[,\s]+", str(publics[-1]).split(":", 1)[1]) if t.strip()]
    if method.group(1) in listed or not has_reply(x):
        return True
    if tolerated("unsupported_method_405") and count_of(x, "code_405") > 0:  # [PFB-RTSP-T4] see README.md
        return True  # [PFB-RTSP-T4] see README.md
    return count_of(x, "code_501") > 0


def body_len(tail):
    """Octets after the header lines of a message tail (headers, empty line, body)."""
    t = str(tail)
    return len(t.split("\r\n\r\n", 1)[1]) if "\r\n\r\n" in t else 0


def srv_cseq(exchange):
    """CSeq of the request a server sent (the first CSeq of the exchange)."""
    c = _trees(exchange, "cseq_resp_value", root=False)
    return str(c[0]) if c else "0"


def etag_of(node):
    """The entity tag the server announced in an a=etag attribute (C.1.8) before this message, or "*"."""
    tags = [str(a) for a in trees_before(node, "sdp_attr_other") if str(a).startswith("etag:")]
    return tags[-1].split(":", 1)[1].strip() if tags else "*"


def _transport_class(spec):
    """(profile with lower transport, cast) of one transport-spec (12.39): RTP/AVP without lower transport is UDP."""
    parts = [p.strip() for p in spec.strip().split(";")]
    ident = parts[0].upper()
    if ident == "RTP/AVP/UDP":
        ident = "RTP/AVP"
    cast = "unicast" if "unicast" in [p.lower() for p in parts[1:]] else "multicast"   # 12.39: the default is multicast
    return ident, cast


def transport_choice_ok(x):
    """12.39: the server MUST return a single option which was actually chosen from the offered transport-specs."""
    sent = re.search(r"Transport: ([^\r\n]*)", str(x))
    got = _trees(x, "rh_transport", root=False)
    if not sent or not got:
        return True
    offered = {_transport_class(o) for o in sent.group(1).split(",")}
    chosen = _transport_class(str(got[0]).split(":", 1)[1].strip())
    if tolerated("multicast_answered_unicast") and chosen[1] == "unicast" and (chosen[0], "multicast") in offered:  # [PFB-RTSP-T1] see README.md
        return True  # [PFB-RTSP-T1] see README.md
    return chosen in offered


def has_one(node, name):
    return count_of(node, name) == 1


# every exchange that holds the reply to a SETUP (2xx): the SETUP of the described stream, of the stream in Ready, the first SETUP of
# a session, the SETUP for recording, the SETUP pipelined with a PLAY (answered 2xx, whatever follows: PLAY refused, redirected or the
# connection closed), the SETUP with a zero Blocksize and the SETUPs that name a session in their Session header (also when the
# server may refuse them: <keep_reply>)
SETUP_EXCHANGES = frozenset(["<xchg_setup_ok>", "<xchg_setup_init_ok>", "<xchg_setup_after_describe_ok>", "<xchg_setup_record_ok>",
                             "<xchg_setup_before_play_ok>", "<xchg_setup_session_ok>", "<xchg_setup_record_session_ok>",
                             "<xchg_setup_stale_ok>", "<xchg_setup_stale_keep>", "<xchg_blocksize_zero>", "<xchg_setup_before_play>",
                             "<xchg_setup_before_play_redirect>", "<xchg_setup_before_play_closed_after_reply>"])


def _first_reply(x):
    """The reply message of the first request of exchange `x` (the exchange of a SETUP pipelined with a PLAY holds two replies)."""
    stack = [x]
    while stack:
        n = stack.pop()
        if n.symbol.is_non_terminal and str(n.symbol) in ("<reply_ok>", "<reply_keep>", "<reply_redirect>", "<reply_error>"):
            return n
        stack.extend(reversed(n.children))
    return None


def _setup_session_start(x):
    """(URL, session id) of the user session that the SETUP opening exchange `x` started, or None: the request has no Session
    header, or its reply carries another id than the one the request names (a SETUP that names the session it extends gets that
    session's own id back and starts none)."""
    reply = _first_reply(x)
    ids = _trees(reply, "rh_session_id", root=False) if reply is not None else []
    head = str(x).split("\r\n\r\n", 1)[0]
    m = re.match(r"SETUP (\S+)", head)
    if not ids or not m:
        return None
    named = re.search(r"(?im)^Session:[ \t]*([^;\r\n]*)", head)
    sid = str(ids[0]).strip()
    if named and named.group(1).strip() == sid:
        return None
    return m.group(1), sid


def setup_session_unique(x):
    """12.37: multiple user sessions for the same URL from the same client MUST use different session identifiers: the Session
    id of the reply to a SETUP that starts a user session differs from the id of every earlier session started for the same URL,
    whatever exchange carried the SETUP (SETUP_EXCHANGES)."""
    cur = _setup_session_start(x)
    if cur is None:
        return True
    if tolerated("session_id_fixed") and cur[1] == "000022B8":  # [PFB-RTSP-T5] see README.md
        return True  # [PFB-RTSP-T5] see README.md
    stack = [x.get_root()]
    while stack:
        n = stack.pop()
        if n is x:
            break
        if n.symbol.is_non_terminal and str(n.symbol) in SETUP_EXCHANGES and _setup_session_start(n) == cur:
            return False
        stack.extend(reversed(n.children))
    return True


def sdp_ok(s):
    """8866 5.7: a connection field is present in every media description or at the session level; RFC 2326 C.2/C.3:
    with several media sections each has its own a=control."""
    media = [m for m in s.children if str(m.symbol) == "<sdp_media>"]
    session_level_conn = any(str(c.symbol) == "<sdp_conn>" for c in s.children)
    for m in media:
        if not session_level_conn and count_of(m, "sdp_conn") == 0:
            return False
        if len(media) > 1 and count_of(m, "sdp_attr_control") == 0:
            return False
    return True


def basic_token(user, password):
    return base64.b64encode(("%s:%s" % (user, password)).encode()).decode()


def basic_token_wrong(wrong_user):
    """A user name (or password) the server is not configured with, with the other value as configured."""
    wrong = "x" + hashlib.md5(os.urandom(8)).hexdigest()[:8]
    return basic_token(wrong, PASSWORD) if wrong_user else basic_token(USER, wrong)


def describe_uri():
    return "rtsp://%s:%s%s" % (HOST, PORT, session_path())


def _digest_hash(algorithm):
    base = algorithm.upper().replace("-SESS", "")
    if base == "SHA-256":
        return lambda s: hashlib.sha256(s.encode()).hexdigest()
    if base == "SHA-512-256":
        return lambda s: hashlib.new("sha512_256", s.encode()).hexdigest()
    return lambda s: hashlib.md5(s.encode()).hexdigest()


def digest_cnonce():
    """The cnonce of a Digest response: derived from the server's nonce, so that the response and the header agree."""
    return hashlib.md5((History.challenge.get("nonce", "0") + "cnonce").encode()).hexdigest()[:16]


def digest_response(qop, user=None, password=None):
    """RFC 7616 3.4.1 request-digest of a DESCRIBE for describe_uri(): qop is "" (RFC 2069 form), "auth" or "auth-int"
    (the DESCRIBE has no body: H("") for the entity)."""
    c = History.challenge
    algorithm = c.get("algorithm", "MD5")
    h = _digest_hash(algorithm)
    realm, nonce = c.get("realm", "rtsp"), c.get("nonce", "0")
    user = USER if user is None else user
    password = PASSWORD if password is None else password
    cnonce = digest_cnonce()
    ha1 = h("%s:%s:%s" % (user, realm, password))
    if algorithm.upper().endswith("-SESS"):
        ha1 = h("%s:%s:%s" % (ha1, nonce, cnonce))
    a2 = "DESCRIBE:%s" % describe_uri()
    if qop == "auth-int":
        a2 += ":" + h("")
    ha2 = h(a2)
    if qop:
        return h("%s:%s:00000001:%s:%s:%s" % (ha1, nonce, cnonce, qop, ha2))
    return h("%s:%s:%s" % (ha1, nonce, ha2))


def digest_wrong_user():
    """A user name the server is not configured with (one per session)."""
    if SessionState.wrong is None:
        SessionState.wrong = "x" + hashlib.md5(os.urandom(8)).hexdigest()[:8]
    return SessionState.wrong


def digest_response_wrong_user():
    return digest_response("auth", user=digest_wrong_user())


def digest_response_wrong_password():
    return digest_response("auth", password=digest_wrong_user())


def digest_userhash():
    c = History.challenge
    return _digest_hash(c.get("algorithm", "MD5"))("%s:%s" % (USER, c.get("realm", "rtsp")))


def digest_userhash_wrong():
    """The user hash of a user name the server is not configured with (3.4.4: H(username ":" realm))."""
    c = History.challenge
    return _digest_hash(c.get("algorithm", "MD5"))("%s:%s" % (digest_wrong_user(), c.get("realm", "rtsp")))


class History:
    challenge = {}              # parameters of the latest Digest challenge received
    current_session = None      # Session id received in this connection
    previous_session = None     # Session id of the previous connection (stale for the server after its restart)


def stale_session_id():
    return History.previous_session or "5ta1e5e5510n"


def cseq_of(node):
    """CSeq of the request `node` belongs to: its position among the requests of the connection."""
    nodes = _trees(node, "<hdr_cseq>")
    for i, n in enumerate(nodes):
        if n is node:
            return str(i + 1)
    return str(len(nodes) + 1)


def last_cseq_before(node):
    """CSeq of the request sent before the one `node` belongs to (a repeated request keeps it, 12.17)."""
    nodes = _trees(node, "<hdr_cseq>")
    return str(max(len(nodes), 1))


def frame_len(node):
    s = str(node)
    return ord(s[0]) * 256 + ord(s[1]) if len(s) == 2 else 0


def frame_len_chars(node):
    n = len(str(node))
    return chr((n >> 8) & 255) + chr(n & 255)


def _trees(node, name, root=True):
    """All nodes named `name` below the root of the session tree (or below `node`), in document order."""
    start = node.get_root() if root else node
    symbol = NonTerminal(name if name.startswith("<") else "<%s>" % name)
    found, stack = [], [start]
    while stack:
        n = stack.pop()
        if n.symbol.is_non_terminal and n.symbol == symbol:
            found.append(n)
        stack.extend(reversed(n.children))
    return found


REPLY_NODES = ("<reply_ok>", "<reply_redirect>", "<reply_error>", "<reply_501>", "<reply_455>",
               "<reply_454>")
REQUEST_CSEQ_NODES = ("<hdr_cseq>", "<hdr_cseq_repeat>")


def cseq_expected_for(node):
    """CSeq the reply `node` must carry: the requests of a connection are answered in order (9.1, 12.17)."""
    queue, stack = [], [node.get_root()]
    while stack:
        n = stack.pop()
        if n is node:
            return queue[0] if queue else None
        if n.symbol.is_non_terminal:
            name = str(n.symbol)
            if name in REQUEST_CSEQ_NODES:
                queue.append(re.search(r"[0-9]+", str(n)).group(0))
                continue
            if name == "<req_options_no_cseq>":
                queue.append(None)
            elif name in REPLY_NODES and queue:
                queue.pop(0)
                continue
        stack.extend(reversed(n.children))
    return None


def cseq_echo_ok(node):
    """12.17: every response (each interim 1xx reply and the final reply of the node) carries the CSeq of its request."""
    expected = cseq_expected_for(node)
    got = [str(x) for x in _trees(node, "cseq_resp_value", root=False)]
    messages = count_of(node, "reply_info") + 1
    if expected is None and not got:
        return True            # a request without CSeq cannot be echoed
    if tolerated("cseq_missing_400") and not got and count_of(node, "code_400") > 0:  # [PFB-RTSP-T2] see README.md
        return True  # [PFB-RTSP-T2] see README.md
    if expected is None:
        return len(got) <= messages
    return len(got) == messages and all(g == expected for g in got)


def has_header(node, name):
    return count_of(node, name) > 0


def count_of(node, name):
    return len(_trees(node, name, root=False))


def record_target(node):
    """URL of the stream a SETUP for recording addresses: control URL of the SDP the client announced (C.1.1)."""
    controls = [str(c) for c in _trees(node, "sdp_control_s")]
    base = "rtsp://%s:%s%s" % (HOST, PORT, session_record_path())
    if not controls:
        return base + "/streamid=0"
    m = re.search(r"control:(.*)", controls[-1])
    value = m.group(1).strip() if m else "streamid=0"
    return value if value.startswith("rtsp://") else base + "/" + value


def session_id_of(node):
    """The Session id the server named last (12.37); the client must return it for every request of the session."""
    ids = _trees(node, "<rh_session_id>")
    return str(ids[-1]) if ids else "00000000"


def _nodes_before(node, names):
    """Nodes named in `names` that come before `node` in the session tree, in document order."""
    symbols = {NonTerminal("<%s>" % n) for n in names}
    found, stack = [], [node.get_root()]
    while stack:
        n = stack.pop()
        if n is node:
            break
        if n.symbol.is_non_terminal and n.symbol in symbols:
            found.append(n)
        stack.extend(reversed(n.children))
    return found


def stream_url_of(node):
    """URL of the stream the session set up last (the URL of its latest SETUP request, 10.4); before any SETUP a control
    URL of the SDP."""
    lines = _nodes_before(node, ("line_setup", "line_setup_blind", "line_setup_record", "line_setup_aggregate"))
    for l in reversed(lines):
        m = re.match(r"SETUP (\S+)", str(l))
        if m and not m.group(1).endswith("/") and "://" in m.group(1):
            return m.group(1)
    return setup_target(node)


def aggregate_target(node):
    """The aggregate control URL of the presentation (C.1.1, C.3): the session-level a=control of the latest SDP resolved
    against the base URL; "*" and a missing control name the base URL itself."""
    from urllib.parse import urljoin
    base = None
    for name in ("<rh_content_base>", "<rh_content_location>"):
        found = _trees(node, name)
        if found:
            m = re.search(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s,;]*", str(found[-1]))
            base = m.group(0) if m else None
            if base:
                break
    if base is None:
        base = "rtsp://%s:%s%s" % (HOST, PORT, session_path())
    sdps = _trees(node, "<sdp>")
    if sdps:
        for a in sdps[-1].children:
            if str(a.symbol) == "<sdp_attr>":
                cs = _trees(a, "<sdp_control_value>", root=False)
                if cs:
                    c = str(cs[0])
                    if c == "*":
                        return base
                    return c if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", c) else urljoin(base, c)
    return base


def setup_target(node):
    """The URL of a media stream: the media-level control URL of the latest SDP only (C.1.1, C.3) resolved against the base URL (C.1.1: the
    Content-Base header, else the Content-Location header, else the request URL; a "*" control names the base itself and
    is left to <req_setup_aggregate>)."""
    from urllib.parse import urljoin
    base = None
    for name in ("<rh_content_base>", "<rh_content_location>"):
        found = _trees(node, name)
        if found:
            m = re.search(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s,;]*", str(found[-1]))
            base = m.group(0) if m else None
            if base:
                break
    if base is None:
        base = "rtsp://%s:%s%s" % (HOST, PORT, session_path())
    sdps = _trees(node, "<sdp>")
    controls = []
    if sdps:
        for m in sdps[-1].children:
            if str(m.symbol) == "<sdp_media>":
                controls.extend(str(c) for c in _trees(m, "<sdp_control_value>", root=False))
    media = [c for c in controls if c != "*"]
    if not media:
        return base.rstrip("/") + "/streamid=0"
    control = random.choice(media)
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", control):
        return control
    return urljoin(base, control)


class FrameDropper:
    """Tracks the message boundaries of the server's byte stream only as far as needed to find the interleaved
    binary data frames of 10.12 ("$" channel length payload). Their payload is RTP/RTCP (another protocol), so the
    frames are dropped, except the first one after an RTSP message, which is delivered with the message so that the
    grammar sees the framing; every other byte is delivered unchanged.  `allow` is False while no request waits for its
    reply (the party class sets it): a frame the server sends between two exchanges reaches Fandango while it plans the next
    request, where no rule can take it (a race), so it is dropped like the frames that follow it."""

    def __init__(self):
        self.mode = "boundary"
        self.head = b""
        self.frame_header = b""
        self.need = 0
        self.deliver_frame = True       # the next frame is the first since the last RTSP message
        self.delivering = False
        self.allow = True

    def feed(self, data):
        out = bytearray()
        i, n = 0, len(data)
        while i < n:
            if self.mode == "boundary":
                if data[i] == 0x24:
                    self.mode, self.frame_header = "frame_header", b""
                    self.delivering, self.deliver_frame = self.deliver_frame and self.allow, False
                    if self.delivering:
                        out.append(0x24)
                    i += 1
                else:
                    self.mode, self.head = "head", b""
            elif self.mode == "frame_header":
                self.frame_header += data[i:i + 1]
                if self.delivering:
                    out.append(data[i])
                i += 1
                if len(self.frame_header) == 3:
                    self.need = self.frame_header[1] * 256 + self.frame_header[2]
                    self.mode = "frame_body" if self.need else "boundary"
            elif self.mode == "frame_body":
                take = min(self.need, n - i)
                if self.delivering:
                    out += data[i:i + take]
                i += take
                self.need -= take
                if self.need == 0:
                    self.mode = "boundary"
            elif self.mode == "head":
                self.deliver_frame = True
                out.append(data[i])
                self.head += data[i:i + 1]
                i += 1
                if self.head.endswith(b"\r\n\r\n") or self.head.endswith(b"\n\n"):
                    m = re.search(rb"(?im)^content-length:[ \t]*([0-9]+)", self.head)
                    self.need = int(m.group(1)) if m else 0
                    self.mode = "body" if self.need else "boundary"
            else:
                take = min(self.need, n - i)
                out += data[i:i + take]
                i += take
                self.need -= take
                if self.need == 0:
                    self.mode = "boundary"
        return bytes(out)


class ClientNetworkParty(NetworkParty):
    """RTSP over TCP also carries binary interleaved frames: octets <-> latin-1 text, one char per octet.
    The interleaved frames (RTP/RTCP data of another protocol) are dropped; a closed connection reaches the grammar
    as the event message <conn_closed>.
    9 Connections, "one connection per request/response transaction": a request whose nonterminal is one of the
    <req_nc_*> requests is sent unchanged, but over a connection of its own that this party opens to the endpoint of
    the session; the party reads that one reply (a closing of the connection before the reply reaches the grammar as
    the message "closed_nc" between two NUL bytes, which no rule accepts) and closes the connection.  The first connection stays open and is the one the server's own
    requests arrive on."""

    NEW_CONNECTION_PREFIX = "<req_nc_"
    NEW_CONNECTION_TIMEOUT_S = 30.0

    def start(self):
        History.previous_session = History.current_session or History.previous_session
        History.current_session = None
        History.challenge = {}
        self.dropper = FrameDropper()
        self.awaiting = 0               # requests sent on the first connection whose final reply was not delivered yet
        self.extra_sockets = []
        self.is_stopped = False
        reset_session()
        super().start()

    def stop(self):
        self.is_stopped = True
        for sock in list(getattr(self, "extra_sockets", [])):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        super().stop()

    def send(self, message, recipient):
        is_new_connection = isinstance(message, DerivationTree) and str(message.symbol).startswith(self.NEW_CONNECTION_PREFIX)
        if isinstance(message, DerivationTree):
            message = message.to_string(encoding="latin-1")
        if isinstance(message, str):
            message = message.encode("latin-1", errors="replace")
        if is_new_connection:
            self._send_on_new_connection(message)
            return
        if not message.startswith(b"$"):
            self.awaiting += len(re.findall(rb"(?m)^[!#$%&'*+.^_`|~0-9A-Za-z-]+ [^ \r\n]+ RTSP/1\.0\r?$", message))
        super().send(message, recipient)

    def _send_on_new_connection(self, data):
        sock = socket.create_connection((self.ip, self.port), timeout=10)
        self.extra_sockets.append(sock)
        sock.sendall(data)
        try:
            from fandango_driver.sources.wire_recording_party import WireRecordingNetworkParty
            if WireRecordingNetworkParty.record_written is not None:
                WireRecordingNetworkParty.record_written(self.party_name, data)
        except ImportError:
            pass
        threading.Thread(target=self._read_one_reply, args=(sock,), daemon=True).start()

    def _read_one_reply(self, sock):
        dropper = FrameDropper()
        received = False
        deadline = time.monotonic() + self.NEW_CONNECTION_TIMEOUT_S
        sock.settimeout(0.25)
        try:
            while not self.is_stopped and time.monotonic() < deadline:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    if not received and not self.is_stopped:
                        self._deliver("\x00closed_nc\x00")
                    return
                text = dropper.feed(chunk)
                if text:
                    received = True
                    self._deliver(text.decode("latin-1"))
                if received and dropper.mode == "boundary":
                    return
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def receive(self, message, sender):
        if message is None:
            super().receive("\x00closed\x00", sender)
            return
        if isinstance(message, str):
            message = message.encode("latin-1", errors="replace")
        self.dropper.allow = self.awaiting > 0
        message = self.dropper.feed(message)
        if not message:
            return
        self.awaiting = max(0, self.awaiting - len(re.findall(rb"RTSP/1\.0 [2-5][0-9]{2} ", message)))
        self._deliver(message.decode("latin-1"), sender)

    def _deliver(self, text, sender=None):
        m = re.search(r"(?im)^session:[ \t]*([^;\r\n ]+)", text) if text[:5] == "RTSP/" else None
        if m:
            History.current_session = m.group(1)
        d = parse_digest_challenge(text) if text[:5] == "RTSP/" else None
        if d is not None:
            History.challenge = d
        super().receive(text, sender)


# ===================================================================================================
# Lexical elements (RFC 2326 15.1, RFC 9110 5.6)
# ===================================================================================================
<crlf> ::= "\r\n"
<sp> ::= " "
<digits> ::= r"[0-9]+"
<token> ::= r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
<text_line> ::= <text_char_star>
<text_char> ::= r"[^\r\n]"
<hex2> ::= r"[0-9A-Fa-f]{2}"

# ===================================================================================================
# URLs (RFC 2326 3.2, RFC 3986)
# ===================================================================================================
# Request-URI = "*" | absolute_URI
<request_uri> ::= <uri_star> | <abs_uri>
# absolute_URI: the rtsp_URL forms of 3.2 (port and path optional, the port may be empty; <rtsp_url> and <rtsp_url_alt>) | any other URL
<abs_uri> ::= <rtsp_url> | <rtsp_url_alt> | <abs_uri_other>
# a Request-URI ends at the SP of the request line, so "," and ";" are valid in it (the exclusion of them belongs to <any_url>, which stands inside header lists)
<abs_uri_other> ::= r"(?!rtsp://[0-9a-zA-Z.-]+(:[0-9]{0,5})?((/[0-9a-zA-Z._~-]{1,16}){1,4})?(?![^\s]))[A-Za-z][A-Za-z0-9+.-]*://[^\s]*"
<rtsp_url_alt> ::= "rtsp://" <host> <path_target> | "rtsp://" <host> ":" <path_target> | "rtsp://" <host> ":" <port> | "rtsp://" <host> | "rtsp://" <host> ":"
# TODO: 6.1 Request-URI: sent requests carry <rtsp_url> (the configured presentation, with port and path); "*" only in OPTIONS
# (<line_options_star>), the other forms of rtsp_URL (no port, empty port, no path) only in OPTIONS and DESCRIBE (<rtsp_url_alt>):
# in the other requests a URL with another host/port/path than the one the session is about names another resource and the
# servers answer 404 (GStreamer, MediaMTX) or close the connection (ZLMediaKit), so no deeper state is reached.
<req_uri> ::= <rtsp_url>
# RFC 2326 3.2 RTSP URL
<rtsp_url> ::= "rtsp://" <host> ":" <port> <path_target>
<host> ::= r"[0-9a-zA-Z.-]+" := HOST
<port> ::= r"[0-9]{1,5}" := PORT
<path_target> ::= r"(/[0-9a-zA-Z._~-]{1,32}){1,4}" := session_path()  # [PFB-RTSP-C1] see README.md
<path_record> ::= r"(/[0-9a-zA-Z._~-]{1,16}){1,4}" := session_record_path()
# ANNOUNCE and RECORD address the presentation the client publishes: the URL of the shared rule <rtsp_url> narrowed to the session's
# publishing target (RTSP_RECORD_PATHS) by the `where` equalities at <line_announce> and <line_record>
<req_uri_record> ::= <rtsp_url>
<path_missing> ::= r"(/[0-9a-zA-Z._~-]{1,16}){1,4}" := session_missing_path()
<rtsp_url_missing> ::= "rtsp://" <host> ":" <port> <path_missing>
# permissive URL accepted in received headers (Content-Base, RTP-Info url=, Location, control)
<any_url> ::= r"[A-Za-z][A-Za-z0-9+.-]*://[^\s,;]*"

# ===================================================================================================
# Header lines shared by requests and responses (RFC 2326 12)
# ===================================================================================================
<hdr_cseq> ::= "CSeq: " <cseq_value> <crlf>
<cseq_value> ::= r"[0-9]{1,9}"
# CSeq numbers the requests of the connection 1, 2, 3, ... (12.17)
where forall <c> in <hdr_cseq>: <c>.<cseq_value> == cseq_of(<c>)

# RFC 2326 3.4 Session Identifiers
<session_id> ::= r"[A-Za-z0-9$_.+-]{8,}"

# Range (12.29, 3.5-3.7): Range = "Range" ":" 1#ranges-specifier [ ";" "time" "=" utc-time ]
<range_value> ::= <range_spec> ("," <range_spec>)* (";time=" <utc_time>)?
<range_spec> ::= <npt_range> | <utc_range> | <smpte_range>
# RFC 2326 3.6 Normal Play Time.  The formal grammar has no "npt=" prefix but every example in the text has it (12.29, 3.6):
# both are accepted.
<npt_range> ::= <npt_unit>? (<npt_time> "-" <npt_time>? | "-" <npt_time>)
<npt_unit> ::= "npt="
<npt_time> ::= <npt_now> | <npt_sec> | <npt_hhmmss>
<npt_now> ::= "now"
<npt_sec> ::= r"[0-9]+(\.[0-9]*)?"
<npt_hhmmss> ::= r"[0-9]+:[0-5]?[0-9]:[0-5]?[0-9](\.[0-9]*)?"
# RFC 2326 3.7 Absolute Time.  The text's own examples (C.1.5, 12.29) also have "clock=19971113T2115-19971113T2203": the
# seconds and the "Z" are optional here.
<utc_range> ::= "clock=" <utc_time> "-" <utc_time>?
<utc_time> ::= r"[0-9]{8}T[0-9]{4}([0-9]{2}(\.[0-9]+)?)?Z?"
# RFC 2326 3.5 SMPTE Relative Timestamps
<smpte_range> ::= <smpte_type> "=" <smpte_time> "-" <smpte_time>?
<smpte_type> ::= "smpte-30-drop" | "smpte-25" | "smpte"
<smpte_time> ::= r"[0-9]{1,2}:[0-9]{1,2}:[0-9]{1,2}(:[0-9]{1,2})?(\.[0-9]{1,2})?"

# ===================================================================================================
# SDP (RFC 8866 9) - the payload of DESCRIBE responses and ANNOUNCE requests (Content-Type application/sdp)
# ===================================================================================================
<sdp> ::= <sdp_version> <sdp_origin> <sdp_session_name> <sdp_info>? <sdp_uri>? <sdp_email>* <sdp_phone>* <sdp_conn>? <sdp_bandwidth>* <sdp_time>+ <sdp_key>? <sdp_attr>* <sdp_media>*
# Every field is "the forms the sent messages use | every other string the ABNF derives": the sent SDP (<sdp_sent> in parts/30_requests.fan)
# is built from the first alternatives, the last alternative excludes them (no string parses two ways).
# RFC 8866 5.1 Protocol Version
<sdp_version> ::= "v=" <sdp_version_value> <crlf>
<sdp_version_value> ::= <sdp_version_zero> | <sdp_version_other>
<sdp_version_zero> ::= "0"
<sdp_version_other> ::= r"(?!0(?![0-9]))[0-9]+"
# RFC 8866 5.2 Origin
<sdp_origin> ::= "o=" <sdp_username> " " <sdp_id> " " <sdp_id> " " <sdp_nettype> " " <sdp_addrtype> " " <sdp_address> <crlf>
<sdp_username> ::= <sdp_user_dash> | <sdp_user_word> | <sdp_user_other>
<sdp_user_dash> ::= "-"
<sdp_user_word> ::= r"[A-Za-z0-9]{1,8}"
<sdp_user_other> ::= r"(?!(-|[A-Za-z0-9]{1,8})(?![!-~\x80-\xff]))[!-~\x80-\xff]+"
<sdp_id> ::= <sdp_id_num> | <sdp_id_other>
<sdp_id_num> ::= r"[1-9][0-9]{0,9}"
<sdp_id_other> ::= r"(?![1-9][0-9]{0,9}(?![0-9]))[0-9]+"
# RFC 8866 5.3 Session Name
<sdp_session_name> ::= "s=" <sdp_text> <crlf>
# RFC 8866 5.4 Information
<sdp_info> ::= "i=" <sdp_text> <crlf>
# RFC 8866 5.5 URI
<sdp_uri> ::= "u=" <sdp_uri_value>? <crlf>
<sdp_uri_value> ::= <sdp_uri_http> | <sdp_uri_other>
<sdp_uri_http> ::= r"http://[a-z]{3,8}\.example/[a-z]{1,8}"
<sdp_uri_other> ::= r"(?!http://[a-z]{3,8}\.example/[a-z]{1,8}(?![!-~\x80-\xff]))(?:[A-Za-z][A-Za-z0-9+.-]*:(?://(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*@)?(?:\[(?:(([0-9A-Fa-f]{1,4}:){6}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|::([0-9A-Fa-f]{1,4}:){5}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|([0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){4}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){3}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){2}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|v[0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+)\]|(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})*)(?::[0-9]*)?(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*|/(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*)?|(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*)?(?:\?(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*)?(?:#(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*)?|(?:(?://(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*@)?(?:\[(?:(([0-9A-Fa-f]{1,4}:){6}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|::([0-9A-Fa-f]{1,4}:){5}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|([0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){4}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){3}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){2}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|v[0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+)\]|(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})*)(?::[0-9]*)?(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*|/(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*)?|(?:[A-Za-z0-9\-._~!$&'()*+,;=@]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)*)(?:\?(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*)?(?:#(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*)?|\?(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*(?:#(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*)?|#(?:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})|[/?])*))"
# RFC 8866 5.6 Email and Phone: addr-spec, address-and-comment, dispname-and-address
<sdp_email> ::= "e=" <sdp_email_value> <crlf>
<sdp_email_value> ::= <sdp_email_addr> | <sdp_email_comment> | <sdp_email_disp> | <sdp_email_other>
<sdp_email_addr> ::= r"[a-z]{3,8}@[a-z]{3,8}\.example"
<sdp_email_comment> ::= r"[a-z]{3,8}@[a-z]{3,8}\.example \([A-Za-z ]{1,12}\)"
<sdp_email_disp> ::= r"[A-Za-z]{1,8} <[a-z]{3,8}@[a-z]{3,8}\.example>"
<sdp_email_other> ::= r"(?!([a-z]{3,8}@[a-z]{3,8}\.example|[a-z]{3,8}@[a-z]{3,8}\.example \([A-Za-z ]{1,12}\)|[A-Za-z]{1,8} <[a-z]{3,8}@[a-z]{3,8}\.example>)(?![^\x00\r\n]))[^\x00\r\n]+"
<sdp_phone> ::= "p=" <sdp_phone_value> <crlf>
<sdp_phone_value> ::= <sdp_phone_num> | <sdp_phone_comment> | <sdp_phone_disp> | <sdp_phone_other>
<sdp_phone_num> ::= r"\+[0-9]{6,12}"
<sdp_phone_comment> ::= r"\+[0-9]{6,12} \([A-Za-z ]{1,12}\)"
<sdp_phone_disp> ::= r"[A-Za-z]{1,8} <\+[0-9]{6,12}>"
<sdp_phone_other> ::= r"(?!(\+[0-9]{6,12}|\+[0-9]{6,12} \([A-Za-z ]{1,12}\)|[A-Za-z]{1,8} <\+[0-9]{6,12}>)(?![^\x00\r\n]))(?:\+?[0-9][ 0-9-]+ *\([\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+\)|[\x01-\x09\x0b\x0c\x0e-\x27\x2a-\x3b\x3d\x3f-\xff]+<\+?[0-9][ 0-9-]+>|\+?[0-9][ 0-9-]+)"
# RFC 8866 5.7 Connection Data (RFC 2326 C.1.7): nettype, addrtype and connection-address (unicast or multicast, with ttl and count)
<sdp_conn> ::= "c=" <sdp_nettype> " " <sdp_addrtype> " " <sdp_address> <crlf>
<sdp_nettype> ::= <sdp_nettype_in> | <sdp_nettype_other>
<sdp_nettype_in> ::= "IN"
<sdp_nettype_other> ::= r"(?!IN(?![!#$%&'*+.^_`{|}~0-9A-Za-z-]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+"
<sdp_addrtype> ::= <sdp_addrtype_ip4> | <sdp_addrtype_ip6> | <sdp_addrtype_other>
<sdp_addrtype_ip4> ::= "IP4"
<sdp_addrtype_ip6> ::= "IP6"
<sdp_addrtype_other> ::= r"(?!IP[46](?![!#$%&'*+.^_`{|}~0-9A-Za-z-]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+"
<sdp_address> ::= <sdp_addr_ip4> | <sdp_addr_ip6> | <sdp_addr_fqdn> | <sdp_addr_mc4> | <sdp_addr_mc6> | <sdp_addr_other>
<sdp_addr_ip4> ::= r"(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
# RFC 8866 9 IP6-address: the nine forms of the ABNF (6(h16 ":") ls32, "::" ..., h16 = 1*4HEXDIG, ls32 = h16 ":" h16 | IP4-address); every form
# contains ":" so it overlaps neither <sdp_addr_fqdn> nor <sdp_addr_ip4>; a bare "1" or "dead" is an FQDN or <sdp_addr_other> (extn-addr), not an IP6-address
<sdp_addr_ip6> ::= r"(([0-9A-Fa-f]{1,4}:){6}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|::([0-9A-Fa-f]{1,4}:){5}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|([0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){4}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){3}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){2}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)"
<sdp_addr_fqdn> ::= r"(?!(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(?![A-Za-z0-9.-]))[A-Za-z0-9.-]{4,}"
<sdp_addr_mc4> ::= r"(22[4-9]|23[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}/(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(/[1-9][0-9]{0,2})?"
<sdp_addr_mc6> ::= r"(([0-9A-Fa-f]{1,4}:){6}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|::([0-9A-Fa-f]{1,4}:){5}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|([0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){4}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){3}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){2}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)/[1-9][0-9]{0,2}"
<sdp_addr_other> ::= r"(?!((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}|(([0-9A-Fa-f]{1,4}:){6}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|::([0-9A-Fa-f]{1,4}:){5}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|([0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){4}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){3}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){2}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|(?!(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(?![A-Za-z0-9.-]))[A-Za-z0-9.-]{4,}|(22[4-9]|23[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}/(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(/[1-9][0-9]{0,2})?|(([0-9A-Fa-f]{1,4}:){6}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|::([0-9A-Fa-f]{1,4}:){5}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|([0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){4}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){3}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:){2}([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::([0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})|(([0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)/[1-9][0-9]{0,2})(?![!-~\x80-\xff]))[!-~\x80-\xff]+"
# RFC 8866 5.8 Bandwidth
<sdp_bandwidth> ::= "b=" <sdp_bwtype> ":" <sdp_bw_value> <crlf>
<sdp_bwtype> ::= <sdp_bw_as> | <sdp_bw_ct> | <sdp_bw_other>
<sdp_bw_as> ::= "AS"
<sdp_bw_ct> ::= "CT"
<sdp_bw_other> ::= r"(?!(AS|CT)(?![!#$%&'*+.^_`{|}~0-9A-Za-z-]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+"
<sdp_bw_value> ::= <sdp_bw_num> | <sdp_bw_value_other>
<sdp_bw_num> ::= r"[1-9][0-9]{1,4}"
<sdp_bw_value_other> ::= r"(?![1-9][0-9]{1,4}(?![0-9]))[0-9]+"
# RFC 8866 5.9 Timing (RFC 2326 C.1.6)
<sdp_time> ::= "t=" <sdp_timeval> " " <sdp_timeval> <crlf> (<sdp_repeat>+ <sdp_zone>?)?
# RFC 8866 5.10 Repeat Times: repeat-interval = POS-DIGIT *DIGIT [unit], typed-time = 1*DIGIT [unit]
<sdp_repeat> ::= "r=" <sdp_repeat_interval> " " <sdp_typed_time> (" " <sdp_typed_time>)+ <crlf>
<sdp_repeat_interval> ::= <sdp_interval_small> | <sdp_interval_big>
<sdp_interval_small> ::= r"[1-9][0-9]{0,17}[dhms]?"
<sdp_interval_big> ::= r"[1-9][0-9]{18,}[dhms]?"
# RFC 8866 5.11 Time Zones: time = POS-DIGIT 9*DIGIT
<sdp_zone> ::= "z=" <sdp_zone_adj> (" " <sdp_zone_adj>)* <crlf>
<sdp_zone_adj> ::= <sdp_time_num> " " "-"? <sdp_typed_time>
# RFC 8866 5.12 Encryption Keys (obsolete: "MUST NOT be used", but a receiver has to accept and discard it)
<sdp_key> ::= "k=" <sdp_key_type> <crlf>
<sdp_key_type> ::= <sdp_key_prompt> | <sdp_key_clear> | <sdp_key_base64> | <sdp_key_uri>
<sdp_key_prompt> ::= "prompt"
<sdp_key_clear> ::= "clear:" <sdp_text>
<sdp_key_base64> ::= "base64:" <sdp_b64_unit>* <sdp_b64_pad>?
<sdp_b64_unit> ::= r"[A-Za-z0-9+/]{4}"
<sdp_b64_pad> ::= r"[A-Za-z0-9+/]{2}==" | r"[A-Za-z0-9+/]{3}="
<sdp_key_uri> ::= "uri:" <sdp_uri_value>?
<sdp_timeval> ::= <sdp_time_zero> | <sdp_time_num>
<sdp_time_zero> ::= "0"
<sdp_time_num> ::= <sdp_time_early> | <sdp_time_late> | <sdp_time_other>
<sdp_time_early> ::= r"30[0-9]{8}"
<sdp_time_late> ::= r"31[0-9]{8}"
<sdp_time_other> ::= r"(?!(30[0-9]{8}|31[0-9]{8})(?![0-9]))[1-9][0-9]{9,}"
<sdp_typed_time> ::= <sdp_typed_small> | <sdp_typed_big>
<sdp_typed_small> ::= r"[0-9]{1,18}[dhms]?"
<sdp_typed_big> ::= r"[0-9]{19,}[dhms]?"
# RFC 8866 5.13 Attributes (att-value = 1*byte): the attributes of section 6 and RFC 2326 C.1 are alternatives of their own
<sdp_attr> ::= "a=" <sdp_attr_body> <crlf>
<sdp_attr_body> ::= <sdp_attr_control> | <sdp_attr_range> | <sdp_attr_flag> | <sdp_attr_tool> | <sdp_attr_type> | <sdp_attr_charset> | <sdp_attr_lang> | <sdp_attr_sdplang> | <sdp_attr_keywds> | <sdp_attr_cat> | <sdp_attr_ptime> | <sdp_attr_maxptime> | <sdp_attr_orient> | <sdp_attr_framerate> | <sdp_attr_quality> | <sdp_attr_rtpmap> | <sdp_attr_fmtp> | <sdp_attr_other>
# RFC 2326 C.1.1 Control URL: "*" (aggregate), a relative URL (stream id, track id, path) or an absolute URL
<sdp_attr_control> ::= "control:" <sdp_control_value>
<sdp_control_value> ::= <sdp_control_star> | <sdp_control_rel> | <sdp_control_path> | <sdp_control_abs> | <sdp_control_abs_agg> | <sdp_control_other>
<sdp_control_star> ::= "*"
<sdp_control_rel> ::= r"(streamid|trackID)=[0-9]"
<sdp_control_path> ::= r"[a-z]{3,8}/(streamid|trackID)=[0-9]"
<sdp_control_abs> ::= "rtsp://" <host> ":" <port> <path_record> "/" r"(streamid|trackID)=[0-9]"
# the absolute control URL of the whole presentation (C.1.1: aggregate control), without a stream suffix
<sdp_control_abs_agg> ::= "rtsp://" <host> ":" <port> <path_record>
<sdp_control_other> ::= r"(?!(\*|(streamid|trackID)=[0-9]|[a-z]{3,8}/(streamid|trackID)=[0-9]|rtsp://[0-9a-zA-Z.-]+:[0-9]{1,5}(/[0-9a-zA-Z._~-]{1,16}){1,4}/(streamid|trackID)=[0-9]|rtsp://[0-9a-zA-Z.-]+:[0-9]{1,5}(/[0-9a-zA-Z._~-]{1,16}){1,4})(?![^\x00\r\n]))[^\x00\r\n]+"
# RFC 2326 C.1.5 Range of presentation
# RFC 2326 C.1.5: the value of a=range is a range-spec; RFC 8866 9 derives any byte-string as attribute-value, so every other
# value is accepted as well (the fallback excludes what <range_spec> derives: no value parses two ways)
<sdp_attr_range> ::= "range:" (<range_spec> | <sdp_range_other>)
<sdp_range_other> ::= r"(?!((?:(?:npt=)?(?:(?:now|[0-9]+(?:\.[0-9]*)?|[0-9]+:[0-5]?[0-9]:[0-5]?[0-9](?:\.[0-9]*)?)-(?:(?:now|[0-9]+(?:\.[0-9]*)?|[0-9]+:[0-5]?[0-9]:[0-5]?[0-9](?:\.[0-9]*)?))?|-(?:now|[0-9]+(?:\.[0-9]*)?|[0-9]+:[0-5]?[0-9]:[0-5]?[0-9](?:\.[0-9]*)?))|clock=[0-9]{8}T[0-9]{4}(?:[0-9]{2}(?:\.[0-9]+)?)?Z?-(?:[0-9]{8}T[0-9]{4}(?:[0-9]{2}(?:\.[0-9]+)?)?Z?)?|(?:smpte-30-drop|smpte-25|smpte)=[0-9]{1,2}:[0-9]{1,2}:[0-9]{1,2}(?::[0-9]{1,2})?(?:\.[0-9]{1,2})?-(?:[0-9]{1,2}:[0-9]{1,2}:[0-9]{1,2}(?::[0-9]{1,2})?(?:\.[0-9]{1,2})?)?))(?![^\x00\r\n]))[^\x00\r\n]+"
# RFC 8866 6: direction, tool, type, charset, lang, sdplang, keywds, cat, ptime, maxptime, orient, framerate, quality, rtpmap, fmtp
<sdp_attr_flag> ::= "sendrecv" | "recvonly" | "sendonly" | "inactive"
<sdp_attr_tool> ::= r"tool:[A-Za-z0-9._-]{1,12}"
<sdp_attr_type> ::= "type:" ("broadcast" | "meeting" | "moderated" | "test" | "H332")
<sdp_attr_charset> ::= r"charset:(ISO-8859-1|UTF-8)"
<sdp_attr_lang> ::= r"lang:[a-z]{2}"
<sdp_attr_sdplang> ::= r"sdplang:[a-z]{2}"
<sdp_attr_keywds> ::= r"keywds:[a-z]{3,10}"
<sdp_attr_cat> ::= r"cat:[a-z]{3,8}"
<sdp_attr_ptime> ::= r"ptime:[1-9][0-9]{1,2}"
<sdp_attr_maxptime> ::= r"maxptime:[1-9][0-9]{1,2}"
<sdp_attr_orient> ::= "orient:" ("portrait" | "landscape" | "seascape")
<sdp_attr_framerate> ::= r"framerate:[1-9][0-9]?"
<sdp_attr_quality> ::= r"quality:[0-9]"
# rtpmap:<payload type> <encoding name>/<clock rate>[/<encoding parameters>] for the payload formats RFC 3551 / RFC 7587 and others name
<sdp_attr_rtpmap> ::= "rtpmap:" <sdp_rtpmap_value>
<sdp_rtpmap_value> ::= <sdp_rtpmap_pcmu> | <sdp_rtpmap_pcma> | <sdp_rtpmap_l16> | <sdp_rtpmap_opus> | <sdp_rtpmap_h264> | <sdp_rtpmap_h265> | <sdp_rtpmap_vp8> | <sdp_rtpmap_jpeg> | <sdp_rtpmap_t140> | <sdp_rtpmap_mpeg4> | <sdp_rtpmap_other>
<sdp_rtpmap_pcmu> ::= "0 PCMU/8000"
<sdp_rtpmap_pcma> ::= "8 PCMA/8000"
<sdp_rtpmap_l16> ::= "11 L16/44100"
<sdp_rtpmap_opus> ::= "97 opus/48000/2"
<sdp_rtpmap_h264> ::= "96 H264/90000"
<sdp_rtpmap_h265> ::= "98 H265/90000"
<sdp_rtpmap_vp8> ::= "99 VP8/90000"
<sdp_rtpmap_jpeg> ::= "26 JPEG/90000"
<sdp_rtpmap_t140> ::= "100 t140/1000"
<sdp_rtpmap_mpeg4> ::= "101 mpeg4-generic/90000"
<sdp_rtpmap_other> ::= r"(?!(0\ PCMU/8000|8\ PCMA/8000|11\ L16/44100|97\ opus/48000/2|96\ H264/90000|98\ H265/90000|99\ VP8/90000|26\ JPEG/90000|100\ t140/1000|101\ mpeg4\-generic/90000)(?![^\x00\r\n]))[^\x00\r\n]+"
<sdp_attr_fmtp> ::= "fmtp:" <sdp_fmtp_value>
<sdp_fmtp_value> ::= <sdp_fmtp_opus> | <sdp_fmtp_h264> | <sdp_fmtp_other>
<sdp_fmtp_opus> ::= "97 stereo=1;maxplaybackrate=48000"
<sdp_fmtp_h264> ::= "96 packetization-mode=1"
<sdp_fmtp_other> ::= r"(?!(97\ stereo=1;maxplaybackrate=48000|96\ packetization\-mode=1)(?![^\x00\r\n]))[^\x00\r\n]+"
# every other attribute: name, or name:value with a non-empty value; the known forms above are excluded (prefixes of the control and range attributes, whole strings of the others)
# a=rtpmap: and a=fmtp: lines are derived by <sdp_attr_rtpmap> / <sdp_attr_fmtp> alone (their own fallbacks take every other value), so no a= line parses two ways
<sdp_attr_other> ::= r"(?!control:|range:|rtpmap:|fmtp:)(?!((tool:[A-Za-z0-9._-]{1,12}|charset:(ISO-8859-1|UTF-8)|lang:[a-z]{2}|sdplang:[a-z]{2}|keywds:[a-z]{3,10}|cat:[a-z]{3,8}|ptime:[1-9][0-9]{1,2}|maxptime:[1-9][0-9]{1,2}|framerate:[1-9][0-9]?|quality:[0-9]|(sendrecv|recvonly|sendonly|inactive)|type:(broadcast|meeting|moderated|test|H332)|orient:(portrait|landscape|seascape)|rtpmap:(0\ PCMU/8000|8\ PCMA/8000|11\ L16/44100|97\ opus/48000/2|96\ H264/90000|98\ H265/90000|99\ VP8/90000|26\ JPEG/90000|100\ t140/1000|101\ mpeg4\-generic/90000)|fmtp:(97\ stereo=1;maxplaybackrate=48000|96\ packetization\-mode=1)))(?![^\x00\r\n]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+(:[^\x00\r\n]+)?"
# RFC 8866 5.14 Media Descriptions (RFC 2326 C.1.2)
<sdp_media> ::= "m=" <sdp_media_type> " " <sdp_port> ("/" <sdp_port_count>)? " " <sdp_proto> (" " <sdp_fmt>)+ <crlf> <sdp_info>? <sdp_conn>* <sdp_bandwidth>* <sdp_key>? <sdp_attr>*
<sdp_media_type> ::= <sdp_mt_audio> | <sdp_mt_video> | <sdp_mt_text> | <sdp_mt_application> | <sdp_mt_message> | <sdp_mt_other>
<sdp_mt_audio> ::= "audio"
<sdp_mt_video> ::= "video"
<sdp_mt_text> ::= "text"
<sdp_mt_application> ::= "application"
<sdp_mt_message> ::= "message"
<sdp_mt_other> ::= r"(?!(audio|video|text|application|message)(?![!#$%&'*+.^_`{|}~0-9A-Za-z-]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+"
<sdp_port> ::= <sdp_port_zero> | <sdp_port_udp> | <sdp_port_other>
<sdp_port_zero> ::= "0"
<sdp_port_udp> ::= r"[1-9][0-9]{3,4}"
<sdp_port_other> ::= r"(?!(0|[1-9][0-9]{3,4})(?![0-9]))[0-9]+"
<sdp_port_count> ::= <sdp_port_count_num> | <sdp_port_count_other>
<sdp_port_count_num> ::= r"[2-4]"
<sdp_port_count_other> ::= r"(?![2-4](?![0-9]))[1-9][0-9]*"
<sdp_proto> ::= <sdp_proto_udp> | <sdp_proto_avp> | <sdp_proto_avpf> | <sdp_proto_savp> | <sdp_proto_savpf> | <sdp_proto_other>
<sdp_proto_udp> ::= "udp"
<sdp_proto_savpf> ::= "RTP/SAVPF"
<sdp_proto_avp> ::= "RTP/AVP"
<sdp_proto_avpf> ::= "RTP/AVPF"
<sdp_proto_savp> ::= "RTP/SAVP"
<sdp_proto_other> ::= r"(?!(udp|RTP/AVP|RTP/AVPF|RTP/SAVP|RTP/SAVPF)(?![!#$%&'*+.^_`{|}~0-9A-Za-z/-]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+(/[!#$%&'*+.^_`{|}~0-9A-Za-z-]+)*"
<sdp_fmt> ::= <sdp_fmt_name_pcmu> | <sdp_fmt_name_h264> | <sdp_fmt_pcmu> | <sdp_fmt_pcma> | <sdp_fmt_l16> | <sdp_fmt_opus> | <sdp_fmt_h264> | <sdp_fmt_h265> | <sdp_fmt_vp8> | <sdp_fmt_jpeg> | <sdp_fmt_t140> | <sdp_fmt_mpeg4> | <sdp_fmt_other>
# the media subtype a udp media line names (8866 5.14: for proto udp the fmt references a media type)
<sdp_fmt_name_pcmu> ::= "pcmu"
<sdp_fmt_name_h264> ::= "h264"
<sdp_fmt_pcmu> ::= "0"
<sdp_fmt_pcma> ::= "8"
<sdp_fmt_l16> ::= "11"
<sdp_fmt_opus> ::= "97"
<sdp_fmt_h264> ::= "96"
<sdp_fmt_h265> ::= "98"
<sdp_fmt_vp8> ::= "99"
<sdp_fmt_jpeg> ::= "26"
<sdp_fmt_t140> ::= "100"
<sdp_fmt_mpeg4> ::= "101"
<sdp_fmt_other> ::= r"(?!(0|8|11|97|96|98|99|26|100|101|pcmu|h264)(?![!#$%&'*+.^_`{|}~0-9A-Za-z-]))[!#$%&'*+.^_`{|}~0-9A-Za-z-]+"
<sdp_token> ::= r"[!#$%&'*+.^_`{|}~0-9A-Za-z-]+"
<sdp_text> ::= <sdp_text_word> | <sdp_text_other>
<sdp_text_word> ::= r"[A-Za-z0-9 ._-]{1,20}"
<sdp_text_other> ::= r"(?![A-Za-z0-9 ._-]{1,20}(?![^\x00\r\n]))[^\x00\r\n]+"

# ===================================================================================================
# Transport header (12.39)
# ===================================================================================================
<transport_spec> ::= <transport_id> <tp_param>*
<transport_id> ::= <tid_avp> | <tid_avp_udp> | <tid_avp_tcp> | <transport_id_other>
<tid_avp> ::= "RTP/AVP"
<tid_avp_udp> ::= "RTP/AVP/UDP"
<tid_avp_tcp> ::= "RTP/AVP/TCP"
# transport protocols and profiles that a version or extension adds (accepted, never sent)
<transport_id_other> ::= r"(?!RTP/AVP(/TCP|/UDP)?(?![A-Za-z0-9!#$%&'*+.^_`|~/-]))[A-Za-z0-9!#$%&'*+.^_`|~-]+(/[A-Za-z0-9!#$%&'*+.^_`|~-]+)+"
<tp_param> ::= ";" <tp_body>
<tp_body> ::= <tp_cast> | <tp_destination> | <tp_source> | <tp_interleaved> | <tp_append> | <tp_ttl> | <tp_layers> | <tp_port> | <tp_client_port> | <tp_server_port> | <tp_ssrc> | <tp_mode> | <tp_other>
# parameters that a version or extension adds (accepted, never sent)
<tp_other> ::= r"(?!(?:[Uu][Nn][Ii][Cc][Aa][Ss][Tt]|[Mm][Uu][Ll][Tt][Ii][Cc][Aa][Ss][Tt]|[Dd][Ee][Ss][Tt][Ii][Nn][Aa][Tt][Ii][Oo][Nn]|[Ss][Oo][Uu][Rr][Cc][Ee]|[Ii][Nn][Tt][Ee][Rr][Ll][Ee][Aa][Vv][Ee][Dd]|[Aa][Pp][Pp][Ee][Nn][Dd]|[Tt][Tt][Ll]|[Ll][Aa][Yy][Ee][Rr][Ss]|[Pp][Oo][Rr][Tt]|[Cc][Ll][Ii][Ee][Nn][Tt]_[Pp][Oo][Rr][Tt]|[Ss][Ee][Rr][Vv][Ee][Rr]_[Pp][Oo][Rr][Tt]|[Ss][Ss][Rr][Cc]|[Mm][Oo][Dd][Ee])(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+" ("=" (<token> | <quoted_string>))?
# RFC 2326 12.39 Transport parameters (the generators of the values give numbers a server can use when a request is built from these rules)
<tp_cast> ::= <tp_unicast> | <tp_multicast>
<tp_unicast> ::= "unicast"
<tp_multicast> ::= "multicast"
<tp_destination> ::= "destination" ("=" <tp_address>)?
<tp_source> ::= "source=" <tp_address>
<tp_address> ::= <tp_addr_valid> | <tp_addr_text>
<tp_addr_valid> ::= <tp_addr_loopback> | <tp_addr_any> | <tp_addr_localhost>
<tp_addr_loopback> ::= "127.0.0.1"
<tp_addr_any> ::= "0.0.0.0"
<tp_addr_localhost> ::= "localhost"
<tp_addr_text> ::= r"(?!(?:127\.0\.0\.1|0\.0\.0\.0|localhost)(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[0-9A-Za-z.:-]+"
<tp_interleaved> ::= "interleaved=" <tp_channel> ("-" <tp_channel_hi>)?
<tp_channel> ::= r"[0-9]{1,3}" := random_channel()
<tp_channel_hi> ::= r"[0-9]{1,3}"
<tp_append> ::= "append"
<tp_ttl> ::= "ttl=" <tp_ttl_value>
<tp_ttl_value> ::= r"[0-9]{1,3}" := random_ttl()
<tp_layers> ::= "layers=" <tp_layers_value>
<tp_layers_value> ::= r"[0-9]+" := random_layers()
<tp_port> ::= "port=" <tp_portnum> ("-" <tp_portnum_hi>)?
<tp_client_port> ::= "client_port=" <tp_portnum> ("-" <tp_portnum_hi>)?
<tp_server_port> ::= "server_port=" <tp_portnum> ("-" <tp_portnum_hi>)?
<tp_portnum> ::= r"[0-9]{1,5}" := random_port()
<tp_portnum_hi> ::= r"[0-9]{1,5}"
<tp_ssrc> ::= "ssrc=" r"[0-9A-Fa-f]{8}"
<tp_mode> ::= "mode=" ("\"" <tp_mode_list> "\"" | <tp_mode_method>)
<tp_mode_list> ::= <tp_mode_method> ("," <tp_mode_method>)*
<tp_mode_method> ::= <m_play> | <m_record> | <token>


# ===================================================================================================
# Responses (Server) - RFC 2326 7, 11, Table 1.  A response is Status-Line *header CRLF [body].
# ===================================================================================================
<rtsp_version> ::= "RTSP/1.0"

# Status codes (7.1.1): one nonterminal per code; extension codes are treated as x00 of their class.
<code_100> ::= "100"
<code_200> ::= "200"
<code_201> ::= "201"
<code_250> ::= "250"
<code_300> ::= "300"
<code_301> ::= "301"
<code_302> ::= "302"
<code_303> ::= "303"
<code_304> ::= "304"
<code_305> ::= "305"
<code_400> ::= "400"
<code_401> ::= "401"
<code_402> ::= "402"
<code_403> ::= "403"
<code_404> ::= "404"
<code_405> ::= "405"
<code_406> ::= "406"
<code_407> ::= "407"
<code_408> ::= "408"
<code_410> ::= "410"
<code_411> ::= "411"
<code_412> ::= "412"
<code_413> ::= "413"
<code_414> ::= "414"
<code_415> ::= "415"
<code_451> ::= "451"
<code_452> ::= "452"
<code_453> ::= "453"
<code_454> ::= "454"
<code_455> ::= "455"
<code_456> ::= "456"
<code_457> ::= "457"
<code_458> ::= "458"
<code_459> ::= "459"
<code_460> ::= "460"
<code_461> ::= "461"
<code_462> ::= "462"
<code_500> ::= "500"
<code_501> ::= "501"
<code_502> ::= "502"
<code_503> ::= "503"
<code_504> ::= "504"
<code_505> ::= "505"
<code_551> ::= "551"
<code_1xx_ext> ::= r"1(?!00)[0-9][0-9]"
<code_2xx_ext> ::= r"2(?!00|01|50)[0-9][0-9]"
<code_3xx_ext> ::= r"3(?!0[0-5])[0-9][0-9]"
<code_4xx_ext> ::= r"4(?!0[0-8]|1[0-5]|5[1-9]|6[0-2]|10)[0-9][0-9]"
<code_5xx_ext> ::= r"5(?!0[0-5]|51)[0-9][0-9]"

<code_info> ::= <code_100> | <code_1xx_ext>
<code_redirect> ::= <code_300> | <code_301> | <code_302> | <code_303> | <code_305> | <code_3xx_ext>
<code_client_error> ::= <code_400> | <code_401> | <code_402> | <code_403> | <code_404> | <code_406> | <code_407> | <code_408> | <code_410> | <code_411> | <code_412> | <code_413> | <code_414> | <code_415> | <code_451> | <code_452> | <code_453> | <code_454> | <code_455> | <code_456> | <code_457> | <code_458> | <code_459> | <code_460> | <code_461> | <code_462> | <code_4xx_ext>
<code_server_error> ::= <code_500> | <code_501> | <code_502> | <code_503> | <code_504> | <code_505> | <code_551> | <code_5xx_ext>

# Reason-Phrase = *<TEXT, excluding CR, LF>
<reason> ::= <text_char_star>

# Status-Line variants.  1xx, 204 and 304 never carry a body (4.4); every other status line may.
<status_line_info> ::= <rtsp_version> " " <code_info> " " <reason> <crlf>
<status_line_ok> ::= <rtsp_version> " " <code_success_body> " " <reason> <crlf>
<status_line_204> ::= <rtsp_version> " " <code_204> " " <reason> <crlf>
<status_line_304> ::= <rtsp_version> " " <code_304> " " <reason> <crlf>
<status_line_redirect> ::= <rtsp_version> " " <code_redirect> " " <reason> <crlf>
<status_line_error> ::= <rtsp_version> " " <code_error> " " <reason> <crlf>
<status_line_405> ::= <rtsp_version> " " <code_405> " " <reason> <crlf>
<code_204> ::= "204"
<code_success_body> ::= <code_200> | <code_201> | <code_250> | r"2(?!00|01|04|50)[0-9][0-9]"
<code_error> ::= <code_client_error> | <code_server_error>

# Reply classes
<reply_info> ::= <status_line_info> <rhdr_any_star> <crlf>
# RFC 2326 7.1.1 Status Code (2xx)
<reply_ok> ::= <data_frame>? <reply_info_star> <status_line_ok> <resp_tail> | <data_frame>? <reply_info_star> <status_line_204> <rhdr_any_star> <crlf>
# RFC 2326 7.1.1 Status Code (3xx), A.1: every 3xx (304 Not Modified included, 12.23, 4.4 no body) leads to Init
<reply_redirect> ::= <data_frame>? <reply_info_star> <status_line_redirect> <resp_tail> | <data_frame>? <reply_info_star> <status_line_304> <rhdr_any_star> <crlf>
# RFC 2326 7.1.1 Status Code (4xx, 5xx), 11.3
<reply_error> ::= <data_frame>? <reply_info_star> <status_line_error> <resp_tail> | <data_frame>? <reply_info_star> <status_line_405> <resp_tail>
<reply_keep> ::= <reply_ok> | <reply_error>

# Replies a mandatory requirement singles out
<reply_501> ::= <data_frame>? <reply_info_star> <rtsp_version> " " <code_501> " " <reason> <crlf> <resp_tail>
<reply_455> ::= <data_frame>? <reply_info_star> <rtsp_version> " " <code_455> " " <reason> <crlf> <resp_tail>

# The body is selected by the Content-Type header: SDP and text/parameters have grammars of their own, any other (or no)
# type is carried as opaque octets; Content-Length gives the length (4.4, 12.14).  Header lines come in every order.
<resp_tail> ::= <rhdr_nobody>* <crlf> | <resp_tail_sdp> | <resp_tail_params> | <resp_tail_opaque>
<resp_tail_sdp> ::= <rhdr_other_star> (<rh_ct_sdp> <rhdr_other_star> <rhdr_length> | <rhdr_length> <rhdr_other_star> <rh_ct_sdp>) <rhdr_other_star> <crlf> <sdp>?
<resp_tail_params> ::= <rhdr_other_star> (<rh_ct_params> <rhdr_other_star> <rhdr_length> | <rhdr_length> <rhdr_other_star> <rh_ct_params>) <rhdr_other_star> <crlf> <params_body>?
<resp_tail_opaque> ::= <rhdr_other_star> (<rh_ct_other> <rhdr_other_star> <rhdr_length> | <rhdr_length> <rhdr_other_star> <rh_ct_other>) <rhdr_other_star> <crlf> <opaque_body> | <rhdr_other_star> <rhdr_length> <rhdr_other_star> <crlf> <opaque_body>
<opaque_body> ::= <octet>{int(<rhdr_length>.<content_length_value>)}
# RFC 2326 10.8 GET_PARAMETER (text/parameters)
# (the format is not defined in the sources: looser than what is sent; the last line may lack the line end)
<params_body> ::= <param_line>* <param_last>?
<param_line> ::= <param_name> (":" <param_value>)? <crlf>
<param_last> ::= <param_name> (":" <param_value>)?
<param_name> ::= r"[^\r\n:]+"
<param_value> ::= <text_char_star>
where forall <b> in <resp_tail_sdp>: int(<b>.<rhdr_length>.<content_length_value>) == body_len(<b>)
where forall <b> in <resp_tail_params>: int(<b>.<rhdr_length>.<content_length_value>) == body_len(<b>)

# header lines of responses; every order is accepted
<rhdr_nobody> ::= <rhdr_other> | <rh_ct_sdp> | <rh_ct_params> | <rh_ct_other>
<rhdr_any> ::= <rhdr_nobody> | <rhdr_length>
<rhdr_other> ::= <rh_cseq> | <rh_session> | <rh_transport> | <rh_content_base> | <rh_content_location> | <rh_public> | <rh_allow> | <rh_range> | <rh_rtp_info> | <rh_scale> | <rh_unsupported> | <rh_www_authenticate> | <rh_proxy_authenticate> | <rh_authentication_info> | <rh_location> | <rh_timestamp> | <rh_generic>
# RFC 2326 12.14 Content-Length
<rhdr_length> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Ll][Ee][Nn][Gg][Tt][Hh]" ":" <ows> <content_length_value> <ows> <crlf>
<content_length_value> ::= r"[0-9]+"
# LWS = [CRLF] 1*( SP | HT ): a field value may be folded over several lines (2.2, RFC 9110 5.2)
<ows> ::= (<ws_char> | <fold>)*
<ws_char> ::= " " | "\t"
<fold> ::= <crlf> <ws_char>+

# RFC 2326 12.17 CSeq
<rh_cseq> ::= r"[Cc][Ss][Ee][Qq]" ":" <ows> <cseq_resp_value> <ows> <crlf>
<cseq_resp_value> ::= r"[0-9]+"
# RFC 2326 12.37 Session
<rh_session> ::= r"[Ss][Ee][Ss][Ss][Ii][Oo][Nn]" ":" <ows> <rh_session_id> (<ows> ";" <ows> "timeout=" <digits>)? <ows> <crlf>
<rh_session_id> ::= <session_id>
# RFC 2326 12.39 Transport
<rh_transport> ::= r"[Tt][Rr][Aa][Nn][Ss][Pp][Oo][Rr][Tt]" ":" <ows> <transport_spec> <ows> <crlf>
# RFC 2326 12.11 Content-Base
<rh_content_base> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Bb][Aa][Ss][Ee]" ":" <ows> <any_url> <ows> <crlf>
# RFC 2326 12.13 Content-Location
# (an absolute or a relative URL: accepted as text; the base for control URLs is taken from an absolute one)
<rh_content_location> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]" ":" (<text_char> | <fold>)* <crlf>
# RFC 2326 12.16 Content-Type
<rh_ct_sdp> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Tt][Yy][Pp][Ee]" ":" <ows> <mt_sdp> <mt_params> <ows> <crlf>
<rh_ct_params> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Tt][Yy][Pp][Ee]" ":" <ows> <mt_params_type> <mt_params> <ows> <crlf>
<rh_ct_other> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Tt][Yy][Pp][Ee]" ":" <ows> <mt_other> <mt_params> <ows> <crlf>
<mt_sdp> ::= r"[Aa][Pp][Pp][Ll][Ii][Cc][Aa][Tt][Ii][Oo][Nn]/[Ss][Dd][Pp]"
<mt_params_type> ::= r"[Tt][Ee][Xx][Tt]/[Pp][Aa][Rr][Aa][Mm][Ee][Tt][Ee][Rr][Ss]"
<mt_other> ::= r"(?!(?:[Aa][Pp][Pp][Ll][Ii][Cc][Aa][Tt][Ii][Oo][Nn]/[Ss][Dd][Pp]|[Tt][Ee][Xx][Tt]/[Pp][Aa][Rr][Aa][Mm][Ee][Tt][Ee][Rr][Ss])(?![!#$%&'*+.^_`|~0-9A-Za-z/-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+"
<mt_params> ::= (<ows> ";" <ows> <token> "=" (<token> | <quoted_string>))*
# RFC 2326 12.28 Public
<rh_public> ::= r"[Pp][Uu][Bb][Ll][Ii][Cc]" ":" <ows> <method_list> <ows> <crlf>
# RFC 2326 12.4 Allow
<rh_allow> ::= r"[Aa][Ll][Ll][Oo][Ww]" ":" <ows> <method_list> <ows> <crlf>
# RFC 2326 12.4 Allow, 12.28 Public
<method_list> ::= <token> (<ows> "," <ows> <token>)*
# RFC 2326 12.29 Range
<rh_range> ::= r"[Rr][Aa][Nn][Gg][Ee]" ":" <ows> <range_value> <ows> <crlf>
# RFC 2326 12.33 RTP-Info
<rh_rtp_info> ::= r"[Rr][Tt][Pp]-[Ii][Nn][Ff][Oo]" ":" <ows> <rtp_info_entry> (<ows> "," <ows> <rtp_info_entry>)* <ows> <crlf>
<rtp_info_entry> ::= "url=" <any_url> (";" <rtp_info_param>)+
<rtp_info_param> ::= "seq=" <digits> | "rtptime=" <digits>
# RFC 2326 12.34 Scale
<rh_scale> ::= r"[Ss][Cc][Aa][Ll][Ee]" ":" <ows> <scale_value> <ows> <crlf>
<scale_value> ::= r"-?[0-9]+(\.[0-9]*)?"
# RFC 2326 12.40 Unsupported
<rh_unsupported> ::= r"[Uu][Nn][Ss][Uu][Pp][Pp][Oo][Rr][Tt][Ee][Dd]" ":" <ows> <option_tag> (<ows> "," <ows> <option_tag>)* <ows> <crlf>
# RFC 2326 3.8 Option Tags
<option_tag> ::= r"[A-Za-z0-9$_.+!*'()/?:@&=%;-]+"
# RFC 2326 12.44 WWW-Authenticate, RFC 7616 3.3 / RFC 7617 2
<rh_www_authenticate> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <challenge_list> <ows> <crlf>
# RFC 2326 12.26 Proxy-Authenticate
<rh_proxy_authenticate> ::= r"[Pp][Rr][Oo][Xx][Yy]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <challenge_list> <ows> <crlf>
# RFC 7616 3.5: nextnonce, qop, rspauth, cnonce, nc
<rh_authentication_info> ::= r"[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn]-[Ii][Nn][Ff][Oo]" ":" <ows> <auth_param> (<ows> "," <ows> <auth_param>)* <ows> <crlf>
# RFC 2326 12.25 Location
<rh_location> ::= r"[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]" ":" <ows> <any_url> <ows> <crlf>
# RFC 2326 12.38 Timestamp
<rh_timestamp> ::= r"[Tt][Ii][Mm][Ee][Ss][Tt][Aa][Mm][Pp]" ":" <ows> <timestamp_value> <crlf>
<timestamp_value> ::= <ts_num> (" " <ts_num>)?
<ts_num> ::= <ts_digit_star> ("." <ts_digit_star>)?
<ts_digit> ::= r"[0-9]"
# RFC 2326 12 (headers not listed here have no well-defined meaning and are ignored); RFC 9110 5.1
<rh_generic> ::= <hdr_name_other> ":" (<text_char> | <fold>)* <crlf>
<hdr_name_other> ::= r"(?!(?:[Cc][Ss][Ee][Qq]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn]|[Tt][Rr][Aa][Nn][Ss][Pp][Oo][Rr][Tt]|[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Bb][Aa][Ss][Ee]|[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]|[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Tt][Yy][Pp][Ee]|[Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Ll][Ee][Nn][Gg][Tt][Hh]|[Pp][Uu][Bb][Ll][Ii][Cc]|[Aa][Ll][Ll][Oo][Ww]|[Rr][Aa][Nn][Gg][Ee]|[Rr][Tt][Pp]-[Ii][Nn][Ff][Oo]|[Ss][Cc][Aa][Ll][Ee]|[Uu][Nn][Ss][Uu][Pp][Pp][Oo][Rr][Tt][Ee][Dd]|[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]|[Pp][Rr][Oo][Xx][Yy]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]|[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn]-[Ii][Nn][Ff][Oo]|[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]|[Tt][Ii][Mm][Ee][Ss][Tt][Aa][Mm][Pp])(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+"

# HTTP authentication challenge (RFC 7617 2, RFC 7616 3.3): Basic or Digest with their parameters
# RFC 9110 11.6.1: WWW-Authenticate = #challenge (a comma-separated list)
<challenge_list> ::= <challenge> (<ows> "," <ows> <challenge>)*
<challenge> ::= <basic_challenge> | <digest_challenge> | <other_challenge>
<basic_challenge> ::= "Basic" " " <auth_param> (<ows> "," <ows> <auth_param>)*
<digest_challenge> ::= "Digest" " " <auth_param> (<ows> "," <ows> <auth_param>)*
<other_challenge> ::= r"(?!([Bb][Aa][Ss][Ii][Cc]|[Dd][Ii][Gg][Ee][Ss][Tt])(?![A-Za-z0-9._~+/-]))[A-Za-z0-9._~+/-]+" (" " <auth_param> (<ows> "," <ows> <auth_param>)*)?
# RFC 9110 11.2: auth-param = token BWS "=" BWS ( token / quoted-string )
<auth_param> ::= <token> <bws> "=" <bws> (<token> | <quoted_string>)
<bws> ::= <ws_char>*
<quoted_string> ::= "\"" <qs_char>* "\""
<qs_char> ::= r"[^\"\\\r\n]|\\."

# ---------------------------------------------------------------------------------------------------
# Mandatory requirements on responses (enforced on received messages only)
# ---------------------------------------------------------------------------------------------------
# 12.17: every response carries the CSeq of its request; responses follow the order of the requests (9.1)
where forall <r> in <reply_ok>: cseq_echo_ok(<r>)
where forall <r> in <reply_redirect>: cseq_echo_ok(<r>)
where forall <r> in <reply_error>: cseq_echo_ok(<r>)
where forall <r> in <reply_501>: cseq_echo_ok(<r>)
where forall <r> in <reply_455>: cseq_echo_ok(<r>)
where forall <r> in <reply_454>: cseq_echo_ok(<r>)
# 11.3.1: a 405 response MUST include an Allow header
where forall <r> in <status_line_405>: has_header(<r>.parent, "rh_allow")
# 3.4: a session identifier MUST be at least eight octets long
where forall <s> in <rh_session_id>: len(str(<s>)) >= 8
# 8866 5.7 and RFC 2326 C.2/C.3: connection information and per-media control URLs in the SDP
where forall <s> in <sdp>: sdp_ok(<s>)

# ===================================================================================================
# Requests (Client) - RFC 2326 6, 10.  Request = Request-Line *header CRLF [body]
# ===================================================================================================
# Methods (6.1, 10): one nonterminal per method
<m_options> ::= "OPTIONS"
<m_describe> ::= "DESCRIBE"
<m_announce> ::= "ANNOUNCE"
<m_setup> ::= "SETUP"
<m_play> ::= "PLAY"
<m_pause> ::= "PAUSE"
<m_teardown> ::= "TEARDOWN"
<m_get_parameter> ::= "GET_PARAMETER"
<m_set_parameter> ::= "SET_PARAMETER"
<m_record> ::= "RECORD"
<m_redirect> ::= "REDIRECT"
# extension-method = token (6.1); a server that does not support it must answer 501 (10)
<m_extension> ::= <m_ext_x> | <m_ext_token> | <m_ext_lower> | <m_ext_capital>
# the known method names in other letter case are extension methods (6.1, 10: the method is case-sensitive)
<m_ext_lower> ::= r"options|describe|announce|setup|play|pause|teardown|get_parameter|set_parameter|record|redirect"
<m_ext_capital> ::= r"Options|Describe|Announce|Setup|Play|Pause|Teardown|Get_Parameter|Set_Parameter|Record|Redirect"
<m_ext_x> ::= r"X-[A-Z]{3,10}"
# any other token that is not one of the siblings above (the exclusion lists them: no message parses two ways).  The method is case-sensitive (6.1, 10): "Options" and "play" are
# extension methods and are sent.  Same token characters as the shared <token>, and the same exclusion as the received
# <srv_ext_method>.  TODO: 6.1 extension-method = token: the sent form starts with no "$" (a message that starts with "$" is an
# interleaved binary frame, 10.12: GStreamer waits for the frame to end and never answers, reproduced by hand) and is at most
# 20 characters long (longer tokens add nothing: the servers only compare the method with their list).
<m_ext_token> ::= r"(?!(?:OPTIONS|DESCRIBE|ANNOUNCE|SETUP|PLAY|PAUSE|TEARDOWN|GET_PARAMETER|SET_PARAMETER|RECORD|REDIRECT|options|describe|announce|setup|play|pause|teardown|get_parameter|set_parameter|record|redirect|Options|Describe|Announce|Setup|Play|Pause|Teardown|Get_Parameter|Set_Parameter|Record|Redirect|X-[A-Z]{3,10})(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#%&'*+.^_`|~0-9A-Za-z-][!#$%&'*+.^_`|~0-9A-Za-z-]{0,19}"

# RFC 2326 6.1 Request-URI '*'
<uri_star> ::= "*"

# --- request lines -------------------------------------------------------------------------------
<line_options> ::= <m_options> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_options_star> ::= <m_options> <sp> <uri_star> <sp> <rtsp_version> <crlf>   # Request-URI = "*" | absolute_URI (6.1)
<line_describe> ::= <m_describe> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_announce> ::= <m_announce> <sp> <req_uri_record> <sp> <rtsp_version> <crlf>
<line_setup> ::= <m_setup> <sp> <setup_url> <sp> <rtsp_version> <crlf>
<line_play> ::= <m_play> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_pause> ::= <m_pause> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_teardown> ::= <m_teardown> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_get_parameter> ::= <m_get_parameter> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_set_parameter> ::= <m_set_parameter> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<line_record> ::= <m_record> <sp> <req_uri_record> <sp> <rtsp_version> <crlf>
where forall <r> in <line_announce>: <r>.<req_uri_record> == record_uri()
where forall <r> in <line_record>: <r>.<req_uri_record> == record_uri()
# PLAY, PAUSE and TEARDOWN may address one stream (a stream URL from the SDP) or the presentation (3.2, 10.7)
<stream_url> ::= <abs_uri>
<line_play_stream> ::= <m_play> <sp> <stream_url> <sp> <rtsp_version> <crlf>
<line_pause_stream> ::= <m_pause> <sp> <stream_url> <sp> <rtsp_version> <crlf>
<line_teardown_stream> ::= <m_teardown> <sp> <stream_url> <sp> <rtsp_version> <crlf>
where forall <r> in <line_play_stream>: <r>.<stream_url> == stream_url_of(<r>.<m_play>)
where forall <r> in <line_pause_stream>: <r>.<stream_url> == stream_url_of(<r>.<m_pause>)
where forall <r> in <line_teardown_stream>: <r>.<stream_url> == stream_url_of(<r>.<m_teardown>)
# the same requests addressed to the aggregate control URL of the presentation (session-level a=control of the SDP, else the base URL)
<aggregate_url> ::= <abs_uri>
<line_play_aggregate> ::= <m_play> <sp> <aggregate_url> <sp> <rtsp_version> <crlf>
<line_pause_aggregate> ::= <m_pause> <sp> <aggregate_url> <sp> <rtsp_version> <crlf>
<line_teardown_aggregate> ::= <m_teardown> <sp> <aggregate_url> <sp> <rtsp_version> <crlf>
where forall <r> in <line_play_aggregate>: <r>.<aggregate_url> == aggregate_target(<r>.<m_play>)
where forall <r> in <line_pause_aggregate>: <r>.<aggregate_url> == aggregate_target(<r>.<m_pause>)
where forall <r> in <line_teardown_aggregate>: <r>.<aggregate_url> == aggregate_target(<r>.<m_teardown>)
# RECORD, GET_PARAMETER and SET_PARAMETER may address one stream too (10.8, 10.9, 10.11: "the stream specified in the URI")
<line_record_stream> ::= <m_record> <sp> <stream_url> <sp> <rtsp_version> <crlf>
<line_get_parameter_stream> ::= <m_get_parameter> <sp> <stream_url> <sp> <rtsp_version> <crlf>
<line_set_parameter_stream> ::= <m_set_parameter> <sp> <stream_url> <sp> <rtsp_version> <crlf>
where forall <r> in <line_record_stream>: <r>.<stream_url> == stream_url_of(<r>.<m_record>)
where forall <r> in <line_get_parameter_stream>: <r>.<stream_url> == stream_url_of(<r>.<m_get_parameter>)
where forall <r> in <line_set_parameter_stream>: <r>.<stream_url> == stream_url_of(<r>.<m_set_parameter>)
<line_extension> ::= <m_extension> <sp> <req_uri> <sp> <rtsp_version> <crlf>

# The URL a SETUP addresses is named by the SDP of an earlier DESCRIBE response of the session (C.1.1 control URL);
# without one it is a guessed stream URL under the presentation.
<setup_url> ::= <abs_uri>
where forall <r> in <line_setup>: <r>.<setup_url> == setup_target(<r>.<m_setup>)

# --- headers: general / request (5, 6.2, 12) --------------------------------------------------------
<hdr_session_req> ::= "Session: " <session_id_sent> <crlf>
# RFC 2326 12.37 Session
<session_id_sent> ::= <session_id>
where forall <r> in <session_id_sent>: <r> == session_id_of(<r>)

# RFC 2326 12.41 User-Agent
<hdr_user_agent> ::= "User-Agent: " <token> "/" <digits> "." <digits> <crlf>
# RFC 2326 12.20 From
<hdr_from> ::= "From: " r"[a-z]{3,8}@[a-z]{3,8}\.example" <crlf>
# RFC 2326 12.30 Referer
<hdr_referer> ::= "Referer: " <rtsp_url> <crlf>
# RFC 2326 12.18 Date
<hdr_date> ::= "Date: " <http_date> <crlf>
# RFC 2326 12.19 Expires (RFC1123-date)
<http_date> ::= <day_name> ", " r"[0-3][0-9]" " " <month_name> " " r"20[0-9]{2}" " " r"[0-2][0-9]:[0-5][0-9]:[0-5][0-9]" " GMT"
<day_name> ::= "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
<month_name> ::= "Jan" | "Feb" | "Mar" | "Apr" | "May" | "Jun" | "Jul" | "Aug" | "Sep" | "Oct" | "Nov" | "Dec"
# RFC 2326 12.43 Via
<hdr_via> ::= "Via: " "RTSP/1.0 " r"[a-z]{3,8}" <crlf>
# RFC 2326 12.10 Connection
<hdr_connection> ::= "Connection: " (<conn_close> | <conn_keep_alive>) <crlf>
<conn_close> ::= "close"
<conn_keep_alive> ::= "keep-alive"
# RFC 2326 12.3 Accept-Language (RFC 9110 12.5.4: language ranges with weights)
<hdr_accept_language> ::= "Accept-Language: " <lang_item> ("," <lang_item>){0,2} <crlf>
<lang_item> ::= <lang_range> (";q=" <qvalue>)?
<lang_range> ::= <lang_tag> | <lang_any>
# a language tag (Content-Language, RFC 9110 8.5: no wildcard, no weight)
<lang_tag> ::= <lang_en> | <lang_de> | <lang_fr> | <lang_en_us>
<lang_en> ::= "en"
<lang_de> ::= "de"
<lang_fr> ::= "fr"
<lang_en_us> ::= "en-US"
<lang_any> ::= "*"
# RFC 9110 12.4.2 weights
<qvalue> ::= "0" ("." r"[0-9]{1,3}")? | "1" ("." r"0{1,3}")?
# RFC 2326 12.2 Accept-Encoding (RFC 9110 12.5.3)
<hdr_accept_encoding> ::= "Accept-Encoding: " <enc_item> ("," <enc_item>){0,2} <crlf>
<enc_item> ::= <enc_coding> (";q=" <qvalue>)?
<enc_coding> ::= <enc_identity> | <enc_gzip> | <enc_deflate> | <enc_compress> | <enc_any>
<enc_identity> ::= "identity"
<enc_gzip> ::= "gzip"
<enc_deflate> ::= "deflate"
<enc_compress> ::= "compress"
<enc_any> ::= "*"
# RFC 2326 12.38 Timestamp
# the sent value is the shared <timestamp_value> (12.38: *(DIGIT) [ "." *(DIGIT) ] [ delay ], the empty value included)
<hdr_timestamp> ::= "Timestamp: " <timestamp_value> <crlf>
# RFC 2326 12.32 Require
<hdr_require> ::= "Require: " <option_tag_sent> ("," <option_tag_sent>){0,2} <crlf>
# RFC 2326 12.27 Proxy-Require
<hdr_proxy_require> ::= "Proxy-Require: " <option_tag_sent> ("," <option_tag_sent>){0,2} <crlf>
<option_tag_sent> ::= r"[a-z]{3,8}\.[a-z]{3,8}"
# RFC 2326 12.6 Bandwidth
<hdr_bandwidth> ::= "Bandwidth: " r"[1-9][0-9]{2,7}" <crlf>
# RFC 2326 12.7 Blocksize
<hdr_blocksize> ::= "Blocksize: " r"[1-9][0-9]{2,4}" <crlf>
# RFC 2326 12.9 Conference
<hdr_conference> ::= "Conference: " <conference_id> <crlf>
<conference_id> ::= r"[0-9A-Za-z.@%_-]{8,60}" := unique_conference_id()
# RFC 2326 12.8 Cache-Control
<hdr_cache_control> ::= "Cache-Control: " <cache_directive> ("," <cache_directive>){0,2} <crlf>
<cache_directive> ::= <cd_no_cache> | <cd_public> | <cd_private> | <cd_no_transform> | <cd_only_if_cached> | <cd_max_stale> | <cd_min_fresh> | <cd_must_revalidate> | <cd_proxy_revalidate> | <cd_max_age> | <cd_extension>
<cd_no_cache> ::= "no-cache"
<cd_public> ::= "public"
<cd_private> ::= "private"
<cd_no_transform> ::= "no-transform"
<cd_only_if_cached> ::= "only-if-cached"
<cd_max_stale> ::= "max-stale" ("=" <digits>)?
<cd_min_fresh> ::= "min-fresh" ("=" <digits>)?
<cd_must_revalidate> ::= "must-revalidate"
<cd_proxy_revalidate> ::= "proxy-revalidate"
<cd_max_age> ::= "max-age=" <digits>
# cache-extension = token [ "=" ( token | quoted-string ) ]
<cd_extension> ::= r"(?!(?:[Nn][Oo]-[Cc][Aa][Cc][Hh][Ee]|[Pp][Uu][Bb][Ll][Ii][Cc]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee]|[Nn][Oo]-[Tt][Rr][Aa][Nn][Ss][Ff][Oo][Rr][Mm]|[Oo][Nn][Ll][Yy]-[Ii][Ff]-[Cc][Aa][Cc][Hh][Ee][Dd]|[Mm][Aa][Xx]-[Ss][Tt][Aa][Ll][Ee]|[Mm][Ii][Nn]-[Ff][Rr][Ee][Ss][Hh]|[Mm][Uu][Ss][Tt]-[Rr][Ee][Vv][Aa][Ll][Ii][Dd][Aa][Tt][Ee]|[Pp][Rr][Oo][Xx][Yy]-[Rr][Ee][Vv][Aa][Ll][Ii][Dd][Aa][Tt][Ee]|[Mm][Aa][Xx]-[Aa][Gg][Ee])(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+" ("=" (<token> | <quoted_string>))?
# RFC 2326 12.23 If-Modified-Since
<hdr_if_modified_since> ::= "If-Modified-Since: " <http_date> <crlf>
# RFC 2326 12.22 If-Match
# a tag that matches nothing (the wrong-value request), "*", and the tag the server announced in a=etag (C.1.8)
<hdr_if_match> ::= "If-Match: " "\"" r"[0-9a-f]{4,16}" "\"" <crlf>
<hdr_if_match_any> ::= "If-Match: *" <crlf>
<hdr_if_match_etag> ::= "If-Match: " <etag_value> <crlf>
# RFC 9110 13.1.1: If-Match = "*" / #entity-tag, entity-tag = [ weak ] opaque-tag (strong comparison: a weak tag never matches)
<hdr_if_match_etag_quoted> ::= "If-Match: " "\"" <etag_value> "\"" <crlf>
<hdr_if_match_etag_weak> ::= "If-Match: W/\"" <etag_value> "\"" <crlf>
<hdr_if_match_list> ::= "If-Match: \"" r"[0-9a-f]{4,16}" "\", \"" <etag_value> "\"" <crlf>
where forall <h> in <hdr_if_match_etag_quoted>: <h>.<etag_value> == etag_of(<h>)
where forall <h> in <hdr_if_match_etag_weak>: <h>.<etag_value> == etag_of(<h>)
where forall <h> in <hdr_if_match_list>: <h>.<etag_value> == etag_of(<h>)
<etag_value> ::= r"[^\r\n]+"
where forall <h> in <hdr_if_match_etag>: <h>.<etag_value> == etag_of(<h>)
# RFC 2326 12.19 Expires
<hdr_expires> ::= "Expires: " <http_date> <crlf>
# RFC 2326 12.34 Scale
<hdr_scale> ::= "Scale: " <scale_value> <crlf>
# RFC 2326 12.35 Speed
<hdr_speed> ::= "Speed: " <speed_value> <crlf>
# 12.35: 1*DIGIT [ "." *DIGIT ], "a speed of zero is invalid"
<speed_value> ::= r"(?!0+(\.0*)?$)[0-9]+(\.[0-9]*)?"
# RFC 2326 12.29 Range
<hdr_range_req> ::= "Range: " <range_value> <crlf>
# RFC 2326 10.6 PAUSE (one pause point)
<hdr_range_pause> ::= "Range: " <range_point> <crlf>
# a pause point is one time value in any of the range formats
<range_point> ::= <npt_unit>? <npt_time> "-" | "clock=" <utc_time> "-" | <smpte_type> "=" <smpte_time> "-"
# RFC 2326 12.1 Accept
<hdr_accept> ::= "Accept: " <accept_type> ("," <accept_type>){0,2} <crlf>
<accept_type> ::= <accept_mt> (";q=" <qvalue>)?
<accept_mt> ::= <at_sdp> | <at_rtsl> | <at_mheg> | <at_sdp_level> | <at_any> | <at_app_any>
<at_any> ::= "*/*"
<at_app_any> ::= "application/*"
<at_sdp> ::= "application/sdp"
<at_rtsl> ::= "application/rtsl"
<at_mheg> ::= "application/mheg"
<at_sdp_level> ::= "application/sdp;level=" <digits>
# RFC 2326 12.16 Content-Type
<hdr_content_type_sdp> ::= "Content-Type: application/sdp" <crlf>
<hdr_content_type_params> ::= "Content-Type: text/parameters" <crlf>
# RFC 2326 12.14 Content-Length
<hdr_content_length> ::= "Content-Length: " <content_length_sent> <crlf>
<content_length_sent> ::= r"[0-9]{1,9}"

# one general/request header (used by the exchange that carries the feature on its own)
<hdr_feature> ::= <hdr_user_agent> | <hdr_from> | <hdr_referer> | <hdr_date> | <hdr_via> | <hdr_connection> | <hdr_accept_language> | <hdr_timestamp> | <hdr_proxy_require>

# --- Transport offers (12.39) ----------------------------------------------------------------------
# The offers are built from the shared rules of the Transport header (<transport_id>, <tp_cast>, <tp_client_port>, <tp_port>,
# <tp_interleaved>, <tp_ttl>, <tp_ssrc>, <tp_layers>, <tp_append>, <tp_destination>, <tp_source>, <tp_mode>): every
# alternative picks transport-id and parameters from them in the order of the RFC examples; the RTCP port (channel) is the RTP
# port (channel) plus one where a pair is sent, and the generators of the values inside the shared rules give valid numbers.
# TODO: 12.39 forms left out of the offers: repeated parameters in one spec, parameters in other orders, "port" and
# "server_port" on unicast offers, "mode" as a list with RECORD in a SETUP for playing, profiles other than RTP/AVP; the tested
# servers answer 461 Unsupported Transport or 400 to offers that combine parameters the transport does not use (e.g.
# "interleaved" with UDP, "client_port" with TCP; GStreamer, MediaMTX), which are replies the spec allows and lead no further.
<tid_udp> ::= <tid_avp> | <tid_avp_udp>
<ts_udp> ::= <tid_udp> ";" <tp_unicast> ";" <tp_client_port>
<ts_tcp> ::= <tid_avp_tcp> ";" <tp_unicast> ";" <tp_interleaved>
<ts_multicast> ::= <tid_udp> ";" <tp_multicast> (";" <tp_destination_mc>)? ";" <tp_port> ";" <tp_ttl>
<ts_record> ::= <tid_avp_tcp> ";" <tp_unicast> ";" <tp_interleaved> ";" <tp_mode_record>
<ts_record_append> ::= <tid_avp_tcp> ";" <tp_unicast> ";" <tp_interleaved> ";" <tp_append> ";" <tp_mode_record>
# the server chooses the multicast address (1.6, 12.39); transport-specs without parameters, destination and source named
<ts_multicast_bare> ::= <tid_udp> ";" <tp_multicast>
<ts_bare> ::= <tid_avp>
# each further parameter of the Transport header is sent on its own, after a transport-spec of its own lower transport (UDP, TCP, multicast):
# destination (bare or named), source, ssrc, append and mode (PLAY, quoted, a list, RECORD) on unicast over UDP and over TCP, and ttl, layers,
# source, ssrc, destination, port and mode on multicast
<ts_udp_extra> ::= <ts_udp> ";" <tp_extra_unicast>
<ts_tcp_extra> ::= <ts_tcp> ";" <tp_extra_unicast>
<ts_multicast_extra> ::= <ts_multicast_bare> ";" <tp_extra_multicast>
<tp_extra_unicast> ::= <tp_destination_sent> | <tp_source_sent> | <tp_ssrc> | <tp_mode_play> | <tp_mode_record> | <tp_append>
<tp_extra_multicast> ::= <tp_ttl> | <tp_layers> | <tp_source_sent> | <tp_ssrc> | <tp_destination_mc> | <tp_port> | <tp_mode_play>
# recording over UDP (RECORD with client_port) and over TCP (interleaved), with and without append
<ts_record_udp> ::= <ts_udp> ";" <tp_mode_record>
<ts_record_udp_append> ::= <ts_udp> ";" <tp_append> ";" <tp_mode_record>
<tp_destination_sent> ::= "destination" | "destination=" <tp_addr_valid>
<tp_source_sent> ::= "source=" <tp_addr_valid>
<tp_destination_mc> ::= "destination=" <mcast_addr>
<mcast_addr> ::= r"22[4-9]\.[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}"
<tp_mode_play> ::= "mode=" (<tp_mode_q_play> | <m_play> | "\"" <m_play> "," <m_record> "\"")
<tp_mode_q_play> ::= "\"" <m_play> "\""
<tp_mode_record> ::= "mode=" (<tp_mode_q_record> | <m_record>)
<tp_mode_q_record> ::= "\"" <m_record> "\""
# the RTCP number is the RTP number plus one where a pair is sent (the second element of the shared rule is optional)
where forall <o> in <ts_udp>: <o>.<tp_client_port>.<tp_portnum_hi> == str(int(<o>.<tp_client_port>.<tp_portnum>) + 1)
where forall <o> in <ts_multicast>: <o>.<tp_port>.<tp_portnum_hi> == str(int(<o>.<tp_port>.<tp_portnum>) + 1)
where forall <o> in <ts_tcp>: <o>.<tp_interleaved>.<tp_channel_hi> == str(int(<o>.<tp_interleaved>.<tp_channel>) + 1)
where forall <o> in <ts_record>: <o>.<tp_interleaved>.<tp_channel_hi> == str(int(<o>.<tp_interleaved>.<tp_channel>) + 1)
where forall <o> in <ts_record_append>: <o>.<tp_interleaved>.<tp_channel_hi> == str(int(<o>.<tp_interleaved>.<tp_channel>) + 1)

# Offers: single alternatives and lists in both orders, so that the server's pick (the first it can serve) varies
# 12.39: a client able to handle unicast and multicast offers two full transport-specs, so a multicast spec comes with a
# unicast one; a client that handles only multicast offers multicast alone.
<transport_offer> ::= <ts_udp> | <ts_tcp> | <ts_udp_extra> | <ts_tcp_extra> | <ts_multicast_extra> | <ts_udp> "," <ts_tcp> | <ts_tcp> "," <ts_udp> | <ts_multicast> "," <ts_udp> | <ts_udp> "," <ts_multicast> | <ts_tcp> "," <ts_multicast> "," <ts_udp> | <ts_multicast_bare> "," <ts_udp> | <ts_multicast> | <ts_multicast_bare> | <ts_bare>

# --- request messages -------------------------------------------------------------------------------
<req_options> ::= <line_options> <hdr_cseq> <crlf>
<req_options_star> ::= <line_options_star> <hdr_cseq> <crlf>
<req_options_feature> ::= <line_options> <hdr_cseq> <hdr_feature> <crlf>
<req_options_star_feature> ::= <line_options_star> <hdr_cseq> <hdr_feature> <crlf>
<req_options_require> ::= <line_options> <hdr_cseq> <hdr_require> <crlf>

# RFC 2326 10.2 DESCRIBE
<req_describe> ::= <line_describe> <hdr_cseq> <hdr_accept> <crlf>
<req_describe_bare> ::= <line_describe> <hdr_cseq> <crlf>
<req_describe_conditional> ::= <line_describe> <hdr_cseq> <hdr_accept> <hdr_if_modified_since> <crlf>
<req_describe_language> ::= <line_describe> <hdr_cseq> <hdr_accept> <hdr_accept_language> <hdr_accept_encoding> <crlf>
<req_describe_encoding> ::= <line_describe> <hdr_cseq> <hdr_accept_encoding> <crlf>
# Request-URI forms of 3.2: the port may be empty or omitted (554 is assumed), the path may be omitted
<req_describe_url> ::= <m_describe> <sp> <rtsp_url_alt> <sp> <rtsp_version> <crlf> <hdr_cseq> <hdr_accept> <crlf>
<req_options_url> ::= <m_options> <sp> <rtsp_url_alt> <sp> <rtsp_version> <crlf> <hdr_cseq> <crlf>

# without an SDP naming the stream (no DESCRIBE yet) the stream URL is guessed from the conventions servers use
<blind_track> ::= "trackID=0" | "streamid=0" | "stream=0" | "track1"
<line_setup_blind> ::= <m_setup> <sp> <req_uri> "/" <blind_track> <sp> <rtsp_version> <crlf>
# SETUP addressed to the aggregate (presentation) URL, which a non-aggregate presentation refuses (459, 11.3.11)
<line_setup_aggregate> ::= <m_setup> <sp> <req_uri> <sp> <rtsp_version> <crlf>
<req_setup_aggregate> ::= <line_setup_aggregate> <hdr_cseq> "Transport: " <transport_offer> <crlf> <crlf>
<req_setup_blind> ::= <line_setup_blind> <hdr_cseq> "Transport: " <transport_offer> <crlf> <crlf>
# RFC 2326 10.4 SETUP
<req_setup> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <crlf>
<req_setup_session> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_session_req> <crlf>
<req_setup_blocksize> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_blocksize> <crlf>
<req_setup_bandwidth> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_bandwidth> <crlf>
<req_setup_cache> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_cache_control> <crlf>
<req_setup_conditional> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_modified_since> <crlf>
<req_setup_if_match> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_match> <crlf>
<req_setup_if_match_any> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_match_any> <crlf>
<req_setup_if_match_etag> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_match_etag> <crlf>
<req_setup_if_match_etag_quoted> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_match_etag_quoted> <crlf>
<req_setup_if_match_etag_weak> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_match_etag_weak> <crlf>
<req_setup_if_match_list> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_if_match_list> <crlf>
<req_setup_conference> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <hdr_conference> <crlf>
<line_setup_record> ::= <m_setup> <sp> <setup_url_record> <sp> <rtsp_version> <crlf>
<setup_url_record> ::= <abs_uri>
where forall <r> in <line_setup_record>: <r>.<setup_url_record> == record_target(<r>.<m_setup>)
<req_setup_record> ::= <line_setup_record> <hdr_cseq> "Transport: " (<ts_record> | <ts_record_append> | <ts_record_udp> | <ts_record_udp_append>) <crlf> <crlf>
<req_setup_record_session> ::= <line_setup_record> <hdr_cseq> "Transport: " (<ts_record> | <ts_record_append> | <ts_record_udp> | <ts_record_udp_append>) <crlf> <hdr_session_req> <crlf>

# RFC 2326 10.5 PLAY
<req_play> ::= <line_play> <hdr_cseq> <hdr_session_req> <crlf>
<req_play_range> ::= <line_play> <hdr_cseq> <hdr_session_req> <hdr_range_req> <crlf>
<req_play_scale> ::= <line_play> <hdr_cseq> <hdr_session_req> <hdr_scale> <crlf>
<req_play_speed> ::= <line_play> <hdr_cseq> <hdr_session_req> <hdr_speed> <crlf>
<req_play_scale_range> ::= <line_play> <hdr_cseq> <hdr_session_req> <hdr_range_req> <hdr_scale> <crlf>
<req_play_speed_range> ::= <line_play> <hdr_cseq> <hdr_session_req> <hdr_range_req> <hdr_speed> <crlf>
<req_play_stream> ::= <line_play_stream> <hdr_cseq> <hdr_session_req> <crlf>
<req_play_aggregate> ::= <line_play_aggregate> <hdr_cseq> <hdr_session_req> <crlf>
# RFC 2326 10.6 PAUSE
<req_pause> ::= <line_pause> <hdr_cseq> <hdr_session_req> <crlf>
<req_pause_range> ::= <line_pause> <hdr_cseq> <hdr_session_req> <hdr_range_pause> <crlf>
<req_pause_stream> ::= <line_pause_stream> <hdr_cseq> <hdr_session_req> <crlf>
<req_pause_aggregate> ::= <line_pause_aggregate> <hdr_cseq> <hdr_session_req> <crlf>
# RFC 2326 10.7 TEARDOWN
<req_teardown> ::= <line_teardown> <hdr_cseq> <hdr_session_req> <crlf>
<req_teardown_stream> ::= <line_teardown_stream> <hdr_cseq> <hdr_session_req> <crlf>
<req_teardown_aggregate> ::= <line_teardown_aggregate> <hdr_cseq> <hdr_session_req> <crlf>
# RFC 2326 10.11 RECORD
<req_record> ::= <line_record> <hdr_cseq> <hdr_session_req> <crlf>
<req_record_range> ::= <line_record> <hdr_cseq> <hdr_session_req> <hdr_range_req> <crlf>
<req_record_scale> ::= <line_record> <hdr_cseq> <hdr_session_req> <hdr_scale> <crlf>
# 12.34: the new scale value takes effect at the time of the Range (play or record)
<req_record_scale_range> ::= <line_record> <hdr_cseq> <hdr_session_req> <hdr_range_req> <hdr_scale> <crlf>
<req_record_stream> ::= <line_record_stream> <hdr_cseq> <hdr_session_req> <crlf>

# ANNOUNCE posts a description: SDP body, Content-Length is required (12.14)
<req_announce> ::= <line_announce> <hdr_cseq> <hdr_content_type_sdp> <hdr_content_length> <crlf> <sdp_sent>
<req_announce_expires> ::= <line_announce> <hdr_cseq> <hdr_content_type_sdp> <hdr_expires> <hdr_content_length> <crlf> <sdp_sent>
# ANNOUNCE inside a session names it (Session is listed for all methods but SETUP and OPTIONS), and may carry the entity
# headers of 8.1 (Content-Base, Content-Location, Content-Language, Date, Last-Modified); TODO: Content-Encoding is left out
# (the sent SDP is not encoded).
<req_announce_session> ::= <line_announce> <hdr_cseq> <hdr_session_req> <hdr_content_type_sdp> <hdr_content_length> <crlf> <sdp_sent>
<req_announce_entity> ::= <line_announce> <hdr_cseq> <hdr_date> <hdr_content_base> <hdr_content_location> <hdr_content_language> <hdr_last_modified> <hdr_content_type_sdp> <hdr_content_length> <crlf> <sdp_sent>
<hdr_content_base> ::= "Content-Base: " <rtsp_url> "/" <crlf>
<hdr_content_location> ::= "Content-Location: " <rtsp_url> <crlf>
<hdr_content_language> ::= "Content-Language: " <lang_tag> ("," <lang_tag>)? <crlf>
<hdr_last_modified> ::= "Last-Modified: " <http_date> <crlf>
where forall <m> in <req_announce_session>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_sent>)))
where forall <m> in <req_announce_entity>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_sent>)))
where forall <m> in <req_announce>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_sent>)))
where forall <m> in <req_announce_expires>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_sent>)))

# GET_PARAMETER / SET_PARAMETER (10.8, 10.9); the body is text/parameters
<req_get_parameter> ::= <line_get_parameter> <hdr_cseq> <crlf>
<req_get_parameter_session> ::= <line_get_parameter> <hdr_cseq> <hdr_session_req> <crlf>
<req_get_parameter_accept> ::= <line_get_parameter> <hdr_cseq> <hdr_accept> <hdr_accept_encoding> <crlf>
<req_get_parameter_session_accept> ::= <line_get_parameter> <hdr_cseq> <hdr_session_req> <hdr_accept> <hdr_accept_encoding> <crlf>
<req_get_parameter_stream> ::= <line_get_parameter_stream> <hdr_cseq> <hdr_session_req> <crlf>
<req_get_parameter_stream_body> ::= <line_get_parameter_stream> <hdr_cseq> <hdr_session_req> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_sent>
where forall <m> in <req_get_parameter_stream_body>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_sent>)))
<req_get_parameter_body> ::= <line_get_parameter> <hdr_cseq> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_sent>
<req_get_parameter_session_body> ::= <line_get_parameter> <hdr_cseq> <hdr_session_req> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_sent>
# RFC 2326 10.9 SET_PARAMETER
<req_set_parameter> ::= <line_set_parameter> <hdr_cseq> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_sent>
<req_set_parameter_session> ::= <line_set_parameter> <hdr_cseq> <hdr_session_req> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_sent>
# the same parameters set again (to the same value) or together with further ones: the body repeats an earlier body
<req_set_parameter_repeat> ::= <line_set_parameter> <hdr_cseq> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_repeat>
<req_set_parameter_stream> ::= <line_set_parameter_stream> <hdr_cseq> <hdr_session_req> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_sent>
<req_set_parameter_stream_repeat> ::= <line_set_parameter_stream> <hdr_cseq> <hdr_session_req> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_repeat>
where forall <m> in <req_set_parameter_stream>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_sent>)))
where forall <m> in <req_set_parameter_stream_repeat>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_repeat>)))
where forall <m> in <req_set_parameter_stream_repeat>: <m>.<params_body_repeat> == repeat_body(<m>)
<req_set_parameter_session_repeat> ::= <line_set_parameter> <hdr_cseq> <hdr_session_req> <hdr_content_type_params> <hdr_content_length> <crlf> <params_body_repeat>
<params_body_repeat> ::= <param_line_sent>{1,4}
where forall <m> in <req_set_parameter_repeat>: <m>.<params_body_repeat> == repeat_body(<m>)
where forall <m> in <req_set_parameter_session_repeat>: <m>.<params_body_repeat> == repeat_body(<m>)
where forall <m> in <req_set_parameter_repeat>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_repeat>)))
where forall <m> in <req_set_parameter_session_repeat>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_repeat>)))
where forall <m> in <req_get_parameter_body>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_sent>)))
where forall <m> in <req_get_parameter_session_body>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_sent>)))
where forall <m> in <req_set_parameter>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_sent>)))
where forall <m> in <req_set_parameter_session>: <m>..<content_length_sent> == str(len(bytes(<m>.<params_body_sent>)))

# extension method: must be answered 501 by a server that does not support it
<req_extension> ::= <line_extension> <hdr_cseq> <crlf>

# ---------------------------------------------------------------------------------------------------
# SDP sent in ANNOUNCE (C): narrowed from <sdp> to values every tested server accepts (a media section needs
# a media type, port, protocol and format list; field texts of free form fail the servers' SDP parsers with 400).
# RFC 8866 forms left out of sent SDP (see the TODO for <sdp_sent> at the end): k= fields, IPv6 and FQDN addresses, multicast c= lines,
# non-RTP protocols, other media types, ports other than 0, session-level information fields with arbitrary text (refused
# with 400 by every tested server).
# 8866 5.7: a connection field is present at the session level (so in every media description); C.1.6: t= carries start and
# stop times; C.2/C.3: with several media sections each has its own a=control.  The requests that break these have
# SDP bodies of their own (<sdp_no_time>, <sdp_no_conn>, <sdp_no_control>).
# ---------------------------------------------------------------------------------------------------
<sdp_sent> ::= <sdp_version_s> <sdp_origin_s> <sdp_session_name_s> <sdp_info_s>? <sdp_uri_s>? <sdp_email_s>? <sdp_phone_s>? <sdp_conn_s> <sdp_bandwidth_s>? <sdp_time_group_s> <sdp_attr_session_s>* <sdp_media_group_s>
# a single media section carries its a=control too (TODO in the grammar: MediaMTX answers the SETUP of a recorded stream without it with 400)
<sdp_media_group_s> ::= <sdp_media_ctl_s> | <sdp_media_ctl_s> <sdp_media_ctl_s>
<sdp_no_time> ::= <sdp_version_s> <sdp_origin_s> <sdp_session_name_s> <sdp_conn_s> <sdp_media_ctl_s>
<sdp_no_conn> ::= <sdp_version_s> <sdp_origin_s> <sdp_session_name_s> <sdp_time_s> <sdp_media_ctl_s>
<sdp_no_control> ::= <sdp_version_s> <sdp_origin_s> <sdp_session_name_s> <sdp_conn_s> <sdp_time_s> <sdp_media_nocontrol_s> <sdp_media_nocontrol_s>
# the sent lines are sequences of the alternatives of the shared field rules in parts/10_common.fan (the first alternatives of each rule)
<sdp_version_s> ::= "v=" <sdp_version_zero> <crlf>
<sdp_origin_s> ::= "o=" (<sdp_user_dash> | <sdp_user_word>) " " <sdp_id_num> " " <sdp_id_num> " " <sdp_nettype_in> " " (<sdp_addrtype_ip4> " " (<sdp_addr_ip4> | <sdp_addr_fqdn>) | <sdp_addrtype_ip6> " " <sdp_addr_ip6>) <crlf>
<sdp_session_name_s> ::= "s=" <sdp_text_word> <crlf>
<sdp_info_s> ::= "i=" <sdp_text_word> <crlf>
<sdp_uri_s> ::= "u=" <sdp_uri_http> <crlf>
<sdp_email_s> ::= "e=" (<sdp_email_addr> | <sdp_email_comment> | <sdp_email_disp>) <crlf>
<sdp_phone_s> ::= "p=" (<sdp_phone_num> | <sdp_phone_comment> | <sdp_phone_disp>) <crlf>
<sdp_conn_s> ::= "c=" <sdp_nettype_in> " " (<sdp_addrtype_ip4> " " (<sdp_addr_ip4> | <sdp_addr_fqdn> | <sdp_addr_mc4>) | <sdp_addrtype_ip6> " " (<sdp_addr_ip6> | <sdp_addr_mc6>)) <crlf>
<sdp_bandwidth_s> ::= "b=" (<sdp_bw_as> | <sdp_bw_ct>) ":" <sdp_bw_num> <crlf>
# 8866 5.9: t= start stop (0 0, a start without stop, a bounded period; <sdp_time_early> < <sdp_time_late>), repeat lines and a zone line that follows repeat lines only (5.11)
<sdp_time_s> ::= "t=" <sdp_time_zero> " " <sdp_time_zero> <crlf> | "t=" <sdp_time_early> " " <sdp_time_zero> <crlf> | "t=" <sdp_time_early> " " <sdp_time_late> <crlf>
<sdp_time_desc_s> ::= <sdp_time_s> (<sdp_repeat_s>{1,2} <sdp_zone_s>?)?
# repeat and zone lines with numbers that fit 63 bits (the typed times of <sdp_typed_small>, the times of <sdp_time_early> / <sdp_time_late>): see the TODO at <sdp_sent>
<sdp_repeat_s> ::= "r=" <sdp_interval_small> " " <sdp_typed_small> (" " <sdp_typed_small>){1,3} <crlf>
<sdp_zone_s> ::= "z=" <sdp_zone_adj_s> (" " <sdp_zone_adj_s>)? <crlf>
<sdp_zone_adj_s> ::= (<sdp_time_early> | <sdp_time_late>) " " "-"? <sdp_typed_small>
<sdp_time_group_s> ::= <sdp_time_desc_s> <sdp_time_desc_s>?
# session level attributes: shared alternatives of <sdp_attr_body>
<sdp_attr_session_s> ::= "a=" (<sdp_attr_flag> | <sdp_attr_tool> | <sdp_attr_type> | "range:" (<npt_unit> <npt_sec> "-" <npt_sec>? | <utc_range>) | <sdp_attr_charset> | <sdp_attr_lang> | <sdp_attr_sdplang> | <sdp_attr_keywds> | <sdp_attr_cat> | <sdp_attr_control_s>) <crlf>
# session-level control (C.1.1, C.3: the aggregate control URL): "*", a relative URL or an absolute one (shared <sdp_control_value> forms)
<sdp_attr_control_s> ::= "control:" (<sdp_control_star> | <sdp_control_rel> | <sdp_control_path> | <sdp_control_abs> | <sdp_control_abs_agg>)
<sdp_media_ctl_s> ::= <sdp_media_audio_s_ctl> | <sdp_media_video_s_ctl> | <sdp_media_other_s_ctl>
<sdp_media_nocontrol_s> ::= <sdp_media_audio_s_nc> | <sdp_media_video_s_nc>
# media sections: the m= line (media type, port, port/count, protocol, formats), the media-level lines and the rtpmap of each format
<sdp_port_s> ::= <sdp_port_zero> | <sdp_port_udp>
<sdp_proto_s> ::= <sdp_proto_avp> | <sdp_proto_avpf> | <sdp_proto_savp> | <sdp_proto_savpf>
<sdp_portc_s> ::= <sdp_port_s> | <sdp_port_udp> "/" <sdp_port_count_num>
<sdp_media_lines_s> ::= <sdp_info_s>? <sdp_conn_s>? <sdp_bandwidth_s>?
<sdp_aud_s> ::= <sdp_aud_pcmu> | <sdp_aud_pcma> | <sdp_aud_l16> | <sdp_aud_opus> | <sdp_aud_multi>
<sdp_vid_s> ::= <sdp_vid_h264> | <sdp_vid_h265> | <sdp_vid_vp8> | <sdp_vid_jpeg> | <sdp_vid_multi>
<sdp_oth_s> ::= <sdp_text_t140> | <sdp_app_mpeg4> | <sdp_msg_t140> | <sdp_aud_udp> | <sdp_vid_udp>
# proto udp: the fmt names a media type (8866 5.14), no rtpmap
<sdp_aud_udp> ::= "m=" <sdp_mt_audio> " " <sdp_port_s> " " <sdp_proto_udp> " " <sdp_fmt_name_pcmu> <crlf> <sdp_media_lines_s>
<sdp_vid_udp> ::= "m=" <sdp_mt_video> " " <sdp_port_s> " " <sdp_proto_udp> " " <sdp_fmt_name_h264> <crlf> <sdp_media_lines_s>
<sdp_msg_t140> ::= "m=" <sdp_mt_message> " " <sdp_port_s> " " <sdp_proto_s> " " <sdp_fmt_t140> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_t140> <crlf>
<sdp_aud_pcmu> ::= "m=" <sdp_mt_audio> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_pcmu> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_pcmu> <crlf>
<sdp_aud_pcma> ::= "m=" <sdp_mt_audio> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_pcma> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_pcma> <crlf>
<sdp_aud_l16> ::= "m=" <sdp_mt_audio> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_l16> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_l16> <crlf>
<sdp_aud_opus> ::= "m=" <sdp_mt_audio> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_opus> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_opus> <crlf> ("a=fmtp:" <sdp_fmtp_opus> <crlf>)?
<sdp_aud_multi> ::= "m=" <sdp_mt_audio> " " <sdp_port_s> " " <sdp_proto_s> " " <sdp_fmt_pcmu> " " <sdp_fmt_pcma> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_pcmu> <crlf> "a=rtpmap:" <sdp_rtpmap_pcma> <crlf>
<sdp_vid_h264> ::= "m=" <sdp_mt_video> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_h264> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_h264> <crlf> ("a=fmtp:" <sdp_fmtp_h264> <crlf>)?
<sdp_vid_h265> ::= "m=" <sdp_mt_video> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_h265> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_h265> <crlf>
<sdp_vid_vp8> ::= "m=" <sdp_mt_video> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_vp8> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_vp8> <crlf>
<sdp_vid_jpeg> ::= "m=" <sdp_mt_video> " " <sdp_portc_s> " " <sdp_proto_s> " " <sdp_fmt_jpeg> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_jpeg> <crlf>
<sdp_vid_multi> ::= "m=" <sdp_mt_video> " " <sdp_port_s> " " <sdp_proto_s> " " <sdp_fmt_h264> " " <sdp_fmt_vp8> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_h264> <crlf> "a=rtpmap:" <sdp_rtpmap_vp8> <crlf>
<sdp_text_t140> ::= "m=" <sdp_mt_text> " " <sdp_port_s> " " <sdp_proto_s> " " <sdp_fmt_t140> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_t140> <crlf>
<sdp_app_mpeg4> ::= "m=" <sdp_mt_application> " " <sdp_port_s> " " <sdp_proto_s> " " <sdp_fmt_mpeg4> <crlf> <sdp_media_lines_s> "a=rtpmap:" <sdp_rtpmap_mpeg4> <crlf>
<sdp_media_audio_s_ctl> ::= <sdp_aud_s> <sdp_media_attr_s>* <sdp_control_s>
<sdp_media_video_s_ctl> ::= <sdp_vid_s> <sdp_media_attr_s>* <sdp_control_s>
<sdp_media_other_s_ctl> ::= <sdp_oth_s> <sdp_media_attr_s>* <sdp_control_s>
<sdp_media_audio_s_nc> ::= <sdp_aud_s>
<sdp_media_video_s_nc> ::= <sdp_vid_s>
<sdp_media_attr_s> ::= "a=" (<sdp_attr_flag> | <sdp_attr_ptime> | <sdp_attr_maxptime> | <sdp_attr_orient> | <sdp_attr_framerate> | <sdp_attr_quality> | <sdp_attr_lang> | <sdp_attr_sdplang>) <crlf>
<sdp_control_s> ::= "a=control:" (<sdp_control_rel> | <sdp_control_path> | <sdp_control_abs>) <crlf>
# text/parameters body sent in GET_PARAMETER / SET_PARAMETER (10.8, 10.9)
<params_body_sent> ::= <param_line_sent>{1,3}
<param_line_sent> ::= r"(?!transport|client_port|server_port|interleaved|ssrc|source|destination|unicast|multicast|append|ttl|layers|port|mode)[a-z_]{3,12}" (": " r"[A-Za-z0-9._-]{1,12}")? <crlf>

# ===================================================================================================
# Authentication (RFC 2326 12.5/12.26/12.44, RFC 7617 Basic, RFC 7616 Digest)
# DESCRIBE may carry the credentials the server is configured with (USER, PASSWORD), Basic or Digest (the Digest forms:
# RFC 2069-compatible without qop, qop=auth, qop=auth-int, userhash); further DESCRIBE requests send wrong values only
# (Basic: one for the user name, one for the password; Digest: one for the user name, one for the password).
# TODO: RFC 2326 12.5, <hdr_auth_basic>: credentials are sent in DESCRIBE only (<req_describe_basic>), not in every request:
#   an optional header with generators in all ~40 request types made Fandango take ~10 s on the first use of each
#   request type (20 sessions in 80 s against 65 without).  Digest credentials answer the challenge of an earlier
#   401 reply of the connection (recorded by ClientNetworkParty, recalled by the generators below).
# TODO: RFC 7616 3.4, <cred_digest>: `where` equalities that copy realm, nonce, uri and the response digest from the
#   challenge and the request line slowed Fandango down (verify.py, 300 s, three servers in parallel: 0.2 messages
#   sent per second, 20-36 sessions per server, Fandango's delay 13-16 s at 95 % and one silence of 41 s; with them
#   removed: 65 sessions in 80 s, median delay 100 ms), so the digest values come from a recording/recalling generator
#   pair and the Digest credentials are sent only in DESCRIBE (<req_describe_digest>), whose method and URL are known.
# TODO: RFC 7616 3.4 charset=UTF-8 and non-ASCII user names (the configured user is ASCII).
# ===================================================================================================
_CH_PARAM = re.compile(r"[ \t,]*([A-Za-z0-9_.!#$%&'*+^`|~-]+)[ \t]*=[ \t]*(?:\"((?:[^\"\\]|\\.)*)\"|([^,\s]*))")
_CH_SCHEME = re.compile(r"[ \t,]*([A-Za-z0-9._~+/-]+)")


def parse_digest_challenge(text):
    """Parameters (lower-case names) of the first Digest challenge of the WWW-Authenticate headers of a reply (RFC 9110
    11.6.1: a header is a list of challenges, the Digest one may stand anywhere in it), None if there is none."""
    for m in re.finditer(r"(?im)^www-authenticate:[ \t]*([^\r\n]*)", text):
        value, pos, cur = m.group(1), 0, None
        while pos < len(value):
            p = _CH_PARAM.match(value, pos) if cur is not None else None
            if p:
                cur[1][p.group(1).lower()] = p.group(2) if p.group(2) is not None else p.group(3)
                pos = p.end()
                continue
            sch = _CH_SCHEME.match(value, pos)
            if not sch:
                break
            if cur is not None and cur[0].lower() == "digest":
                return cur[1]
            cur = (sch.group(1), {})
            pos = sch.end()
        if cur is not None and cur[0].lower() == "digest":
            return cur[1]
    return None


def digest_opaque_count():
    """RFC 7616 3.4: opaque is returned as the server supplied it, so it is sent only when the challenge carried one."""
    return 1 if "opaque" in History.challenge else 0


def digest_response_wrong_user_q(qop):
    return digest_response(qop, user=digest_wrong_user())


def digest_response_wrong_password_q(qop):
    return digest_response(qop, password=digest_wrong_user())


REPLY_NODES = REPLY_NODES + ("<reply_401_digest_noqop>", "<reply_401_digest_noqop_uh>", "<reply_401_digest_auth>", "<reply_401_digest_auth_uh>",
                             "<reply_401_digest_int>", "<reply_401_digest_int_uh>", "<reply_401_digest_both>", "<reply_401_digest_both_uh>")

<hdr_auth_basic> ::= "Authorization: Basic " <basic_token> <crlf>
<basic_token> ::= r"[A-Za-z0-9+/]+={0,2}" := basic_token(USER, PASSWORD)

# --- Digest (RFC 7616 3.4) --------------------------------------------------------------------------------
<hdr_auth_digest> ::= "Authorization: " <cred_digest> <crlf>
<hdr_auth_digest_auth> ::= "Authorization: " <cred_digest_auth> <crlf>
<hdr_auth_digest_int> ::= "Authorization: " <cred_digest_int> <crlf>
<hdr_auth_digest_userhash> ::= "Authorization: " <cred_digest_userhash> <crlf>
<hdr_auth_digest_userhash_plain> ::= "Authorization: " <cred_digest_userhash_plain> <crlf>
<hdr_auth_digest_userhash_int> ::= "Authorization: " <cred_digest_userhash_int> <crlf>
<hdr_auth_digest_wrong_user> ::= "Authorization: " <cred_digest_wrong_user> <crlf>
<hdr_auth_digest_wrong_user_plain> ::= "Authorization: " <cred_digest_wrong_user_plain> <crlf>
<hdr_auth_digest_wrong_user_int> ::= "Authorization: " <cred_digest_wrong_user_int> <crlf>
<hdr_auth_digest_wrong_password> ::= "Authorization: " <cred_digest_wrong_password> <crlf>
<hdr_auth_digest_wrong_password_plain> ::= "Authorization: " <cred_digest_wrong_password_plain> <crlf>
<hdr_auth_digest_wrong_password_int> ::= "Authorization: " <cred_digest_wrong_password_int> <crlf>
<hdr_auth_digest_wrong_user_uh> ::= "Authorization: " <cred_digest_wrong_user_uh> <crlf>
<hdr_auth_digest_wrong_user_uh_plain> ::= "Authorization: " <cred_digest_wrong_user_uh_plain> <crlf>
<hdr_auth_digest_wrong_user_uh_int> ::= "Authorization: " <cred_digest_wrong_user_uh_int> <crlf>
<hdr_auth_digest_wrong_password_uh> ::= "Authorization: " <cred_digest_wrong_password_uh> <crlf>
<hdr_auth_digest_wrong_password_uh_plain> ::= "Authorization: " <cred_digest_wrong_password_uh_plain> <crlf>
<hdr_auth_digest_wrong_password_uh_int> ::= "Authorization: " <cred_digest_wrong_password_uh_int> <crlf>
# RFC 7616 3.4 Authorization (the response of a challenge without qop: RFC 2069 form; with the challenge's qop=auth / auth-int).
# The credentials come in the three response forms (plain = no qop, auth, auth-int), each with the configured value, the hashed
# user name (userhash=true, only after a challenge that carries userhash=true: 3.4.4) and the two kinds of wrong values.
<cred_digest> ::= "Digest " <dg_username> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_response_plain> <dg_opaque>
<cred_digest_auth> ::= "Digest " <dg_username> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_auth> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_auth> <dg_opaque>
<cred_digest_int> ::= "Digest " <dg_username> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_int> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_int> <dg_opaque>
<cred_digest_userhash> ::= "Digest " <dg_username_hashed> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_auth> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_userhash> ", userhash=true" <dg_opaque>
<cred_digest_userhash_plain> ::= "Digest " <dg_username_hashed> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_response_userhash_plain> ", userhash=true" <dg_opaque>
<cred_digest_userhash_int> ::= "Digest " <dg_username_hashed> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_int> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_userhash_int> ", userhash=true" <dg_opaque>
<cred_digest_wrong_user> ::= "Digest " <dg_username_wrong> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_auth> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_user> <dg_opaque>
<cred_digest_wrong_user_plain> ::= "Digest " <dg_username_wrong> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_response_wrong_user_plain> <dg_opaque>
<cred_digest_wrong_user_int> ::= "Digest " <dg_username_wrong> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_int> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_user_int> <dg_opaque>
<cred_digest_wrong_password> ::= "Digest " <dg_username> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_auth> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_password> <dg_opaque>
<cred_digest_wrong_password_plain> ::= "Digest " <dg_username> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_response_wrong_password_plain> <dg_opaque>
<cred_digest_wrong_password_int> ::= "Digest " <dg_username> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_int> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_password_int> <dg_opaque>
# the wrong-value requests after a challenge with userhash=true hash the user name too (3.4.4: the client MUST hash it): the wrong user
# name is hashed (a user hash the server has no user for), the wrong password goes with the hash of the configured user
<cred_digest_wrong_user_uh> ::= "Digest " <dg_username_hashed_wrong> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_auth> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_user> ", userhash=true" <dg_opaque>
<cred_digest_wrong_user_uh_plain> ::= "Digest " <dg_username_hashed_wrong> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_response_wrong_user_plain> ", userhash=true" <dg_opaque>
<cred_digest_wrong_user_uh_int> ::= "Digest " <dg_username_hashed_wrong> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_int> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_user_int> ", userhash=true" <dg_opaque>
<cred_digest_wrong_password_uh> ::= "Digest " <dg_username_hashed> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_auth> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_password> ", userhash=true" <dg_opaque>
<cred_digest_wrong_password_uh_plain> ::= "Digest " <dg_username_hashed> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_response_wrong_password_plain> ", userhash=true" <dg_opaque>
<cred_digest_wrong_password_uh_int> ::= "Digest " <dg_username_hashed> ", " <dg_realm> ", " <dg_nonce> ", " <dg_uri> <dg_algorithm> ", " <dg_qop_int> ", " <dg_nc> ", " <dg_cnonce> ", " <dg_response_wrong_password_int> ", userhash=true" <dg_opaque>
<dg_username_hashed_wrong> ::= "username=\"" <dg_userhash_wrong_value> "\""
<dg_userhash_wrong_value> ::= r"[0-9a-f]{32,128}" := digest_userhash_wrong()
<dg_username> ::= "username=\"" <dg_username_value> "\""
<dg_username_value> ::= <dg_char_star> := USER
<dg_username_hashed> ::= "username=\"" <dg_userhash_value> "\""
<dg_userhash_value> ::= r"[0-9a-f]{32,128}" := digest_userhash()
<dg_username_wrong> ::= "username=\"" <dg_wrong_value> "\""
<dg_wrong_value> ::= <dg_char_star> := digest_wrong_user()
<dg_realm> ::= "realm=\"" <dg_realm_value> "\""
<dg_realm_value> ::= <dg_char_star> := History.challenge.get("realm", "rtsp")
<dg_nonce> ::= "nonce=\"" <dg_nonce_value> "\""
<dg_nonce_value> ::= <dg_char_star> := History.challenge.get("nonce", "0")
<dg_uri> ::= "uri=\"" <dg_uri_value> "\""
<dg_uri_value> ::= <dg_char_star> := describe_uri()
<dg_algorithm> ::= ", algorithm=" <dg_algorithm_value>
<dg_algorithm_value> ::= r"[A-Za-z0-9-]+" := History.challenge.get("algorithm", "MD5")
<dg_qop_auth> ::= "qop=auth"
<dg_qop_int> ::= "qop=auth-int"
<dg_nc> ::= "nc=00000001"
<dg_cnonce> ::= "cnonce=\"" <dg_cnonce_value> "\""
<dg_cnonce_value> ::= r"[0-9a-f]{16}" := digest_cnonce()
<dg_response_plain> ::= "response=\"" <dg_response_plain_value> "\""
<dg_response_plain_value> ::= r"[0-9a-f]{32,128}" := digest_response("")
<dg_response_auth> ::= "response=\"" <dg_response_auth_value> "\""
<dg_response_auth_value> ::= r"[0-9a-f]{32,128}" := digest_response("auth")
<dg_response_int> ::= "response=\"" <dg_response_int_value> "\""
<dg_response_int_value> ::= r"[0-9a-f]{32,128}" := digest_response("auth-int")
<dg_response_userhash> ::= "response=\"" <dg_response_userhash_value> "\""
<dg_response_userhash_value> ::= r"[0-9a-f]{32,128}" := digest_response("auth")
<dg_response_userhash_plain> ::= "response=\"" <dg_response_userhash_plain_value> "\""
<dg_response_userhash_plain_value> ::= r"[0-9a-f]{32,128}" := digest_response("")
<dg_response_userhash_int> ::= "response=\"" <dg_response_userhash_int_value> "\""
<dg_response_userhash_int_value> ::= r"[0-9a-f]{32,128}" := digest_response("auth-int")
<dg_response_wrong_user_plain> ::= "response=\"" <dg_response_wrong_user_plain_value> "\""
<dg_response_wrong_user_plain_value> ::= r"[0-9a-f]{32,128}" := digest_response_wrong_user_q("")
<dg_response_wrong_user_int> ::= "response=\"" <dg_response_wrong_user_int_value> "\""
<dg_response_wrong_user_int_value> ::= r"[0-9a-f]{32,128}" := digest_response_wrong_user_q("auth-int")
<dg_response_wrong_password_plain> ::= "response=\"" <dg_response_wrong_password_plain_value> "\""
<dg_response_wrong_password_plain_value> ::= r"[0-9a-f]{32,128}" := digest_response_wrong_password_q("")
<dg_response_wrong_password_int> ::= "response=\"" <dg_response_wrong_password_int_value> "\""
<dg_response_wrong_password_int_value> ::= r"[0-9a-f]{32,128}" := digest_response_wrong_password_q("auth-int")
<dg_response_wrong_user> ::= "response=\"" <dg_response_wrong_user_value> "\""
<dg_response_wrong_user_value> ::= r"[0-9a-f]{32,128}" := digest_response_wrong_user()
<dg_response_wrong_password> ::= "response=\"" <dg_response_wrong_password_value> "\""
<dg_response_wrong_password_value> ::= r"[0-9a-f]{32,128}" := digest_response_wrong_password()
# RFC 7616 3.4: "The values of the opaque and algorithm fields must be those supplied in the WWW-Authenticate response header field":
# opaque is sent (unchanged) only when the challenge carried one; digest_opaque_count() reads the recorded challenge.
<dg_opaque> ::= <dg_opaque_item>{digest_opaque_count()}
<dg_opaque_item> ::= ", opaque=\"" <dg_opaque_value> "\""
<dg_opaque_value> ::= <dg_char_star> := History.challenge.get("opaque", "")

# --- requests with wrong values only: one for the user name, one for the password ---------------------------
<hdr_auth_wrong_user> ::= "Authorization: Basic " <basic_token_wrong_user> <crlf>
<basic_token_wrong_user> ::= r"[A-Za-z0-9+/]+={0,2}" := basic_token_wrong(True)
<hdr_auth_wrong_password> ::= "Authorization: Basic " <basic_token_wrong_password> <crlf>
<basic_token_wrong_password> ::= r"[A-Za-z0-9+/]+={0,2}" := basic_token_wrong(False)
<req_describe_basic> ::= <line_describe> <hdr_cseq> <hdr_auth_basic> <hdr_accept> <crlf>
<req_describe_wrong_user> ::= <line_describe> <hdr_cseq> <hdr_auth_wrong_user> <hdr_accept> <crlf>
<req_describe_wrong_password> ::= <line_describe> <hdr_cseq> <hdr_auth_wrong_password> <hdr_accept> <crlf>
<req_describe_digest> ::= <line_describe> <hdr_cseq> <hdr_auth_digest> <hdr_accept> <crlf>
<req_describe_digest_auth> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_auth> <hdr_accept> <crlf>
<req_describe_digest_int> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_int> <hdr_accept> <crlf>
<req_describe_digest_userhash> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_userhash> <hdr_accept> <crlf>
<req_describe_digest_userhash_plain> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_userhash_plain> <hdr_accept> <crlf>
<req_describe_digest_userhash_int> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_userhash_int> <hdr_accept> <crlf>
<req_describe_digest_wrong_user> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_user> <hdr_accept> <crlf>
<req_describe_digest_wrong_user_plain> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_user_plain> <hdr_accept> <crlf>
<req_describe_digest_wrong_user_int> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_user_int> <hdr_accept> <crlf>
<req_describe_digest_wrong_password> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_password> <hdr_accept> <crlf>
<req_describe_digest_wrong_password_plain> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_password_plain> <hdr_accept> <crlf>
<req_describe_digest_wrong_password_int> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_password_int> <hdr_accept> <crlf>
<req_describe_digest_wrong_user_uh> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_user_uh> <hdr_accept> <crlf>
<req_describe_digest_wrong_user_uh_plain> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_user_uh_plain> <hdr_accept> <crlf>
<req_describe_digest_wrong_user_uh_int> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_user_uh_int> <hdr_accept> <crlf>
<req_describe_digest_wrong_password_uh> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_password_uh> <hdr_accept> <crlf>
<req_describe_digest_wrong_password_uh_plain> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_password_uh_plain> <hdr_accept> <crlf>
<req_describe_digest_wrong_password_uh_int> ::= <line_describe> <hdr_cseq> <hdr_auth_digest_wrong_password_uh_int> <hdr_accept> <crlf>
# The Digest requests answer a challenge (RFC 7616 3.4: realm, nonce, opaque, qop and algorithm come from it), so every Digest request
# is opened by a request nonterminal of its own after a 401 that carries a Digest challenge (<xchg_auth_challenge>); the wrong-value
# Digest requests too, in the response form the challenge allows (no qop, auth, auth-int).  Only Basic (its credentials need no
# challenge data) stays available in every state.
<req_auth_any> ::= <req_describe_basic> | <req_describe_wrong_user> | <req_describe_wrong_password>
<req_describe_digest_after_challenge> ::= <req_describe_digest>
<req_describe_digest_auth_after_challenge> ::= <req_describe_digest_auth>
<req_describe_digest_int_after_challenge> ::= <req_describe_digest_int>
<req_describe_digest_userhash_after_challenge> ::= <req_describe_digest_userhash>
<req_describe_digest_userhash_plain_after_challenge> ::= <req_describe_digest_userhash_plain>
<req_describe_digest_userhash_int_after_challenge> ::= <req_describe_digest_userhash_int>
<req_describe_digest_wrong_user_after_challenge> ::= <req_describe_digest_wrong_user>
<req_describe_digest_wrong_user_plain_after_challenge> ::= <req_describe_digest_wrong_user_plain>
<req_describe_digest_wrong_user_int_after_challenge> ::= <req_describe_digest_wrong_user_int>
<req_describe_digest_wrong_password_after_challenge> ::= <req_describe_digest_wrong_password>
<req_describe_digest_wrong_password_plain_after_challenge> ::= <req_describe_digest_wrong_password_plain>
<req_describe_digest_wrong_password_int_after_challenge> ::= <req_describe_digest_wrong_password_int>
<req_describe_digest_wrong_user_uh_after_challenge> ::= <req_describe_digest_wrong_user_uh>
<req_describe_digest_wrong_user_uh_plain_after_challenge> ::= <req_describe_digest_wrong_user_uh_plain>
<req_describe_digest_wrong_user_uh_int_after_challenge> ::= <req_describe_digest_wrong_user_uh_int>
<req_describe_digest_wrong_password_uh_after_challenge> ::= <req_describe_digest_wrong_password_uh>
<req_describe_digest_wrong_password_uh_plain_after_challenge> ::= <req_describe_digest_wrong_password_uh_plain>
<req_describe_digest_wrong_password_uh_int_after_challenge> ::= <req_describe_digest_wrong_password_uh_int>
# the legacy request without qop to a challenge that offers qop: qop is optional "in order to preserve backward compatibility with a
# minimal implementation of RFC 2069, but SHOULD be used if the server indicated that qop is supported" (3.4)
# This request is a nonterminal of its own and the exchange accepts every reply (<auth_final_keep>, <auth_final_redirect>): after a
# challenge that names a -sess algorithm its response cannot be verified (the cnonce is part of A1 but is sent only with qop), so no
# reply is required of the server to it.
<req_describe_digest_legacy_after_challenge> ::= <req_describe_digest>
# after a challenge with userhash=true the same request with the hashed user name (3.4.4: the client MUST hash it)
<req_describe_digest_legacy_uh_after_challenge> ::= <req_describe_digest_userhash_plain>
# Requests that break "if ... the userhash parameter value ... is set to "true", then the client MUST calculate a hash of the username
# ... and include the userhash parameter" (3.4.4): the plain user name with the valid credentials, in the response form the
# challenge's qop allows.  Every reply is accepted.
<req_describe_digest_break_userhash_plain> ::= <req_describe_digest>
<req_describe_digest_break_userhash_auth> ::= <req_describe_digest_auth>
<req_describe_digest_break_userhash_int> ::= <req_describe_digest_int>
# the qop breaking requests behind a challenge with userhash=true keep the hashed user name (they break the qop requirement only)
<req_describe_digest_break_qop_auth_uh> ::= <req_describe_digest_userhash>
<req_describe_digest_break_qop_int_uh> ::= <req_describe_digest_userhash_int>
# Requests that break "Its value MUST be one of the alternatives the server indicated it supports in the WWW-Authenticate header
# field" (3.4): qop=auth to a challenge without qop or with auth-int only, qop=auth-int to one with auth only.  Every reply is accepted.
<req_describe_digest_break_qop_auth> ::= <req_describe_digest_auth>
<req_describe_digest_break_qop_int> ::= <req_describe_digest_int>

# --- Digest challenges (RFC 7616 3.3, RFC 9110 11.6.1: WWW-Authenticate is a list of challenges, the Digest one may stand anywhere) ---
# The challenge is parsed into the classes that decide which Digest requests are valid: the qop alternatives it offers (none / auth /
# auth-int / both) and whether it carries userhash=true (3.4.4).  A challenge without qop that names a -sess algorithm has no valid
# answer (the cnonce MUST NOT ... without qop: 3.4.1 requires cnonce only with qop) and parses as an ordinary error reply, like a
# challenge with an unknown algorithm or a qop list that offers neither auth nor auth-int.  Each challenge falls into one class:
# the class of a parameter list is decided by the first qop / userhash=true parameter.
<dgc_sep> ::= <ows> "," <ows>
<dgc_name_other> ::= r"(?!(?:[Qq][Oo][Pp]|[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh]|[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm])(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+"
<dgc_k> ::= <dgc_name_other> <bws> "=" <bws> (<token> | <quoted_string>)
<dgc_true> ::= r"[Tt][Rr][Uu][Ee]"
<dgc_ut> ::= r"[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh]" <bws> "=" <bws> (<dgc_true> | "\"" <dgc_true> "\"")
<dgc_uf> ::= r"[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh]" <bws> "=" <bws> r"(?!(?:[Tt][Rr][Uu][Ee])(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+"
<dgc_algo_md5> ::= r"[Mm][Dd]5"
<dgc_algo_sha256> ::= r"[Ss][Hh][Aa]-256"
<dgc_algo_sha512_256> ::= r"[Ss][Hh][Aa]-512-256"
<dgc_algo_md5_sess> ::= r"[Mm][Dd]5-[Ss][Ee][Ss][Ss]"
<dgc_algo_sha256_sess> ::= r"[Ss][Hh][Aa]-256-[Ss][Ee][Ss][Ss]"
<dgc_algo_sha512_256_sess> ::= r"[Ss][Hh][Aa]-512-256-[Ss][Ee][Ss][Ss]"
<dgc_algo_nosess> ::= <dgc_algo_md5> | <dgc_algo_sha256> | <dgc_algo_sha512_256>
<dgc_algo_sess> ::= <dgc_algo_md5_sess> | <dgc_algo_sha256_sess> | <dgc_algo_sha512_256_sess>
# the value is a token (3.3: "a sender MUST NOT generate the quoted string syntax" for algorithm); a receiver accepts the quoted form too
# (MediaMTX sends algorithm="MD5": a server deviation the session must go on past, the grammar enforces no sender rule here)
<dgc_a> ::= r"[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm]" <bws> "=" <bws> (<dgc_algo_nosess> | <dgc_algo_sess> | "\"" <dgc_algo_nosess> "\"" | "\"" <dgc_algo_sess> "\"")
<dgc_a_ns> ::= r"[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm]" <bws> "=" <bws> (<dgc_algo_nosess> | "\"" <dgc_algo_nosess> "\"")
# qop values: an unquoted single token, or a quoted list of tokens; unrecognized options are ignored (3.3)
<dgc_qop_other> ::= r"(?!(?:[Aa][Uu][Tt][Hh]|[Aa][Uu][Tt][Hh]-[Ii][Nn][Tt])(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#$%&'*+.^_`|~0-9A-Za-z-]+"
<dgc_qop_auth_tok> ::= r"[Aa][Uu][Tt][Hh]"
<dgc_qop_int_tok> ::= r"[Aa][Uu][Tt][Hh]-[Ii][Nn][Tt]"
<dgc_ql_auth> ::= (<dgc_qop_other> <dgc_sep>)* <dgc_qop_auth_tok> (<dgc_sep> (<dgc_qop_other> | <dgc_qop_auth_tok>))*
<dgc_ql_int> ::= (<dgc_qop_other> <dgc_sep>)* <dgc_qop_int_tok> (<dgc_sep> (<dgc_qop_other> | <dgc_qop_int_tok>))*
<dgc_ql_both> ::= ((<dgc_qop_other> <dgc_sep>)* <dgc_qop_auth_tok> (<dgc_sep> (<dgc_qop_other> | <dgc_qop_auth_tok>))* <dgc_sep> <dgc_qop_int_tok>
  | (<dgc_qop_other> <dgc_sep>)* <dgc_qop_int_tok> (<dgc_sep> (<dgc_qop_other> | <dgc_qop_int_tok>))* <dgc_sep> <dgc_qop_auth_tok>) (<dgc_sep> (<dgc_qop_other> | <dgc_qop_auth_tok> | <dgc_qop_int_tok>))*
<dgc_q_auth> ::= r"[Qq][Oo][Pp]" <bws> "=" <bws> (<dgc_qop_auth_tok> | "\"" <ows> <dgc_ql_auth> <ows> "\"")
<dgc_q_int> ::= r"[Qq][Oo][Pp]" <bws> "=" <bws> (<dgc_qop_int_tok> | "\"" <ows> <dgc_ql_int> <ows> "\"")
<dgc_q_both> ::= r"[Qq][Oo][Pp]" <bws> "=" <bws> "\"" <ows> <dgc_ql_both> <ows> "\""
# parameters other than qop and userhash=true (x), and with userhash=true (xu); the "n" forms leave out -sess algorithms
<dgc_x> ::= <dgc_k> | <dgc_uf> | <dgc_a>
<dgc_xu> ::= <dgc_x> | <dgc_ut>
<dgc_xn> ::= <dgc_k> | <dgc_uf> | <dgc_a_ns>
<dgc_xnu> ::= <dgc_xn> | <dgc_ut>
<chal_dg_noqop> ::= "Digest" " " <dgc_xn> (<dgc_sep> <dgc_xn>)*
<chal_dg_noqop_uh> ::= "Digest" " " (<dgc_xn> <dgc_sep>)* <dgc_ut> (<dgc_sep> <dgc_xnu>)*
<chal_dg_auth> ::= "Digest" " " (<dgc_x> <dgc_sep>)* <dgc_q_auth> (<dgc_sep> <dgc_x>)*
<chal_dg_int> ::= "Digest" " " (<dgc_x> <dgc_sep>)* <dgc_q_int> (<dgc_sep> <dgc_x>)*
<chal_dg_both> ::= "Digest" " " (<dgc_x> <dgc_sep>)* <dgc_q_both> (<dgc_sep> <dgc_x>)*
<chal_dg_auth_uh> ::= "Digest" " " ((<dgc_x> <dgc_sep>)* <dgc_ut> (<dgc_sep> <dgc_xu>)* <dgc_sep> <dgc_q_auth> (<dgc_sep> <dgc_xu>)*
  | (<dgc_x> <dgc_sep>)* <dgc_q_auth> (<dgc_sep> <dgc_x>)* <dgc_sep> <dgc_ut> (<dgc_sep> <dgc_xu>)*)
<chal_dg_int_uh> ::= "Digest" " " ((<dgc_x> <dgc_sep>)* <dgc_ut> (<dgc_sep> <dgc_xu>)* <dgc_sep> <dgc_q_int> (<dgc_sep> <dgc_xu>)*
  | (<dgc_x> <dgc_sep>)* <dgc_q_int> (<dgc_sep> <dgc_x>)* <dgc_sep> <dgc_ut> (<dgc_sep> <dgc_xu>)*)
<chal_dg_both_uh> ::= "Digest" " " ((<dgc_x> <dgc_sep>)* <dgc_ut> (<dgc_sep> <dgc_xu>)* <dgc_sep> <dgc_q_both> (<dgc_sep> <dgc_xu>)*
  | (<dgc_x> <dgc_sep>)* <dgc_q_both> (<dgc_sep> <dgc_x>)* <dgc_sep> <dgc_ut> (<dgc_sep> <dgc_xu>)*)
# the challenges of the list that come before the Digest one are no Digest challenges; the ones after it are any challenges
<challenge_nd> ::= <basic_challenge> | <other_challenge>
<dgc_before> ::= (<challenge_nd> <dgc_sep>)*
<dgc_after> ::= (<dgc_sep> <challenge>)*
<rh_wa_dg_noqop> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_noqop> <dgc_after> <ows> <crlf>
<rh_wa_dg_noqop_uh> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_noqop_uh> <dgc_after> <ows> <crlf>
<rh_wa_dg_auth> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_auth> <dgc_after> <ows> <crlf>
<rh_wa_dg_auth_uh> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_auth_uh> <dgc_after> <ows> <crlf>
<rh_wa_dg_int> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_int> <dgc_after> <ows> <crlf>
<rh_wa_dg_int_uh> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_int_uh> <dgc_after> <ows> <crlf>
<rh_wa_dg_both> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_both> <dgc_after> <ows> <crlf>
<rh_wa_dg_both_uh> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <dgc_before> <chal_dg_both_uh> <dgc_after> <ows> <crlf>
<rh_wa_nodigest> ::= r"[Ww][Ww][Ww]-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]" ":" <ows> <challenge_nd> (<dgc_sep> <challenge_nd>)* <ows> <crlf>
<rhdr_pre> ::= <rh_cseq> | <rh_session> | <rh_transport> | <rh_content_base> | <rh_content_location> | <rh_public> | <rh_allow> | <rh_range> | <rh_rtp_info> | <rh_scale> | <rh_unsupported> | <rh_proxy_authenticate> | <rh_authentication_info> | <rh_location> | <rh_timestamp> | <rh_generic> | <rh_wa_nodigest> | <rh_ct_sdp> | <rh_ct_params> | <rh_ct_other> | <rhdr_length>
<status_line_401> ::= <rtsp_version> " " <code_401> " " <reason> <crlf>
# the first Digest challenge of the reply decides (the headers before it carry none)
<reply_401_digest_noqop> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_noqop> <rhdr_any_star> <crlf>
<reply_401_digest_noqop_uh> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_noqop_uh> <rhdr_any_star> <crlf>
<reply_401_digest_auth> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_auth> <rhdr_any_star> <crlf>
<reply_401_digest_auth_uh> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_auth_uh> <rhdr_any_star> <crlf>
<reply_401_digest_int> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_int> <rhdr_any_star> <crlf>
<reply_401_digest_int_uh> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_int_uh> <rhdr_any_star> <crlf>
<reply_401_digest_both> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_both> <rhdr_any_star> <crlf>
<reply_401_digest_both_uh> ::= <data_frame>? <reply_info_star> <status_line_401> <rhdr_pre_star> <rh_wa_dg_both_uh> <rhdr_any_star> <crlf>
where forall <r> in <reply_401_digest_noqop>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_noqop_uh>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_auth>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_auth_uh>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_int>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_int_uh>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_both>: cseq_echo_ok(<r>)
where forall <r> in <reply_401_digest_both_uh>: cseq_echo_ok(<r>)

# The requests that follow each class of challenge: the valid credentials in the forms the offered qop allows (the hashed user name
# only when the challenge says userhash=true), the two kinds of wrong values in such a form, the legacy request without qop where
# qop was offered, and the request whose qop the challenge did not offer.  Between the 401 and the request the server may send
# its own requests (<chain_gap>).
<auth_noqop> ::= <Server:reply_401_digest_noqop> <chain_gap_star> (<Client:req_describe_digest_after_challenge> | <Client:req_describe_digest_wrong_user_plain_after_challenge> | <Client:req_describe_digest_wrong_password_plain_after_challenge> | <Client:req_describe_digest_break_qop_auth>)
<auth_noqop_uh> ::= <Server:reply_401_digest_noqop_uh> <chain_gap_star> (<Client:req_describe_digest_userhash_plain_after_challenge> | <Client:req_describe_digest_wrong_user_uh_plain_after_challenge> | <Client:req_describe_digest_wrong_password_uh_plain_after_challenge> | <Client:req_describe_digest_break_qop_auth_uh> | <Client:req_describe_digest_break_userhash_plain>)
<auth_auth> ::= <Server:reply_401_digest_auth> <chain_gap_star> (<Client:req_describe_digest_auth_after_challenge> | <Client:req_describe_digest_wrong_user_after_challenge> | <Client:req_describe_digest_wrong_password_after_challenge> | <Client:req_describe_digest_legacy_after_challenge> | <Client:req_describe_digest_break_qop_int>)
<auth_auth_uh> ::= <Server:reply_401_digest_auth_uh> <chain_gap_star> (<Client:req_describe_digest_userhash_after_challenge> | <Client:req_describe_digest_wrong_user_uh_after_challenge> | <Client:req_describe_digest_wrong_password_uh_after_challenge> | <Client:req_describe_digest_legacy_uh_after_challenge> | <Client:req_describe_digest_break_qop_int_uh> | <Client:req_describe_digest_break_userhash_auth>)
<auth_int> ::= <Server:reply_401_digest_int> <chain_gap_star> (<Client:req_describe_digest_int_after_challenge> | <Client:req_describe_digest_wrong_user_int_after_challenge> | <Client:req_describe_digest_wrong_password_int_after_challenge> | <Client:req_describe_digest_legacy_after_challenge> | <Client:req_describe_digest_break_qop_auth>)
<auth_int_uh> ::= <Server:reply_401_digest_int_uh> <chain_gap_star> (<Client:req_describe_digest_userhash_int_after_challenge> | <Client:req_describe_digest_wrong_user_uh_int_after_challenge> | <Client:req_describe_digest_wrong_password_uh_int_after_challenge> | <Client:req_describe_digest_legacy_uh_after_challenge> | <Client:req_describe_digest_break_qop_auth_uh> | <Client:req_describe_digest_break_userhash_int>)
<auth_both> ::= <Server:reply_401_digest_both> <chain_gap_star> (<Client:req_describe_digest_auth_after_challenge> | <Client:req_describe_digest_int_after_challenge> | <Client:req_describe_digest_wrong_user_after_challenge> | <Client:req_describe_digest_wrong_password_after_challenge> | <Client:req_describe_digest_legacy_after_challenge>)
<auth_both_uh> ::= <Server:reply_401_digest_both_uh> <chain_gap_star> (<Client:req_describe_digest_userhash_after_challenge> | <Client:req_describe_digest_userhash_int_after_challenge> | <Client:req_describe_digest_wrong_user_uh_after_challenge> | <Client:req_describe_digest_wrong_password_uh_after_challenge> | <Client:req_describe_digest_legacy_uh_after_challenge> | <Client:req_describe_digest_break_userhash_auth> | <Client:req_describe_digest_break_userhash_int>)
<auth_challenge_answer> ::= <auth_noqop> | <auth_noqop_uh> | <auth_auth> | <auth_auth_uh> | <auth_int> | <auth_int_uh> | <auth_both> | <auth_both_uh>
# The exchange is the DESCRIBE, the challenge and the answer; the final reply and the state after it are in the state rules (<init_moves>,
# <state_ready>, <state_playing>, <state_recording>: 3xx leads to Init, every other reply keeps the state, A.1), so the 401 and the
# answer need no copy for the two outcomes and the server's own requests (<chain_gap>) may come between them without ambiguity.
<xchg_auth_challenge> ::= <Client:req_describe_any> <auth_challenge_answer>
<auth_final_keep> ::= <Server:reply_keep>
<auth_final_redirect> ::= <Server:reply_redirect>
# 10.2: the DESCRIBE response MUST contain the media initialization information (the reply to the answering request)
where forall <r> in <auth_final_keep>: describe_ok(<r>)
# the state follows the reply: 3xx leads to Init, every other reply keeps the state (A.1)
<xchg_auth_keep> ::= <Client:req_auth_any> <keep_reply>
<xchg_auth_redirect> ::= <Client:req_auth_any> <redirect_reply>
<xs_auth> ::= <xchg_auth_keep>
<xs_auth_redirect> ::= <xchg_auth_redirect>

# a character of a quoted value (possibly empty values are repetitions of it)
<dg_char> ::= r"[^\"\r\n]"

# ===================================================================================================
# Embedded (interleaved) binary data (10.12): "$" channel(1) length(2, network order) payload
# ===================================================================================================
<data_frame> ::= "$" <frame_channel> <frame_length> <frame_payload>
<frame_channel> ::= <octet>
<frame_length> ::= <octet> <octet>
<frame_payload> ::= <octet>{frame_len(<frame_length>)}
<octet> ::= r"[\x00-\xff]"
# Frames the client sends (RTCP receiver reports while playing, RTP while recording).  The payload belongs to RTP/RTCP
# (another protocol): TODO opaque octets here, 1..200 of them.
<data_frame_sent> ::= "$" <frame_channel> <frame_length_sent> <frame_payload_sent>
<frame_length_sent> ::= <octet> <octet>
<frame_payload_sent> ::= <octet>{1,200}
where forall <f> in <data_frame_sent>: <f>.<frame_length_sent> == frame_len_chars(<f>.<frame_payload_sent>)
# 10.12 frames sent by the client (RTP while recording, RTCP receiver reports while playing): the server does not answer
# a frame.  The payload is RTP/RTCP, another protocol (RFC 3550): opaque octets here.
<xchg_client_frame> ::= <Client:data_frame_sent>
# the connection was closed by the server (event delivered by the party class)
<conn_closed> ::= "\x00closed\x00"


# ===================================================================================================
# Reply groups: what may arrive after a request.  Interleaved frames and interim 1xx replies may precede the
# final reply (frames only where a tested server sends them: while it plays).
# ===================================================================================================
<keep_reply> ::= <Server:reply_keep>
<redirect_reply> ::= <Server:reply_redirect>
<ok_reply> ::= <Server:reply_ok>
<error_reply> ::= <Server:reply_error>
<refuse_455_reply> ::= <Server:reply_455>
<any_reply> ::= (<Server:reply_ok> | <Server:reply_redirect> | <Server:reply_error>)

# ===================================================================================================
# Request unions (variants of one method share their replies)
# ===================================================================================================
<req_options_any> ::= <req_options> | <req_options_star> | <req_options_feature> | <req_options_star_feature> | <req_options_url>
<req_describe_any> ::= <req_describe> | <req_describe_bare> | <req_describe_language> | <req_describe_encoding> | <req_describe_url>
<req_get_parameter_init_any> ::= <req_get_parameter> | <req_get_parameter_body> | <req_get_parameter_accept>
<req_get_parameter_session_any> ::= <req_get_parameter_session> | <req_get_parameter_session_body> | <req_get_parameter_session_accept> | <req_get_parameter_stream> | <req_get_parameter_stream_body>
<req_set_parameter_init_any> ::= <req_set_parameter> | <req_set_parameter_repeat>
<req_set_parameter_session_any> ::= <req_set_parameter_session> | <req_set_parameter_session_repeat> | <req_set_parameter_stream> | <req_set_parameter_stream_repeat>
<req_announce_any> ::= <req_announce> | <req_announce_expires> | <req_announce_entity>
<req_announce_session_any> ::= <req_announce> | <req_announce_expires> | <req_announce_entity> | <req_announce_session>
<req_setup_any_init> ::= <req_setup_blind> | <req_setup_blocksize> | <req_setup_bandwidth> | <req_setup_cache> | <req_setup_if_match> | <req_setup_if_match_any> | <req_setup_if_match_etag> | <req_setup_if_match_etag_quoted> | <req_setup_if_match_etag_weak> | <req_setup_if_match_list> | <req_setup_conference> | <req_setup_conditional> | <req_setup_aggregate>
<req_setup_any> ::= <req_setup> | <req_setup_blind> | <req_setup_blocksize> | <req_setup_bandwidth> | <req_setup_cache> | <req_setup_if_match> | <req_setup_if_match_any> | <req_setup_if_match_etag> | <req_setup_if_match_etag_quoted> | <req_setup_if_match_etag_weak> | <req_setup_if_match_list> | <req_setup_conference> | <req_setup_conditional> | <req_setup_aggregate>
<req_play_any> ::= <req_play> | <req_play_range> | <req_play_scale> | <req_play_speed> | <req_play_scale_range> | <req_play_speed_range> | <req_play_stream> | <req_play_aggregate>
<req_pause_any> ::= <req_pause> | <req_pause_range> | <req_pause_stream> | <req_pause_aggregate>
<req_record_any> ::= <req_record> | <req_record_range> | <req_record_scale> | <req_record_scale_range> | <req_record_stream>
<req_teardown_any> ::= <req_teardown> | <req_teardown_aggregate>
# 10.7: a TEARDOWN of one stream URL leaves the session identifier valid (only the presentation URL invalidates it)
<req_teardown_stream_any> ::= <req_teardown_stream>

# ===================================================================================================
# States (A.1): Init, Ready, Playing, Recording.  One alternative per transition.
# Every state accepts the server's own messages between two exchanges and the closing of the connection.
# ===================================================================================================
<start> ::= <init_moves>

<oos_init_ok_play> ::= <xchg_oos_play_ok> <state_playing>
<oos_init_ok_pause> ::= <xchg_oos_pause_ok> <state_ready>
<oos_init_ok_record> ::= <xchg_oos_record_ok> <state_recording>
<oos_init_keep> ::= <xchg_oos_play_redirect> | <xchg_oos_play_err> | <xchg_oos_pause_redirect> | <xchg_oos_pause_err> | <xchg_oos_record_redirect> | <xchg_oos_record_err>

<init_moves> ::= (
  <xs_keep_init> <state_init> | <xs_redirect_init> <state_init>
  | <xchg_setup_init_ok> <state_ready> | <xchg_setup_init_redirect> <state_init> | <xchg_setup_init_error> <state_init>
  | <xchg_setup_stale_ok> <state_ready>
  | <xchg_teardown_ok> <state_init> | <xchg_teardown_redirect> <state_init> | <xchg_teardown_error> <state_init>
  | <describe_then_setup> | <announce_then_setup>
  | <xchg_nc_options_keep> <state_init> | <xchg_nc_options_redirect> <state_init>
  | <xchg_auth_challenge> (<auth_final_keep> | <auth_final_redirect>) <state_init>
  | <oos_init_ok_play> | <oos_init_ok_pause> | <oos_init_ok_record> | <oos_init_keep> <state_init>
)
# Dependent exchanges (opened by requests of their own): the SETUP of a described stream follows a DESCRIBE answered 2xx (its
# URL is the control URL of the SDP, C.1.1), the SETUP for recording follows an accepted ANNOUNCE (10.11).  The server's own
# messages are accepted between the two exchanges (<chain_gap>), like in every state.
<chain_gap> ::= <server_push> | <xchg_srv_redirect_now>
<describe_then_setup> ::= <xchg_describe_ok> <chain_gap_star> (
    <xchg_setup_after_describe_ok> (<state_ready> | <play_after_setup>) | <xchg_setup_after_describe_redirect> <state_init> | <xchg_setup_after_describe_error> <state_init>)
<announce_then_setup> ::= <xchg_announce_ok> <chain_gap_star> (
    <xchg_setup_record_ok> (<state_ready> | <record_after_setup>) | <xchg_setup_record_redirect> <state_init> | <xchg_setup_record_error> <state_init>)
# the PLAY of the stream just set up (10.5: PLAY follows the SETUP) and the RECORD of the recorded stream (10.11), as requests of their own
<play_after_setup> ::= <xchg_play_after_setup_ok> <state_playing> | <xchg_play_after_setup_redirect> <state_init> | <xchg_play_after_setup_error> <state_ready>
<record_after_setup> ::= <xchg_record_after_setup_ok> <state_recording> | <xchg_record_after_setup_redirect> <state_init> | <xchg_record_after_setup_error> <state_ready>
<req_play_after_setup> ::= <req_play_any>
<req_record_after_setup> ::= <req_record_any>
<xchg_play_after_setup_ok> ::= <Client:req_play_after_setup> <ok_reply>
<xchg_play_after_setup_redirect> ::= <Client:req_play_after_setup> <redirect_reply>
<xchg_play_after_setup_error> ::= <Client:req_play_after_setup> <error_reply>
<xchg_record_after_setup_ok> ::= <Client:req_record_after_setup> <ok_reply>
<xchg_record_after_setup_redirect> ::= <Client:req_record_after_setup> <redirect_reply>
<xchg_record_after_setup_error> ::= <Client:req_record_after_setup> <error_reply>
<xchg_describe_ok> ::= <Client:req_describe_any> <ok_reply>
<req_setup_after_describe> ::= <req_setup>
<xchg_setup_after_describe_ok> ::= <Client:req_setup_after_describe> <ok_reply>
<xchg_setup_after_describe_redirect> ::= <Client:req_setup_after_describe> <redirect_reply>
<xchg_setup_after_describe_error> ::= <Client:req_setup_after_describe> <error_reply>
<xchg_setup_init_ok> ::= <Client:req_setup_any_init> <ok_reply>
<xchg_setup_init_redirect> ::= <Client:req_setup_any_init> <redirect_reply>
<xchg_setup_init_error> ::= <Client:req_setup_any_init> <error_reply>
# Messages of the server on its own initiative and the closing of the connection come between two exchanges, never
# before the first one (no tested server sends anything unprompted).
<state_init> ::= <init_moves> | <server_push> <state_init> | <xchg_srv_redirect_now> <state_init> | <Server:conn_closed> | ""

# RFC 2326 A.1 Client State Machine, Ready
<state_ready> ::= (
  <xs_keep_session> <state_ready> | <xs_redirect_session> <state_init>
  | <xchg_play_ok> <state_playing> | <xchg_play_redirect> <state_init> | <xchg_play_error> <state_ready>
  | <xchg_record_ok> <state_recording> | <xchg_record_redirect> <state_init> | <xchg_record_error> <state_ready>
  | <xchg_setup_ok> <state_ready> | <xchg_setup_redirect> <state_init> | <xchg_setup_error> <state_ready>
  | <xchg_setup_session_ok> <state_ready> | <xchg_setup_session_redirect> <state_init> | <xchg_setup_session_error> <state_ready>
  | <xchg_setup_record_ok> <state_ready> | <xchg_setup_record_redirect> <state_init> | <xchg_setup_record_error> <state_ready>
  | <xchg_teardown_ok> <state_init> | <xchg_teardown_redirect> <state_init> | <xchg_teardown_error> <state_ready>
  | <xchg_oos_ready_pause_ok> <state_ready> | <xchg_oos_ready_pause_redirect> <state_init> | <xchg_oos_ready_pause_err> <state_ready>
  | <xchg_play_queued_ready>
  | <xchg_nc_options_keep> <state_ready> | <xchg_nc_options_redirect> <state_init>
  | <xs_violation> <state_ready> | <xs_violation_redirect> <state_init> | <xs_violation_closed>
  | <xchg_range_bytes_ok> <state_playing> | <xchg_setup_before_play_ok> <state_playing> | <xchg_speed_zero_ok> <state_playing>
  | <xs_stale_ready> <state_ready> | <xchg_teardown_stale_ok> <state_init> | <xchg_play_stale_ok> <state_playing>
  | <xchg_set_parameter_no_length>
  | <xchg_auth_challenge> (<auth_final_keep> <state_ready> | <auth_final_redirect> <state_init>)
  | <server_push> <state_ready> | <xchg_srv_redirect_now> <state_init>
  | <Server:conn_closed>
  | ""
)

# RFC 2326 A.1 Client State Machine, Playing
<state_playing> ::= (
  <xs_keep_session> <state_playing> | <xs_redirect_session> <state_init>
  | <xchg_pause_ok> <state_ready> | <xchg_pause_redirect> <state_init> | <xchg_pause_error> <state_playing>
  | <xchg_play_ok> <state_playing> | <xchg_play_redirect> <state_init> | <xchg_play_error> <state_playing>
  | <xchg_setup_ok> <state_ready> | <xchg_setup_redirect> <state_init> | <xchg_setup_error> <state_playing>
  | <xs_stale_playing> <state_playing> | <xchg_teardown_stale_ok> <state_init> | <xchg_pause_stale_ok> <state_ready>
  | <xchg_setup_session_ok> <state_playing> | <xchg_setup_session_redirect> <state_init> | <xchg_setup_session_error> <state_playing>
  | <xchg_teardown_ok> <state_init> | <xchg_teardown_redirect> <state_init> | <xchg_teardown_error> <state_playing>
  | <xchg_oos_playing_record_ok> <state_recording> | <xchg_oos_playing_record_redirect> <state_init> | <xchg_oos_playing_record_err> <state_playing>
  | <xchg_play_queued_playing>
  | <xchg_nc_options_keep> <state_playing> | <xchg_nc_options_redirect> <state_init>
  | <xchg_client_frame> <state_playing>
  | <xchg_auth_challenge> (<auth_final_keep> <state_playing> | <auth_final_redirect> <state_init>)
  | <server_push> <state_playing> | <xchg_srv_redirect_now> <state_init>
  | <Server:conn_closed>
  | ""
)

# RFC 2326 A.1 Client State Machine, Recording
<state_recording> ::= (
  <xs_keep_session> <state_recording> | <xs_redirect_session> <state_init>
  | <xchg_pause_ok> <state_ready> | <xchg_pause_redirect> <state_init> | <xchg_pause_error> <state_recording>
  | <xchg_record_ok> <state_recording> | <xchg_record_redirect> <state_init> | <xchg_record_error> <state_recording>
  | <xchg_setup_ok> <state_ready> | <xchg_setup_redirect> <state_init> | <xchg_setup_error> <state_recording>
  | <xs_stale_recording> <state_recording> | <xchg_teardown_stale_ok> <state_init> | <xchg_pause_stale_ok> <state_ready> | <xchg_play_stale_ok> <state_playing>
  | <xchg_setup_session_ok> <state_recording> | <xchg_setup_session_redirect> <state_init> | <xchg_setup_session_error> <state_recording>
  | <xchg_setup_record_session_ok> <state_recording> | <xchg_setup_record_session_redirect> <state_init> | <xchg_setup_record_session_error> <state_recording>
  | <xchg_teardown_ok> <state_init> | <xchg_teardown_redirect> <state_init> | <xchg_teardown_error> <state_recording>
  | <xchg_oos_recording_play_ok> <state_playing> | <xchg_oos_recording_play_redirect> <state_init> | <xchg_oos_recording_play_err> <state_recording>
  | <xchg_nc_options_keep> <state_recording> | <xchg_nc_options_redirect> <state_init>
  | <xchg_client_frame> <state_recording>
  | <xchg_auth_challenge> (<auth_final_keep> <state_recording> | <auth_final_redirect> <state_init>)
  | <server_push> <state_recording> | <xchg_srv_redirect_now> <state_init>
  | <Server:conn_closed>
  | ""
)

# --- exchanges that leave the state unchanged on 2xx/4xx/5xx and return to Init on 3xx -------------------
<xs_keep_init> ::= <xchg_options_keep> | <xchg_options_require> | <xchg_describe_keep> | <xchg_describe_cond> | <xchg_get_parameter_init_keep> | <xchg_set_parameter_init_keep> | <xchg_announce_keep> | <xchg_extension> | <xchg_options_pipelined> | <xs_auth> | <xchg_teardown_stale_keep> | <xchg_get_parameter_stale> | <xchg_setup_stale>
<xs_keep_session> ::= <xchg_options_keep> | <xchg_options_require> | <xchg_describe_keep> | <xchg_describe_cond> | <xchg_get_parameter_session_keep> | <xchg_set_parameter_session_keep> | <xchg_announce_session_keep> | <xchg_extension> | <xchg_options_pipelined> | <xs_auth> | <xchg_get_parameter_stale> | <xchg_teardown_stream_keep>
# stale-session requests: a 2xx reply moves the state (A.1), so the exchanges differ per state
<xs_stale_ready> ::= <xchg_teardown_stale> | <xchg_play_stale> | <xchg_pause_stale_keep> | <xchg_setup_stale_keep>
<xs_stale_playing> ::= <xchg_teardown_stale> | <xchg_pause_stale> | <xchg_play_stale_keep> | <xchg_setup_stale_keep>
<xs_stale_recording> ::= <xchg_teardown_stale> | <xchg_pause_stale> | <xchg_play_stale> | <xchg_setup_stale_keep>
<xs_redirect_init> ::= <xchg_options_require_redirect> | <xchg_options_redirect> | <xchg_describe_redirect> | <xchg_describe_cond_redirect> | <xchg_get_parameter_init_redirect> | <xchg_set_parameter_init_redirect> | <xchg_announce_redirect> | <xchg_extension_redirect> | <xchg_options_pipelined_redirect> | <xs_auth_redirect> | <xchg_teardown_stale_redirect> | <xchg_get_parameter_stale_redirect> | <xchg_setup_stale_redirect>
<xs_redirect_session> ::= <xchg_options_require_redirect> | <xchg_teardown_stream_redirect> | <xchg_options_redirect> | <xchg_describe_redirect> | <xchg_describe_cond_redirect> | <xchg_get_parameter_session_redirect> | <xchg_set_parameter_session_redirect> | <xchg_announce_session_redirect> | <xchg_extension_redirect> | <xchg_options_pipelined_redirect> | <xs_auth_redirect> | <xchg_teardown_stale_redirect> | <xchg_get_parameter_stale_redirect> | <xchg_play_stale_redirect> | <xchg_pause_stale_redirect> | <xchg_setup_stale_redirect>

<xchg_options_keep> ::= <Client:req_options_any> <keep_reply>
<xchg_options_require> ::= <Client:req_options_require> <keep_reply>
<xchg_options_require_redirect> ::= <Client:req_options_require> <redirect_reply>
<xchg_teardown_stream_keep> ::= <Client:req_teardown_stream_any> <keep_reply>
<xchg_teardown_stream_redirect> ::= <Client:req_teardown_stream_any> <redirect_reply>
<xchg_describe_keep> ::= <Client:req_describe_any> <keep_reply>
<xchg_describe_cond> ::= <Client:req_describe_conditional> <keep_reply>
<xchg_get_parameter_init_keep> ::= <Client:req_get_parameter_init_any> <keep_reply>
<xchg_get_parameter_session_keep> ::= <Client:req_get_parameter_session_any> <keep_reply>
<xchg_set_parameter_init_keep> ::= <Client:req_set_parameter_init_any> <keep_reply>
<xchg_set_parameter_session_keep> ::= <Client:req_set_parameter_session_any> <keep_reply>
<xchg_announce_keep> ::= <Client:req_announce_any> <keep_reply>
# the recording flow of 10.11: the SETUP of the announced stream follows an accepted ANNOUNCE
<xchg_announce_ok> ::= <Client:req_announce_any> <ok_reply>
<xchg_announce_session_keep> ::= <Client:req_announce_session_any> <keep_reply>
# 10: a server that does not support a method MUST answer 501 - checked once an earlier Public header showed the lack
<xchg_extension> ::= <Client:req_extension> <keep_reply>
<xchg_extension_redirect> ::= <Client:req_extension> <redirect_reply>

<xchg_options_redirect> ::= <Client:req_options_any> <redirect_reply>
<xchg_describe_redirect> ::= <Client:req_describe_any> <redirect_reply>
<xchg_describe_cond_redirect> ::= <Client:req_describe_conditional> <redirect_reply>
<xchg_get_parameter_init_redirect> ::= <Client:req_get_parameter_init_any> <redirect_reply>
<xchg_get_parameter_session_redirect> ::= <Client:req_get_parameter_session_any> <redirect_reply>
<xchg_set_parameter_init_redirect> ::= <Client:req_set_parameter_init_any> <redirect_reply>
<xchg_set_parameter_session_redirect> ::= <Client:req_set_parameter_session_any> <redirect_reply>
<xchg_announce_redirect> ::= <Client:req_announce_any> <redirect_reply>
<xchg_announce_session_redirect> ::= <Client:req_announce_session_any> <redirect_reply>

# --- SETUP / PLAY / PAUSE / RECORD / TEARDOWN --------------------------------------------------------
<xchg_setup_ok> ::= <Client:req_setup_any> <ok_reply>
<xchg_setup_redirect> ::= <Client:req_setup_any> <redirect_reply>
<xchg_setup_error> ::= <Client:req_setup_any> <error_reply>
# SETUP for recording (mode record, 12.39): the stream URL comes from the announced SDP
<xchg_setup_record_ok> ::= <Client:req_setup_record> <ok_reply>
<xchg_setup_record_redirect> ::= <Client:req_setup_record> <redirect_reply>
<xchg_setup_record_error> ::= <Client:req_setup_record> <error_reply>
# the same SETUP inside a session (changed transport of a stream that is being recorded, 10.4)
<xchg_setup_record_session_ok> ::= <Client:req_setup_record_session> <ok_reply>
<xchg_setup_record_session_redirect> ::= <Client:req_setup_record_session> <redirect_reply>
<xchg_setup_record_session_error> ::= <Client:req_setup_record_session> <error_reply>
<xchg_setup_session_ok> ::= <Client:req_setup_session> <ok_reply>
<xchg_setup_session_redirect> ::= <Client:req_setup_session> <redirect_reply>
<xchg_setup_session_error> ::= <Client:req_setup_session> <error_reply>

<xchg_play_ok> ::= <Client:req_play_any> <ok_reply>
<xchg_play_redirect> ::= <Client:req_play_any> <redirect_reply>
<xchg_play_error> ::= <Client:req_play_any> <error_reply>
<xchg_pause_ok> ::= <Client:req_pause_any> <ok_reply>
<xchg_pause_redirect> ::= <Client:req_pause_any> <redirect_reply>
<xchg_pause_error> ::= <Client:req_pause_any> <error_reply>
<xchg_record_ok> ::= <Client:req_record_any> <ok_reply>
<xchg_record_redirect> ::= <Client:req_record_any> <redirect_reply>
<xchg_record_error> ::= <Client:req_record_any> <error_reply>
<xchg_teardown_ok> ::= <Client:req_teardown_any> <ok_reply>
<xchg_teardown_redirect> ::= <Client:req_teardown_any> <redirect_reply>
<xchg_teardown_error> ::= <Client:req_teardown_any> <error_reply>

# PLAY requests may be pipelined; the server queues them and answers in order (10.5, 9.1)
# 10.5: a queued PLAY "is delayed until the first has been completed": the reply to the second PLAY may stay away while the
# first range (npt=10-15, five seconds) plays.  A timer, started before the requests, bounds that wait; its expiry ends the
# session (the spec defines nothing after it).  The two replies are any mix of success, redirect and error; the state
# follows them (A.1: a 3xx leads to Init, a success to Playing, only errors leave the state).
<xchg_play_queued_ready> ::= <TimerControl:queue_start> <Client:req_play_pair> (
    <Server:reply_ok> (
        <Server:reply_ok_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_error_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_redirect_second> <TimerControl:queue_cancel> <state_init>
      | (<Server:reply_ok_second> | <Server:reply_error_second> | <Server:reply_redirect_second>) <Server:conn_closed>
      | <queued_pause_tail>
      | <Server:conn_closed>
      | <TimerEvent:queue_expired>)
  | <Server:reply_error> (
        <Server:reply_ok_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_redirect_second> <TimerControl:queue_cancel> <state_init>
      | <Server:reply_error_second> <TimerControl:queue_cancel> <state_ready>
      | (<Server:reply_ok_second> | <Server:reply_error_second> | <Server:reply_redirect_second>) <Server:conn_closed>
      | <Server:conn_closed>
      | <TimerEvent:queue_expired>)
  | <Server:reply_redirect> (<Server:reply_ok_second> | <Server:reply_error_second> | <Server:reply_redirect_second>)? <TimerControl:queue_cancel> <state_init>
)
<xchg_play_queued_playing> ::= <TimerControl:queue_start> <Client:req_play_pair> (
    <Server:reply_ok> (
        <Server:reply_ok_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_error_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_redirect_second> <TimerControl:queue_cancel> <state_init>
      | (<Server:reply_ok_second> | <Server:reply_error_second> | <Server:reply_redirect_second>) <Server:conn_closed>
      | <queued_pause_tail>
      | <Server:conn_closed>
      | <TimerEvent:queue_expired>)
  | <Server:reply_error> (
        <Server:reply_ok_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_redirect_second> <TimerControl:queue_cancel> <state_init>
      | <Server:reply_error_second> <Server:data_frame>? <TimerControl:queue_cancel> <state_playing>
      | (<Server:reply_ok_second> | <Server:reply_error_second> | <Server:reply_redirect_second>) <Server:conn_closed>
      | <Server:conn_closed>
      | <TimerEvent:queue_expired>)
  | <Server:reply_redirect> (<Server:reply_ok_second> | <Server:reply_error_second> | <Server:reply_redirect_second>)? <TimerControl:queue_cancel> <state_init>
)
# 10.6: a PAUSE discards the PLAY requests that are still queued.  The PAUSE follows the reply to the first PLAY; the
# replies to the queued PLAY and to the PAUSE come in the order of the requests (9.1); the queued PLAY may stay
# unanswered (the timer bounds the wait).  A 3xx anywhere leads to Init, a PAUSE success to Ready, a PAUSE error leaves Playing.
<queued_pause_tail> ::= <Client:req_pause_after_play> (
    <Server:reply_keep_second> (
        <Server:reply_ok_third> <TimerControl:queue_cancel> <state_ready>
      | <Server:reply_error_third> <TimerControl:queue_cancel> <state_playing>
      | <Server:reply_redirect_third> <TimerControl:queue_cancel> <state_init>)
  | <Server:reply_redirect_second> (<Server:reply_ok_third> | <Server:reply_error_third> | <Server:reply_redirect_third>) <TimerControl:queue_cancel> <state_init>
  | <Server:conn_closed>
  | <TimerEvent:queue_expired>)
# 10.6: the pause point applies the first time the server meets it in any pending PLAY (here npt=10-15 and npt=20-25): inside
# the first range, between the ranges (457 Invalid Range), inside the second range (the queued PLAY is discarded) or beyond both
<req_pause_after_play> ::= <line_pause> <hdr_cseq> <hdr_session_req> <pause_pending>? <crlf>
<pause_pending> ::= "Range: npt=" <pp_point> "-" <crlf>
<pp_point> ::= <pp_in_first> | <pp_between> | <pp_in_second> | <pp_beyond>
<pp_in_first> ::= r"1[0-4](\.[0-9])?"
<pp_between> ::= r"1[6-9](\.[0-9])?"
<pp_in_second> ::= r"2[0-4](\.[0-9])?"
<pp_beyond> ::= r"(2[6-9]|[3-9][0-9])(\.[0-9])?"
<reply_ok_third> ::= <reply_ok>
<reply_error_third> ::= <reply_error>
<reply_redirect_third> ::= <reply_redirect>
<queue_start> ::= <timer_start>
<queue_cancel> ::= <timer_cancel>
<queue_expired> ::= <timer_expired>
where all(str(<t>..<timer_timeout>) == '6' for <t> in *<queue_start>)
where all(str(<t>..<timer_id>) == '1' for <t> in *<queue_start>)
where all(str(<c>..<timer_id>) == '1' for <c> in *<queue_cancel>)
where all(str(<e>..<timer_id>) == '1' for <e> in *<queue_expired>)
<reply_error_second> ::= <reply_error>
<reply_redirect_second> ::= <reply_redirect>
<req_play_pair> ::= <req_play_first> <req_play_second>
<req_play_first> ::= <line_play> <hdr_cseq> <hdr_session_req> "Range: npt=10-15" <crlf> <crlf>
<req_play_second> ::= <line_play> <hdr_cseq> <hdr_session_req> "Range: npt=20-25" <crlf> <crlf>
<reply_ok_second> ::= <reply_ok>

# pipelined OPTIONS: responses in the order of the requests (9.1)
<xchg_options_pipelined> ::= <Client:req_options_pair> <Server:reply_keep> <Server:reply_keep_second>
<xchg_options_pipelined_redirect> ::= <Client:req_options_pair> (<Server:reply_redirect> (<Server:reply_keep_second> | <Server:reply_redirect_second>) | <Server:reply_keep> <Server:reply_redirect_second>)
<req_options_pair> ::= <req_options> <req_options_second>
<req_options_second> ::= <line_options> <hdr_cseq> <crlf>
<reply_keep_second> ::= <reply_keep>

# ===================================================================================================
# Requests that break a mandatory requirement on requests (each answered by any reply; the state follows the reply)
# ===================================================================================================
# A.1: "Messages not listed for each state MUST NOT be issued by the client in that state"
<req_play_bare> ::= <line_play> <hdr_cseq> <crlf>
<req_pause_bare> ::= <line_pause> <hdr_cseq> <crlf>
<req_record_bare> ::= <line_record> <hdr_cseq> <crlf>
<xchg_oos_play_ok> ::= <Client:req_play_bare> <ok_reply>
<xchg_oos_play_redirect> ::= <Client:req_play_bare> <redirect_reply>
<xchg_oos_play_err> ::= <Client:req_play_bare> <error_reply>
<xchg_oos_pause_ok> ::= <Client:req_pause_bare> <ok_reply>
<xchg_oos_pause_redirect> ::= <Client:req_pause_bare> <redirect_reply>
<xchg_oos_pause_err> ::= <Client:req_pause_bare> <error_reply>
<xchg_oos_record_ok> ::= <Client:req_record_bare> <ok_reply>
<xchg_oos_record_redirect> ::= <Client:req_record_bare> <redirect_reply>
<xchg_oos_record_err> ::= <Client:req_record_bare> <error_reply>
<xchg_oos_ready_pause_ok> ::= <Client:req_pause> <ok_reply>
<xchg_oos_ready_pause_redirect> ::= <Client:req_pause> <redirect_reply>
<xchg_oos_ready_pause_err> ::= <Client:req_pause> <error_reply>
<xchg_oos_playing_record_ok> ::= <Client:req_record> <ok_reply>
<xchg_oos_playing_record_redirect> ::= <Client:req_record> <redirect_reply>
<xchg_oos_playing_record_err> ::= <Client:req_record> <error_reply>
<xchg_oos_recording_play_ok> ::= <Client:req_play> <ok_reply>
<xchg_oos_recording_play_redirect> ::= <Client:req_play> <redirect_reply>
<xchg_oos_recording_play_err> ::= <Client:req_play> <error_reply>

# The spec makes no reaction mandatory for these requests: every reply is accepted, a 3xx leads to Init (A.1) and so
# does nothing else; a server may also close the connection (nothing defines an answer to a malformed request).
<xs_violation> ::= <xchg_no_cseq> | <xchg_retransmit> | <xchg_blocksize_zero> | <xchg_expires_invalid> | <xchg_set_parameter_transport> | <xchg_get_parameter_no_session> | <xchg_range_bytes_err> | <xchg_setup_before_play> | <xchg_announce_no_time> | <xchg_announce_no_conn> | <xchg_announce_no_control> | <xchg_speed_zero>
<xs_violation_redirect> ::= <xchg_no_cseq_redirect> | <xchg_retransmit_redirect> | <xchg_blocksize_zero_redirect> | <xchg_expires_invalid_redirect> | <xchg_set_parameter_transport_redirect> | <xchg_get_parameter_no_session_redirect> | <xchg_range_bytes_redirect> | <xchg_setup_before_play_redirect> | <xchg_announce_no_time_redirect> | <xchg_announce_no_conn_redirect> | <xchg_announce_no_control_redirect> | <xchg_speed_zero_redirect>
<xs_violation_closed> ::= <xchg_no_cseq_closed> | <xchg_retransmit_closed> | <xchg_retransmit_closed_after_reply> | <xchg_blocksize_zero_closed> | <xchg_expires_invalid_closed> | <xchg_set_parameter_transport_closed> | <xchg_get_parameter_no_session_closed> | <xchg_range_bytes_closed> | <xchg_setup_before_play_closed> | <xchg_setup_before_play_closed_after_reply> | <xchg_announce_no_time_closed> | <xchg_announce_no_conn_closed> | <xchg_announce_no_control_closed> | <xchg_speed_zero_closed>
# 12.37: once the client has a session identifier it MUST return it for every request related to the session
<req_get_parameter_no_session> ::= <line_get_parameter> <hdr_cseq> <crlf>
<xchg_get_parameter_no_session> ::= <Client:req_get_parameter_no_session> <ok_or_error_reply>
<xchg_get_parameter_no_session_redirect> ::= <Client:req_get_parameter_no_session> <redirect_reply>
<xchg_get_parameter_no_session_closed> ::= <Client:req_get_parameter_no_session> <Server:conn_closed>
<ok_or_error_reply> ::= <keep_reply>
# 12.17: CSeq MUST be present in all requests
<req_options_no_cseq> ::= <line_options> <crlf>
<xchg_no_cseq> ::= <Client:req_options_no_cseq> <keep_reply>
<xchg_no_cseq_redirect> ::= <Client:req_options_no_cseq> <redirect_reply>
<xchg_no_cseq_closed> ::= <Client:req_options_no_cseq> <Server:conn_closed>
# 9.2: requests MUST NOT be retransmitted over a reliable transport (the repeat keeps its CSeq, 12.17); sent as one message
<req_options_dup> ::= <line_options> <hdr_cseq> <crlf> <line_options> <hdr_cseq_repeat> <crlf>
<hdr_cseq_repeat> ::= "CSeq: " <cseq_repeat> <crlf>
<cseq_repeat> ::= r"[0-9]{1,9}"
where forall <r> in <hdr_cseq_repeat>: <r>.<cseq_repeat> == last_cseq_before(<r>)
<xchg_retransmit> ::= <Client:req_options_dup> <Server:reply_keep> <Server:reply_keep_second>
<xchg_retransmit_redirect> ::= <Client:req_options_dup> (<Server:reply_redirect> (<Server:reply_keep_second> | <Server:reply_redirect_second>) | <Server:reply_keep> <Server:reply_redirect_second>)
<xchg_retransmit_closed> ::= <Client:req_options_dup> <Server:conn_closed>
<xchg_retransmit_closed_after_reply> ::= <Client:req_options_dup> (<Server:reply_keep> | <Server:reply_redirect>) <Server:conn_closed>
# 12.29: byte ranges MUST NOT be used
<req_play_byte_range> ::= <line_play> <hdr_cseq> <hdr_session_req_or_none> "Range: bytes=" <digits> "-" <digits> <crlf> <crlf>
<hdr_session_req_or_none> ::= <hdr_session_req>
<xchg_range_bytes_ok> ::= <Client:req_play_byte_range> <ok_reply>
<xchg_range_bytes_err> ::= <Client:req_play_byte_range> <error_reply>
<xchg_range_bytes_redirect> ::= <Client:req_play_byte_range> <redirect_reply>
<xchg_range_bytes_closed> ::= <Client:req_play_byte_range> <Server:conn_closed>
# 12.7: the block size MUST be a positive decimal number
<req_setup_blocksize_zero> ::= <line_setup> <hdr_cseq> "Transport: " <ts_udp> <crlf> "Blocksize: " <blocksize_bad> <crlf> <crlf>
<blocksize_bad> ::= "0" | "-" <digits> | r"[0-9]+\.[0-9]+"
<xchg_blocksize_zero> ::= <Client:req_setup_blocksize_zero> <keep_reply>
<xchg_blocksize_zero_redirect> ::= <Client:req_setup_blocksize_zero> <redirect_reply>
<xchg_blocksize_zero_closed> ::= <Client:req_setup_blocksize_zero> <Server:conn_closed>
# 10.5: a PLAY MUST NOT be issued while a SETUP is unacknowledged: the SETUP and the PLAY are sent as one message
<req_setup_before_play> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> <crlf> <line_play> <hdr_cseq> <hdr_session_req> <crlf>
<xchg_setup_before_play> ::= <Client:req_setup_before_play> <keep_reply> <Server:reply_error_second>
<xchg_setup_before_play_ok> ::= <Client:req_setup_before_play> <keep_reply> <Server:reply_ok_second>
<xchg_setup_before_play_redirect> ::= <Client:req_setup_before_play> (<Server:reply_redirect> (<Server:reply_keep_second> | <Server:reply_redirect_second>) | <Server:reply_keep> <Server:reply_redirect_second>)
<xchg_setup_before_play_closed> ::= <Client:req_setup_before_play> <Server:conn_closed>
# the server answers the SETUP and closes the connection instead of answering the PLAY
<xchg_setup_before_play_closed_after_reply> ::= <Client:req_setup_before_play> (<Server:reply_keep> | <Server:reply_redirect>) <Server:conn_closed>
# 12.35: a speed of zero is invalid
<req_speed_zero> ::= <line_play> <hdr_cseq> <hdr_session_req> "Speed: " <speed_zero> <crlf> <crlf>
<speed_zero> ::= "0" | "0.0" | "0.00"
<xchg_speed_zero> ::= <Client:req_speed_zero> <error_reply>
<xchg_speed_zero_ok> ::= <Client:req_speed_zero> <ok_reply>
<xchg_speed_zero_redirect> ::= <Client:req_speed_zero> <redirect_reply>
<xchg_speed_zero_closed> ::= <Client:req_speed_zero> <Server:conn_closed>
# 12.14: Content-Length MUST be included in all messages that carry content
<req_set_parameter_no_length> ::= <line_set_parameter> <hdr_cseq> <hdr_content_type_params> <crlf> <params_body_sent>
# the body without Content-Length is read by the server as a further (malformed) request, which the server may answer
# once more; the connection is out of step after it, so the session ends here
<xchg_set_parameter_no_length> ::= <Client:req_set_parameter_no_length> <any_reply>
# 12.19: Expires MUST be in RFC 1123 date format
<req_announce_expires_invalid> ::= <line_announce> <hdr_cseq> <hdr_content_type_sdp> "Expires: " <expires_bad> <crlf> <hdr_content_length> <crlf> <sdp_sent>
<expires_bad> ::= "0" | r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
where forall <m> in <req_announce_expires_invalid>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_sent>)))
<xchg_expires_invalid> ::= <Client:req_announce_expires_invalid> <keep_reply>
<xchg_expires_invalid_redirect> ::= <Client:req_announce_expires_invalid> <redirect_reply>
<xchg_expires_invalid_closed> ::= <Client:req_announce_expires_invalid> <Server:conn_closed>
# C.1.6: the SDP t= field MUST carry suitable start and stop times; 8866 5.7: a connection field MUST be present at the session
# level or in every media description; C.2/C.3: with several media sections each MUST have its own a=control
<req_announce_no_time> ::= <line_announce> <hdr_cseq> <hdr_content_type_sdp> <hdr_content_length> <crlf> <sdp_no_time>
<req_announce_no_conn> ::= <line_announce> <hdr_cseq> <hdr_content_type_sdp> <hdr_content_length> <crlf> <sdp_no_conn>
<req_announce_no_control> ::= <line_announce> <hdr_cseq> <hdr_content_type_sdp> <hdr_content_length> <crlf> <sdp_no_control>
where forall <m> in <req_announce_no_time>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_no_time>)))
where forall <m> in <req_announce_no_conn>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_no_conn>)))
where forall <m> in <req_announce_no_control>: <m>..<content_length_sent> == str(len(bytes(<m>.<sdp_no_control>)))
<xchg_announce_no_time> ::= <Client:req_announce_no_time> <keep_reply>
<xchg_announce_no_time_redirect> ::= <Client:req_announce_no_time> <redirect_reply>
<xchg_announce_no_time_closed> ::= <Client:req_announce_no_time> <Server:conn_closed>
<xchg_announce_no_conn> ::= <Client:req_announce_no_conn> <keep_reply>
<xchg_announce_no_conn_redirect> ::= <Client:req_announce_no_conn> <redirect_reply>
<xchg_announce_no_conn_closed> ::= <Client:req_announce_no_conn> <Server:conn_closed>
<xchg_announce_no_control> ::= <Client:req_announce_no_control> <keep_reply>
<xchg_announce_no_control_redirect> ::= <Client:req_announce_no_control> <redirect_reply>
<xchg_announce_no_control_closed> ::= <Client:req_announce_no_control> <Server:conn_closed>
# 10.9: transport parameters MUST only be set with SETUP
<req_set_parameter_transport> ::= <line_set_parameter> <hdr_cseq> <hdr_content_type_params> <hdr_content_length> <crlf> <body_transport>
<body_transport> ::= "Transport: " <ts_udp> <crlf>
where forall <m> in <req_set_parameter_transport>: <m>.<hdr_content_length>.<content_length_sent> == str(len(bytes(<m>.<body_transport>)))
<xchg_set_parameter_transport> ::= <Client:req_set_parameter_transport> <keep_reply>
<xchg_set_parameter_transport_redirect> ::= <Client:req_set_parameter_transport> <redirect_reply>
<xchg_set_parameter_transport_closed> ::= <Client:req_set_parameter_transport> <Server:conn_closed>

# Requests that refer to the session of an earlier connection (or name a session the server does not have): the refusal 454
# is what 12.37/11.3.5 define.  The request is sent in every state; the state follows the reply.
<req_teardown_stale> ::= <line_teardown> <hdr_cseq> "Session: " <session_id_stale> <crlf> <crlf>
<req_get_parameter_stale> ::= <line_get_parameter> <hdr_cseq> "Session: " <session_id_stale> <crlf> <crlf>
<req_play_stale> ::= <line_play> <hdr_cseq> "Session: " <session_id_stale> <crlf> <crlf>
<req_setup_stale> ::= <line_setup> <hdr_cseq> "Transport: " <transport_offer> <crlf> "Session: " <session_id_stale> <crlf> <crlf>
<req_pause_stale> ::= <line_pause> <hdr_cseq> "Session: " <session_id_stale> <crlf> <crlf>
<session_id_stale> ::= <session_id> := stale_session_id()
# the refusal (an error) keeps the state; a 2xx moves it as A.1 says for the method (the state-specific unions above)
<xchg_teardown_stale> ::= <Client:req_teardown_stale> <error_reply>
<xchg_teardown_stale_ok> ::= <Client:req_teardown_stale> <ok_reply>
<xchg_teardown_stale_keep> ::= <Client:req_teardown_stale> <keep_reply>
<xchg_get_parameter_stale> ::= <Client:req_get_parameter_stale> <keep_reply>
<xchg_play_stale> ::= <Client:req_play_stale> <error_reply>
<xchg_play_stale_ok> ::= <Client:req_play_stale> <ok_reply>
<xchg_play_stale_keep> ::= <Client:req_play_stale> <keep_reply>
<xchg_pause_stale> ::= <Client:req_pause_stale> <error_reply>
<xchg_pause_stale_ok> ::= <Client:req_pause_stale> <ok_reply>
<xchg_pause_stale_keep> ::= <Client:req_pause_stale> <keep_reply>
<xchg_setup_stale> ::= <Client:req_setup_stale> <error_reply>
<xchg_setup_stale_ok> ::= <Client:req_setup_stale> <ok_reply>
<xchg_setup_stale_keep> ::= <Client:req_setup_stale> <keep_reply>
<xchg_setup_stale_redirect> ::= <Client:req_setup_stale> <redirect_reply>
<xchg_teardown_stale_redirect> ::= <Client:req_teardown_stale> <redirect_reply>
<xchg_get_parameter_stale_redirect> ::= <Client:req_get_parameter_stale> <redirect_reply>
<xchg_play_stale_redirect> ::= <Client:req_play_stale> <redirect_reply>
<xchg_pause_stale_redirect> ::= <Client:req_pause_stale> <redirect_reply>
<reply_454> ::= <data_frame>? <reply_info_star> <rtsp_version> " " <code_454> " " <reason> <crlf> <resp_tail>

# ===================================================================================================
# Messages the server sends on its own initiative (10, 10.12), each with one valid reply of the client.  Header lines
# come in every order and may be any the spec allows; the body is selected by Content-Type like in responses.
# ===================================================================================================
<server_push> ::= <xchg_srv_options> | <xchg_srv_announce> | <xchg_srv_redirect_later> | <xchg_srv_get_parameter> | <xchg_srv_set_parameter> | <xchg_srv_extension> | <Server:data_frame>

<srv_req_options> ::= <m_options> " " <srv_uri> " RTSP/1.0" <crlf> <resp_tail>
<srv_req_announce> ::= <m_announce> " " <srv_uri> " RTSP/1.0" <crlf> <resp_tail>
# 10.10: Location is mandatory; a REDIRECT without Range is effective immediately (A.2: the state becomes Init), with a
# Range it takes effect at the time the Range names
<srv_req_redirect_now> ::= <m_redirect> " " <srv_uri> " RTSP/1.0" <crlf> <rhdr_srv_star> <crlf>
<srv_req_redirect_later> ::= <m_redirect> " " <srv_uri> " RTSP/1.0" <crlf> <rhdr_srv_star> <rh_range> <rhdr_srv_star> <crlf>
<srv_req_get_parameter> ::= <m_get_parameter> " " <srv_uri> " RTSP/1.0" <crlf> <resp_tail>
<srv_req_set_parameter> ::= <m_set_parameter> " " <srv_uri> " RTSP/1.0" <crlf> <resp_tail>
# extension-method = token (6.1): the client answers every request it does not support with 501 (10)
<srv_req_extension> ::= <srv_ext_method> " " <srv_uri> " RTSP/1.0" <crlf> <resp_tail>
# no leading "$": a received message that starts with "$" is an interleaved frame (10.12, <Server:data_frame> in <server_push>)
<srv_ext_method> ::= r"(?!(?:OPTIONS|DESCRIBE|ANNOUNCE|SETUP|PLAY|PAUSE|TEARDOWN|GET_PARAMETER|SET_PARAMETER|RECORD|REDIRECT)(?![!#$%&'*+.^_`|~0-9A-Za-z:-]))[!#%&'*+.^_`|~0-9A-Za-z-][!#$%&'*+.^_`|~0-9A-Za-z-]*"
# Request-URI = "*" | absolute_URI (6.1): the one rule for requests of both parties (sent requests narrow the absolute URI to rtsp URLs, see <req_uri>)
<srv_uri> ::= <request_uri>
# header lines of a server request without Range
<rhdr_srv> ::= <rh_cseq> | <rh_session> | <rh_transport> | <rh_content_base> | <rh_content_location> | <rh_public> | <rh_allow> | <rh_rtp_info> | <rh_scale> | <rh_unsupported> | <rh_www_authenticate> | <rh_proxy_authenticate> | <rh_authentication_info> | <rh_location> | <rh_timestamp> | <rh_generic> | <rh_ct_sdp> | <rh_ct_params> | <rh_ct_other> | <rhdr_length>
where forall <m> in <srv_req_options>: has_one(<m>, "rh_cseq")
where forall <m> in <srv_req_announce>: has_one(<m>, "rh_cseq")
where forall <m> in <srv_req_redirect_now>: has_one(<m>, "rh_cseq") and has_one(<m>, "rh_location")
where forall <m> in <srv_req_redirect_later>: has_one(<m>, "rh_cseq") and has_one(<m>, "rh_location")
where forall <m> in <srv_req_get_parameter>: has_one(<m>, "rh_cseq")
where forall <m> in <srv_req_set_parameter>: has_one(<m>, "rh_cseq")
where forall <m> in <srv_req_extension>: has_one(<m>, "rh_cseq")

<xchg_srv_options> ::= <Server:srv_req_options> <Client:client_reply_ok>
<xchg_srv_announce> ::= <Server:srv_req_announce> <Client:client_reply_ok>
<xchg_srv_redirect_now> ::= <Server:srv_req_redirect_now> <Client:client_reply_ok>
<xchg_srv_redirect_later> ::= <Server:srv_req_redirect_later> <Client:client_reply_ok>
<xchg_srv_get_parameter> ::= <Server:srv_req_get_parameter> <Client:client_reply_ok>
<xchg_srv_set_parameter> ::= <Server:srv_req_set_parameter> <Client:client_reply_ok>
<xchg_srv_extension> ::= <Server:srv_req_extension> <Client:client_reply_501>
# the client must respond positively or negatively to every request (D.1)
<client_reply_ok> ::= "RTSP/1.0 200 OK" <crlf> "CSeq: " <client_reply_cseq> <crlf> <crlf>
<client_reply_501> ::= "RTSP/1.0 501 Not Implemented" <crlf> "CSeq: " <client_reply_cseq> <crlf> <crlf>
<client_reply_cseq> ::= r"[0-9]{1,9}"
where forall <e> in <xchg_srv_options>: <e>.<client_reply_ok>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_options>)
where forall <e> in <xchg_srv_announce>: <e>.<client_reply_ok>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_announce>)
where forall <e> in <xchg_srv_redirect_now>: <e>.<client_reply_ok>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_redirect_now>)
where forall <e> in <xchg_srv_redirect_later>: <e>.<client_reply_ok>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_redirect_later>)
where forall <e> in <xchg_srv_get_parameter>: <e>.<client_reply_ok>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_get_parameter>)
where forall <e> in <xchg_srv_set_parameter>: <e>.<client_reply_ok>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_set_parameter>)
where forall <e> in <xchg_srv_extension>: <e>.<client_reply_501>.<client_reply_cseq> == srv_cseq(<e>.<srv_req_extension>)

# ---------------------------------------------------------------------------------------------------
# Mandatory requirements on replies that depend on the request
# ---------------------------------------------------------------------------------------------------
# 12.32: the server MUST answer a Require header with Unsupported for the options it does not support (551 carries it)
where forall <x> in <xchg_options_require>: require_ok(<x>)
# 12.38: the server MUST echo the exact Timestamp value of the request
where forall <x> in <xchg_options_keep>: timestamp_echo_ok(<x>)
where forall <x> in <xchg_options_redirect>: timestamp_echo_ok(<x>)
# 10: a server that does not support a method MUST answer 501 (once an earlier Public header showed that it does not)
where forall <x> in <xchg_extension>: extension_ok(<x>)
where forall <x> in <xchg_extension_redirect>: extension_ok(<x>)
# 10.2: the DESCRIBE response MUST contain the media initialization information (media sections)
where forall <x> in <xchg_describe_keep>: describe_ok(<x>)
where forall <x> in <xchg_describe_ok>: describe_ok(<x>)
where forall <x> in <xchg_describe_cond>: describe_ok(<x>)
where forall <x> in <xchg_auth_keep>: describe_ok(<x>)
# 10.9: repeated and multi-parameter SET_PARAMETER (checked against the earlier SET_PARAMETER exchanges of the session)
where forall <x> in <xchg_set_parameter_init_keep>: set_parameter_repeat_ok(<x>)
where forall <x> in <xchg_set_parameter_session_keep>: set_parameter_repeat_ok(<x>)
# 12.34: the response to a request with Scale carries the actual scale value (once the server showed that it supports it)
where forall <x> in <xchg_play_ok>: scale_ok(<x>)
where forall <x> in <xchg_play_after_setup_ok>: scale_ok(<x>)
where forall <x> in <xchg_record_after_setup_ok>: scale_ok(<x>)
where forall <x> in <xchg_record_ok>: scale_ok(<x>)
# 12.29: a server that supports Range understands the NPT format
where forall <x> in <xchg_play_error>: range_npt_ok(<x>)
where forall <x> in <xchg_play_after_setup_error>: range_npt_ok(<x>)
# 12.39: the server returns a single option that was one of the offered ones
where forall <x> in <xchg_setup_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_init_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_after_describe_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_session_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_record_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_record_session_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_stale_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_before_play_ok>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_stale_keep>: transport_choice_ok(<x>)
where forall <x> in <xchg_blocksize_zero>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_before_play>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_before_play_redirect>: transport_choice_ok(<x>)
where forall <x> in <xchg_setup_before_play_closed_after_reply>: transport_choice_ok(<x>)
# 12.37: multiple user sessions for the same URL MUST use different session identifiers
where forall <x> in <xchg_setup_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_init_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_after_describe_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_record_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_before_play_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_stale_keep>: setup_session_unique(<x>)
where forall <x> in <xchg_blocksize_zero>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_before_play>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_before_play_redirect>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_before_play_closed_after_reply>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_session_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_record_session_ok>: setup_session_unique(<x>)
where forall <x> in <xchg_setup_stale_ok>: setup_session_unique(<x>)
# ===================================================================================================
# RFC 2326 9 Connections: "one connection per request/response transaction"
# ===================================================================================================
# The client sends a request, each <req_nc_*> request below, over a connection of its own: ClientNetworkParty opens it to the
# endpoint of the session, sends the request unchanged, reads the one reply and closes the connection (the first connection stays
# open).  A request that belongs to a session names it in its Session header (3.4: the identifier is the session's, not the
# connection's), as the requests of the first connection do.  The server may refuse it with any reply the spec defines (e.g.
# 454 Session Not Found, 404 Not Found: GStreamer and ZLMediaKit keep the session with the connection it was set up on); every
# exchange accepts every reply class and the session goes on in the state the reply leads to (A.1: a success moves the state, a
# 3xx leads to Init, an error leaves the state).  A server that closes the new connection without any reply breaks 12.17 (every
# request has a response): the party class delivers the closing as the message "\x00closed_nc\x00", which no rule accepts, so the
# session ends with a violation.  The persistent mode is every other exchange of the grammar; the connectionless mode (rtspu over
# UDP) is a TODO (see the end of the grammar).
# The connection mode is a property of a request/response transaction, not of one method (9: the mode applies to whatever request
# the client sends), and OPTIONS is the one request that every state allows (A.1 lists no state change for it, 10.1).  So the mode
# is modeled once, as one exchange of its own that every state derives: <xchg_nc_options_keep> and <xchg_nc_options_redirect> below, with the reply classes that select
# the next state (2xx/4xx/5xx leave the state, 3xx leads to Init).  It is NOT combined with the other request types: the grammar
# has no copy of the PLAY, PAUSE, TEARDOWN, SETUP, DESCRIBE or GET_PARAMETER exchange per connection mode.  OPTIONS names no session
# (12.37 Session: "all but SETUP, OPTIONS"); the server that holds the session of the first connection answers it on the new one
# in every state, so that the transaction is tested while a session is open (Ready, Playing, Recording) and without one (Init).
# The request is the persistent mode's own OPTIONS (every form of <req_options_any>), with a nonterminal of its own like every
# dependent request, so that the planner draws it on its own.
<req_nc_options> ::= <req_options_any>
<xchg_nc_options_keep> ::= <Client:req_nc_options> <keep_reply>
<xchg_nc_options_redirect> ::= <Client:req_nc_options> <redirect_reply>

# the checks of the replies that the persistent mode makes (same helper, same exchange)
where forall <x> in <xchg_nc_options_keep>: timestamp_echo_ok(<x>)
where forall <x> in <xchg_nc_options_redirect>: timestamp_echo_ok(<x>)

# ===================================================================================================
# Omissions (each: spec section, nearest nonterminal, reason)
# ===================================================================================================
# TODO: RFC 2326 3.2 URL scheme rtspu, <rtsp_url>: the test setup's transport is TCP only (6); rtspu names UDP.
# TODO: RFC 2326 3.2 URL forms, <req_uri>: only the configured targets (RTSP_PATHS) are sent as paths; query, fragment and
#   escaped path forms are left out (the targets are opaque to the client, servers answer 404 for any other path).
# TODO: RFC 2326 9 connection modes, <req_nc_options>: the connectionless mode (scheme "rtspu", requests sent without setting up a
#   connection) exists only over UDP; the test setup's transport is fixed to TCP (6).  The persistent mode (every other exchange) and the mode
#   of one connection per request/response transaction (the exchange <xchg_nc_options_keep>|<xchg_nc_options_redirect> of every state,
#   its request sent by ClientNetworkParty over a connection of its own) are modeled.
# TODO: RFC 2326 9.2 UDP retransmission and RTT timeouts, <xchg_retransmit>: UDP is not offered (6); only the TCP rule
#   (no retransmission) is modeled.
# TODO: RFC 2326 A.2 session timeout of 60 s and reversion to Init, <state_ready>, <state_playing>: needs 60 s of
#   silence per session; the test setup cannot provide the time between messages (6).
# TODO: RFC 2326 10.12 contents of frames, <frame_payload>: RTP/RTCP packets are another protocol (3); received frames
#   are dropped by ClientNetworkParty except the first one after each RTSP message.  Frames the client sends
#   (<xchg_client_frame>) carry opaque payload octets; they are sent in <state_playing> and <state_recording> without
#   tracking which transport the streams use (a frame on a stream set up over UDP is ignored or refused by the servers).
# TODO: RFC 2326 4.4 close-delimited bodies, <resp_tail>: a body ended by the server closing the connection is not derived;
#   no tested server sends one.
# TODO: RFC 2326 12.12 Content-Encoding, <resp_tail_opaque>: encoded bodies are carried as opaque octets; the coding
#   formats are not among the sources (5).
# TODO: RFC 2326 13 caching, <hdr_cache_control>: proxy cache behaviour needs a proxy, a third party (2); only the
#   directives are sent.
# TODO: RFC 2326 12.39 Transport offers, <transport_offer>: the offers (<ts_udp>, <ts_tcp>, <ts_multicast>, <ts_multicast_bare>, <ts_bare>,
#   <ts_udp_extra>, <ts_tcp_extra>, <ts_multicast_extra>, <ts_record>, <ts_record_append>, <ts_record_udp>, <ts_record_udp_append>) are built
#   from the shared Transport rules (<tid_avp*>, <tp_unicast>, <tp_multicast>, <tp_client_port>, <tp_port>, <tp_interleaved>, <tp_ttl>,
#   <tp_ssrc>, <tp_layers>, <tp_append>, <tp_mode>, <tp_destination>, <tp_source>) with `where` equalities for the RTCP number; every
#   parameter the spec lets a client send is sent on its own after a spec of each lower transport.  Left out: two or more extra
#   parameters in one spec, repeated parameters, other parameter orders, "server_port" (a response parameter) and unicast "port" in
#   offers, profiles other than RTP/AVP (12.39 names only RTP/AVP as profile; others are accepted when received: <transport_id_other>).
# TODO: RFC 8866 SDP in ANNOUNCE, <sdp_sent>: the sent SDP is built from the alternatives of the shared field rules of <sdp> (<sdp_version_zero>,
#   <sdp_user_dash>, <sdp_user_word>, <sdp_id_num>, <sdp_nettype_in>, <sdp_addrtype_ip4/ip6>, <sdp_addr_ip4/ip6/fqdn/mc4/mc6>, <sdp_text_word>,
#   <sdp_uri_http>, <sdp_email_*>, <sdp_phone_*>, <sdp_bw_*>, <sdp_time_early/late/zero>, <sdp_repeat>, <sdp_zone>, the attribute alternatives
#   <sdp_attr_*>, <sdp_mt_*>, <sdp_port_*>, <sdp_proto_*>, <sdp_fmt_*>, <sdp_rtpmap_*>, <sdp_control_*>); IPv4, IPv6 and FQDN addresses,
#   multicast c= lines with ttl and count, the protocols udp (the fmt names a media type), RTP/AVP, RTP/AVPF, RTP/SAVP and RTP/SAVPF, the media types audio, video, text, application and
#   message, port/count, several formats per media and the session-level control URL ("*", relative, absolute) are sent.  Left out: the `*_other` alternatives of the shared rules (strings of any other content: free text beyond
#   [A-Za-z0-9 ._-], other addresses, nettypes, protocols, media types, formats and attributes; the servers answer 400 and close the
#   connection, or refuse the SETUP of the recorded stream, to free-text fields), k= (obsolete, "MUST NOT be used") and
#   formats other than the payload types of the rtpmap alternatives, typed times (r=, z=) of more than 18 digits (<sdp_typed_big>, <sdp_interval_big>: MediaMTX answers 400 to
#   a value that does not fit 63 bits, probed by hand: `r=9223372036854775808 1 0` -> 400, 16 digits -> 200, 18 digits fit), a single media section without a=control (MediaMTX answers the SETUP of
#   the recorded stream with 400 and closes: probed by hand; <sdp_no_control> is its breaking request), more than two media sections and more than two t= lines.
# TODO: RFC 7616 3.4 Digest: the charset parameter and non-ASCII user names are not sent (the configured user is ASCII).

# Repetitions that several rules use (structure only; each is `<x>*` or `<x>+` of the rule named in it).
<chain_gap_star> ::= <chain_gap>*
<dg_char_star> ::= <dg_char>*
<reply_info_star> ::= <reply_info>*
<rhdr_any_star> ::= <rhdr_any>*
<rhdr_other_star> ::= <rhdr_other>*
<rhdr_pre_star> ::= <rhdr_pre>*
<rhdr_srv_star> ::= <rhdr_srv>*
<text_char_star> ::= <text_char>*
<ts_digit_star> ::= <ts_digit>*
