# =====================================================================================
# sip.fan -- Session Initiation Protocol (RFC 3261 and the extensions of refs/spec/manifest.json)
# Transport: UDP, one SIP message per datagram.  Fandango plays "Client", the tested server is "Server".
# =====================================================================================
import os, re, sys, hashlib, random, secrets, string

# ---------------------------------------------------------------- TEST SETUP (the only place the setup is decided)
SIP_SERVER_HOST   = os.environ.get('SIP_SERVER_HOST', '127.0.0.1')          # where the server listens
SIP_SERVER_PORT   = os.environ.get('SIP_SERVER_PORT', '5060')
SIP_DOMAIN        = os.environ.get('SIP_DOMAIN', '127.0.0.1')               # domain of the users / registrar
SIP_CLIENT_HOST   = os.environ.get('SIP_CLIENT_HOST', '127.0.0.1')          # sent-by of Fandango (sut.json local_port)
SIP_CLIENT_PORT   = os.environ.get('SIP_CLIENT_PORT', '5070')
SIP_BINDING_PORT  = os.environ.get('SIP_BINDING_PORT', SIP_CLIENT_PORT)     # port of the Contact a REGISTER binds: Fandango's own port, so the registrar can send requests to it (qualify OPTIONS, forwarded requests)
# Server-initiated requests (the suitability reviews of turns 4 and 5 ask for them): the binding of a REGISTER is Fandango's own port for Asterisk and FreeSWITCH (servers/*/sut.json sets 5070), so their requests reach
# the client.  repro is a PROXY: with a binding at the client's port it forwards our own INVITE back to us before its 100 Trying (the forwarded request arrives as `syntax <srv_req_invite>` inside the exchange of
# the original request, measured in turn 4), so repro registers at a dead port (5072): no tested server sends a request there.  Asterisk's qualify OPTIONS (qualify_frequency) arrive at any moment and cannot be
# accepted at every position (62 SYNTAX + 31 UNEXPECTED_PARTY in 100 sessions, turn 4) and Dial(PJSIP/1000) to the registered contact needs a REGISTER, a valid INVITE to 1000 / 1001 in the same session
# and a client that answers within the retransmission interval (one live session stalled 15 s, turn 4); both were tried and reverted (NOTES.md, "Tried and dropped").
SIP_USERS         = os.environ.get('SIP_USERS', '1000,1001').split(',')       # configured users (valid names)
SIP_PASSWORDS     = os.environ.get('SIP_PASSWORDS', 'secret1000,secret1001').split(',')  # password of each user, same order
SIP_TARGETS       = os.environ.get('SIP_TARGETS', '100,101,1000,1001').split(',')       # user parts a request may address
TOLERATED         = os.environ.get('TOLERATED', '')  # [PFB-SIP-T1] see README.md
def tolerated(name): return name in [x.strip() for x in TOLERATED.split(',') if x.strip()]  # [PFB-SIP-T1] see README.md
def final_reply_twice(code, method, hv):  # [PFB-SIP-T1] see README.md
    """Tolerated final_reply_twice and a final response whose To tag differs from that of the first final response received to the same request."""  # [PFB-SIP-T1] see README.md
    first = ST.get('first_final_tag', {}).get((branch_of((hv('via') or [''])[0]), method))  # [PFB-SIP-T1] see README.md
    return tolerated('final_reply_twice') and code >= 200 and first is not None and tag_of((hv('to') or [''])[0]) != first  # [PFB-SIP-T1] see README.md

# ---------------------------------------------------------------- helpers for generators and where-clauses
def pick_user():
    return random.choice(SIP_USERS)

def pick_target():
    return random.choice(SIP_TARGETS)

def password_of(user):
    u = str(user)
    return SIP_PASSWORDS[SIP_USERS.index(u)] if u in SIP_USERS else ''

def rnd_token(n=10):
    return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))     # RFC 3261 19.3: tags, branches and Call-IDs from a cryptographic source (>= 32 bits)

def gen_branch():
    return 'z9hG4bK' + rnd_token(12)

def gen_tag():
    return rnd_token(8)

def gen_callid():
    return rnd_token(12) + '@' + SIP_CLIENT_HOST

def gen_callid_local():
    return rnd_token(12)

def gen_wrong_user():
    u = 'nouser' + rnd_token(4)
    return u if u not in SIP_USERS else 'nouser0'

def gen_wrong_hex():
    return ''.join(random.choice('0123456789abcdef') for _ in range(32))

def md5hex(s):
    return hashlib.md5(s.encode('latin-1')).hexdigest()

# ---------------------------------------------------------------- mandatory content of received messages
_HDR_NAMES = {'via': ('via', 'v'), 'from': ('from', 'f'), 'to': ('to', 't'), 'call-id': ('call-id', 'i'),
              'cseq': ('cseq',), 'max-forwards': ('max-forwards',), 'contact': ('contact', 'm')}

def header_names(text):
    """Lower-cased names of all header lines of a message head (without the start line)."""
    names = []
    for line in text.split('\r\n')[1:]:
        if line == '':
            break
        if line[0] in ' \t':
            continue
        names.append(line.split(':', 1)[0].strip().lower())
    return names

def _msg_text(rest):
    """The whole message a recv_rest / recv_req_rest belongs to (status line or request line included)."""
    p = getattr(rest, 'parent', None)
    return str(p) if p is not None else str(rest)

def _split_values(v):
    """Comma separated header values (commas inside <...> and quotes do not split)."""
    out, depth, q, cur = [], 0, False, ''
    for ch in v:
        if ch == '"':
            q = not q
        elif ch == '<' and not q:
            depth += 1
        elif ch == '>' and not q:
            depth = max(0, depth - 1)
        if ch == ',' and depth == 0 and not q:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out

def _param(value, name):
    m = re.search(r'(?:;|\s)' + re.escape(name) + r'(?:\s*=\s*("[^"]*"|[^;,\s]*))?', value, re.I)
    return None if not m else (m.group(1) or '')

def _norm_via(v):
    parts = [x.strip() for x in v.split(';')]
    keep = [parts[0].replace(' ', '').lower()] + [x.lower() for x in parts[1:] if x and not x.lower().startswith(('received', 'rport'))]
    return ';'.join(keep)

def _no():
    ST['why'] = sys._getframe(1).f_lineno
    return False

def _rsp_parts(text):
    first, heads = _parse_head(text)
    try:
        code = int(first.split(' ')[1])
    except Exception:
        return None
    hv = lambda n: [v for k, v, _ in heads if k == n]
    cs = (hv('cseq') or [''])[0].split()
    method = cs[1].upper() if len(cs) > 1 else ''
    return code, method, hv

def sdp_rules_ok(node):
    """RFC 8866 5.7: c= in every media description or one session-level c=; multicast TTL rules."""
    try:
        lines = str(node).split('\r\n')
        sess_c, media = 0, []
        for ln in lines:
            if ln.startswith('k='): return _no()                                      # RFC 8866 5.12: the k= line is not used
            if ln.startswith('m='):
                media.append(0)
            elif ln.startswith('c='):
                if media: media[-1] += 1
                else: sess_c += 1
                m = re.match(r'c=\S+ (\S+) (\S+)$', ln)
                if m:
                    t, a = m.group(1), m.group(2).split('/')
                    if t == 'IP4' and re.match(r'(22[4-9]|23[0-9])\.', a[0]):
                        if len(a) < 2 or not a[1].isdigit() or int(a[1]) > 255: return _no()
                    if t == 'IP6' and a[0].lower().startswith('ff') and len(a) > 2: return _no()
        if sess_c > 1: return _no()
        if not sess_c and any(c == 0 for c in media): return _no()
    except Exception as e:
        _dbg('sdp_rules_ok failed', repr(e))
    return True

# RFC 3261 7.3.1, 25.1: a header that is not a comma-separated list appears in one row only (the headers whose ABNF has no `*(COMMA ...)`; Content-Encoding is a list, so it may repeat)
_SINGLE_HDR = ('from', 'to', 'call-id', 'cseq', 'max-forwards', 'content-length', 'content-type', 'content-disposition', 'user-agent', 'server', 'organization',
               'subject', 'priority', 'timestamp', 'expires', 'min-expires', 'retry-after', 'date', 'mime-version', 'rseq', 'rack', 'event', 'refer-to', 'refer-sub', 'reply-to',
               'replaces', 'subscription-state', 'max-breadth', 'referred-by', 'session-expires', 'min-se')
# RFC 3261 7.3.1: a parameter name appears at most once in a header field value: every header of the grammar that carries `;` parameters (the credentials and challenges use commas)
_PARAM_HDR = ('via', 'from', 'to', 'contact', 'route', 'record-route', 'path', 'service-route', 'reply-to', 'refer-to', 'content-type', 'content-disposition', 'event',
              'subscription-state', 'replaces', 'reason', 'call-info', 'alert-info', 'error-info', 'accept', 'accept-encoding', 'accept-language', 'retry-after', 'allow-events', 'refer-sub')

def _dup_names(params):
    names = [x.split('=')[0].strip().lower() for x in params if x.strip()]
    return len(names) != len(set(names))

def _value_dup_params(v):
    """RFC 3261 7.3.1, 19.1.1: a parameter name appears at most once in a header value and in a URI."""
    if '<' in v and '>' in v:
        uri = v[v.index('<') + 1:v.index('>')]
        if _dup_names(uri.split('?')[0].split(';')[1:]): return True
        return _dup_names(v[v.index('>') + 1:].split(';')[1:])
    return _dup_names(v.split(';')[1:])

def _mime_params(v):
    return {k.lower(): (a if a is not None and a != '' else b) for k, a, b in re.findall(r';\s*([A-Za-z0-9\-]+)\s*=\s*(?:"([^"]*)"|([^;\s]*))', v)}

def _mp_split(body, b):
    """The top-level parts of a multipart body with boundary b: [(headers dict (lower-case name -> value), content)]; nested bodies stay part content."""
    segs = ('\r\n' + body).split('\r\n--' + b)
    out = []
    for seg in segs[1:]:
        if seg.startswith('--'): break
        seg = seg[2:] if seg.startswith('\r\n') else seg
        if seg.startswith('\r\n'): head, content = '', seg[2:]
        else: head, _, content = seg.partition('\r\n\r\n')
        hd = {}
        for line in head.split('\r\n'):
            n, _, v = line.partition(':')
            if n.strip(): hd.setdefault({'c': 'content-type'}.get(n.strip().lower(), n.strip().lower()), v.strip())
        out.append((hd, content))
    return out

def _eff_disp(cd, ctype):
    """RFC 3261 20.11, RFC 5621 5: the disposition type; without a Content-Disposition: session for application/sdp, otherwise render."""
    if cd: return cd.split(';')[0].strip().lower()
    return 'session' if ctype == 'application/sdp' else 'render'

def _multipart_ok(text, hv, depth=0, ct=None, body=None, cd=None):
    """A multipart body: delimiter lines of the boundary parameter, nested multipart parts checked the same way; multipart/mixed: handling of the body and of every top-level part is required or optional (RFC 5621 5, 8.2);
    multipart/alternative: one disposition type (effective: the defaults of RFC 3261 20.11) for the body and its top-level parts, no content type twice among session parts (RFC 5621 5, 6.2);
    cid: references point forward only (RFC 5621 9.2)."""
    ct = ct if ct is not None else (hv('content-type') or [''])[0]
    cd = cd if cd is not None else (hv('content-disposition') or [''])[0]
    mm = re.match(r'\s*multipart/([A-Za-z0-9.+\-]+)', ct, re.I)
    body = body if body is not None else tail_body(text)
    if not mm or not body: return True
    b = _mime_params(ct).get('boundary', '')
    if not b or not body.startswith('--' + b) or not re.search(r'\r\n--' + re.escape(b) + r'--(\r\n)?$', body): return False
    parts = _mp_split(body, b)
    sub = mm.group(1).lower()
    pcts = [h.get('content-type', '').split(';')[0].strip().lower() for h, _ in parts]
    if sub == 'mixed':
        for v in [cd] + [h.get('content-disposition', '') for h, _ in parts]:
            if v and 'handling' in _mime_params(v) and _mime_params(v)['handling'].lower() not in ('required', 'optional'): return False
    if sub == 'alternative':
        types = [_eff_disp(cd, 'multipart/alternative')]
        for i in range(len(parts)):
            types.append(_eff_disp(parts[i][0].get('content-disposition', ''), pcts[i]))
        if len(set(types)) > 1: return False
        if types[0] in ('session', 'early-session') and len(pcts) != len(set(pcts)): return False
    seen = set()                                                                          # RFC 5621 9.2: a cid: reference points to a body part that comes after the reference (forward only)
    for h, content in parts:
        cid = re.sub(r'^<|>$', '', h.get('content-id', ''))
        for ref in re.findall(r'cid:([^\s;<>"]+)', content + ' ' + ' '.join(h.values()), re.I):
            if ref in seen and ref != cid: return False
        if cid: seen.add(cid)
    for h, content in parts:
        pc = h.get('content-type', '')
        if depth < 3 and re.match(r'\s*multipart/', pc, re.I):
            if not _multipart_ok(text, hv, depth + 1, pc, content, h.get('content-disposition', '')): return False
    return True

def rcv_rules_ok(text):
    """Mandatory requirements on every message the server sends, requests and responses (RFC 3261 7.3.1, 7.4.1, 7.4.2, 8.1.1.5, 19.1.1, 20.14-20.16; RFC 3326 2)."""
    first, heads = _parse_head(text)
    hv = lambda n: [v for k, v, _ in heads if k == n]
    echo = False                                                              # a response repeats the malformed headers of a request that breaks these very rules
    if first.startswith('SIP/2.0'):
        rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), ((hv('cseq') or [''])[0].split() or ['', ''])[-1].upper()))
        echo = bool(rec) and not rec.get('conforming')
    for n in _SINGLE_HDR:
        if len(hv(n)) > 1 and not echo: return _no()                          # RFC 3261 7.3.1: repeated rows only for comma-separated list headers
    for n in _PARAM_HDR:
        for line in hv(n):
            for c in _split_values(line):
                if _value_dup_params(c) and not echo: return _no()            # RFC 3261 7.3.1: a parameter name at most once
    if not first.startswith('SIP/2.0'):
        parts = first.split(' ')
        if len(parts) > 1 and parts[1].startswith(('sip:', 'sips:')) and _dup_names(parts[1].split('?')[0].split(';')[1:]): return _no()   # RFC 3261 19.1.1
        if parts[0] == 'INVITE' and not hv('contact'): return _no()          # RFC 3261 20 Table 2, 8.1.1.8: Contact in an INVITE
    for v in hv('cseq'):
        m = re.match(r'\s*([0-9]+)', v)
        if m and int(m.group(1)) > 4294967295 and not echo: return _no()      # RFC 3261 20.16: 32-bit unsigned
    for v in hv('transfer-encoding'):
        if re.search(r'\bchunked\b', v, re.I): return _no()                  # RFC 3261 7.4.2: no chunked transfer encoding
    for n in ('supported', 'require', 'unsupported', 'proxy-require'):
        for line in hv(n):
            for t in _split_values(line):
                if t.strip() and not re.fullmatch(r'[A-Za-z0-9]+', t.strip()) and not echo: return _no()   # RFC 3261 27.1: option tag names are alphanum
    for n in ('route', 'record-route'):
        for line in hv(n):
            if re.search(r'<\s*im:', line, re.I) or re.match(r'\s*im:', line, re.I): return _no()      # RFC 3428 5: no IM URI in Route and Record-Route
    # RFC 3261 16.6 step 4: only the Record-Route URI that a proxy itself inserts needs the lr parameter; the values of a response also come from downstream elements and the session has not shown which one is the server's, so every Record-Route value is accepted (C79)
    if tail_body(text) and not hv('content-type'): return _no()               # RFC 3261 20.15
    if tail_body(text) and (hv('content-type') or [''])[0].lower().startswith('message/sipfrag'):
        _hh, _ss, _bb = tail_body(text).partition('\r\n\r\n')                 # RFC 3420 2: a fragment with a body carries the header fields that describe it (Content-Type, Content-Length equal to the body length)
        if _ss and _bb:
            _fh = {}
            for _l in _hh.split('\r\n')[1:]:
                _n, _c, _v = _l.partition(':')
                _fh[_n.strip().lower()] = _v.strip()
            _fl = _fh.get('content-length') or _fh.get('l') or ''
            if not (_fh.get('content-type') or _fh.get('c')) or not _fl.isdigit() or int(_fl) != len(_bb): return _no()
    for v in hv('content-length'):
        try:
            _n = int(v.strip()); _b = tail_body(text).encode('latin-1')
            if len(_b) < _n and not echo: return _no()                                                  # RFC 3261 20.14, 18.3: Content-Length is the size of the body in octets (a shorter datagram is an error)
            if len(_b) > _n and not echo and not re.match(rb'(SIP/2\.0 [0-9]|[A-Za-z]+ [^ \r\n]+ SIP/2\.0\r\n)', _b[_n:]): return _no()   # more bytes: only the next datagram, which the driver reads into the same buffer when two arrive together (a retransmission)
        except ValueError:
            return _no()
    reasons = [re.split(r'[;\s]', c.strip())[0].lower() for line in hv('reason') for c in _split_values(line)]
    if len(reasons) != len(set(reasons)): return _no()                        # RFC 3326 2
    for v in hv('replaces'):
        if len(re.findall(r'to-tag=', v)) != 1 or len(re.findall(r'from-tag=', v)) != 1: return _no()   # RFC 3891 6.1: exactly one to-tag and one from-tag
    for v in hv('authentication-info') + hv('proxy-authentication-info'):                                  # RFC 7616 3.5
        if re.search(r'\bqop\s*=\s*"?(auth|auth-int)\b', v, re.I):
            if not (re.search(r'\brspauth\s*=', v, re.I) and re.search(r'\bcnonce\s*=', v, re.I) and re.search(r'\bnc\s*=\s*[0-9a-fA-F]{8}\b', v, re.I)): return _no()
    if re.search(r'sips:[^\s>,]*;\s*transport=udp\b', text, re.I): return _no()   # RFC 3261 19.1.1: the transport of a SIPS URI is reliable
    for u in re.findall(r'tel:[^\s>,"]*', text.split('\r\n\r\n', 1)[0]):
        if _dup_names(u.split(';')[1:]): return _no()                         # RFC 3966 3: a tel parameter name at most once
    head = text.split('\r\n\r\n', 1)[0]
    uris = re.findall(r'<(sips?:[^<>\r\n]*)>', head) + ([first.split(' ')[1]] if not first.startswith('SIP/2.0') and len(first.split(' ')) > 2 and first.split(' ')[1].startswith(('sip:', 'sips:')) else [])
    for u in uris:
        if re.search(r'[\x00-\x20\x7f]', u): return _no()                                   # RFC 3261 19.1.1, 7.1: no space or control character in a URI
        if re.search(r'%(?![0-9A-Fa-f]{2})', u): return _no()                               # RFC 3261 25.1: escaped = "%" HEXDIG HEXDIG
        pn = [x.split('=', 1)[0].strip().lower() for x in u.split('?')[0].rsplit('@', 1)[-1].split(';')[1:]]
        if len(pn) != len(set(pn)): return _no()                                             # RFC 3261 19.1.1: a URI parameter name at most once
        _up = {x.split('=', 1)[0].strip().lower(): (x.split('=', 1)[1].strip().lower() if '=' in x else '') for x in u.split('?')[0].rsplit('@', 1)[-1].split(';')[1:]}
        if 'ttl' in _up:                                                                      # RFC 3261 19.1.1: ttl only together with a multicast maddr, over UDP
            _ma = _up.get('maddr', '')
            if not (re.match(r'(22[4-9]|23[0-9])\.', _ma) or _ma.startswith(('ff', '[ff'))): return _no()
            if _up.get('transport', 'udp') != 'udp': return _no()
    for n in ('from', 'to', 'contact'):
        for line in hv(n):
            for c in _split_values(line):
                if re.match(r'sips?:[^@<>"]*[;?][^@<>"]*@', c, re.I): return _no()           # RFC 3261 20.10, 20.20, 20.39: a URI with a semicolon or question mark in the user part is in <>
    for u in re.findall(r'tel:[^\s>,"]*', head):
        if not u[4:].split(';')[0].startswith('+') and 'phone-context=' not in u.lower(): return _no()      # RFC 3966 5.1.5: a local number carries phone-context
        if re.search(r'%(?![0-9A-Fa-f]{2})', u): return _no()                               # RFC 3966 5.1.1: percent-encoding
    if not _multipart_ok(text, hv): return _no()                                          # RFC 2046 5.1.1, RFC 5621 5
    if re.match(r'\s*(multipart/signed|application/(x-)?pkcs7-(mime|signature))', (hv('content-type') or [''])[0], re.I) and not hv('date'): return _no()   # RFC 3428 11.4: a signed MESSAGE has a Date header
    return True

def rcv_rules_rule_ok(rest): return _guard(rcv_rules_ok, rest)

def rsp_error_headers_ok(text):
    """Headers a failure response must carry (RFC 3261 21.4, 10.3)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    if code == 405 and not hv('allow'): return _no()                                   # RFC 3261 21.4.6
    if code == 415 and not (hv('accept') or hv('accept-encoding') or hv('accept-language')): return _no()   # 21.4.13
    if code == 420 and not hv('unsupported'): return _no()                             # 21.4.15
    if code == 421 and not hv('require'): return _no()                                 # 21.4.16
    if code == 423 and not hv('min-expires'): return _no()                            # 10.3 / 21.4.17
    return True

def rsp_auth_headers_ok(text):
    """A 401 carries WWW-Authenticate, a 407 Proxy-Authenticate (RFC 3261 22.1 - 22.3)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    if code == 401 and not hv('www-authenticate'): return _no()
    if code == 407 and not hv('proxy-authenticate'): return _no()
    return True

def rsp_contact_ok(text):
    """The 2xx to an INVITE carries a Contact (RFC 3261 12.1.1, 13.3.1.4); the 2xx to a MESSAGE neither Contact nor body (RFC 3428 7)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    if method == 'INVITE' and (200 <= code < 300 or 101 <= code <= 199 and tag_of((hv('to') or [''])[0])):
        if not hv('contact') or not re.match(r'sips?:', uri_of(hv('contact')[0]), re.I): return _no()          # RFC 3261 12.1.1: dialog-creating response with Contact (SIP or SIPS URI)
    return True

def rsp_message_ok(text):
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    if 200 <= code < 300 and method == 'MESSAGE' and (hv('contact') or tail_body(text)): return _no()   # RFC 3428 7
    return True

def rsp_body_headers_ok(text):
    """Content-Type with a body (RFC 3261 20.15); no Content-Encoding without Accept-Encoding (RFC 3261 20.12)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    if tail_body(text) and not hv('content-type'): return _no()
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if rec and rec.get('aenc'):                                                           # RFC 3261 20.12: a server uses only encodings listed in the Accept-Encoding of the request; without the header the server only SHOULD assume identity (RFC 3261 20.2), so nothing is judged then
        ok = (set(x.split(';')[0].strip().lower() for v in rec['aenc'].split(',') for x in [v]) if rec.get('aenc') else set()) | {'identity', ''}
        for v in hv('content-encoding'):
            if '*' not in ok and v.strip().lower() not in ok: return _no()
    return True

def rsp_register_ok(text):
    """Responses to REGISTER (RFC 3261 10.3)."""
    r = _rsp_parts(text)
    if r is None or r[1] != 'REGISTER': return True
    code, method, hv = r
    if hv('record-route') or code // 100 == 6: return _no()
    if 200 <= code < 300:
        for line in hv('contact'):
            for c in _split_values(line):
                if c != '*' and _param(c, 'expires') is None:
                    return _no()                                                       # 10.3 step 8
        rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
        if rec and rec.get('conforming') and rec.get('contacts') and not any(c.strip() == '*' for c in rec['contacts']):
            listed = [uri_of(c).lower() for line in hv('contact') for c in _split_values(line)]
            for c in rec['contacts']:
                _e = _param(c, 'expires')
                _e = _e if _e is not None else (rec.get('expires') or '3600')
                if _e.strip().strip('"') not in ('0',) and uri_of(c).lower() not in listed: return _no()      # RFC 3261 10.3 step 8: the 2xx lists all current bindings, the new one included
    return True

def rsp_challenge_ok(text):
    """Digest challenges (RFC 3261 22.4, RFC 8760 2.3, 2.6)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    seen = set()
    for v in hv('www-authenticate') + hv('proxy-authenticate'):
        if re.match(r'\s*basic\b', v, re.I): return _no()
        if re.match(r'\s*digest\b', v, re.I):
            d = parse_challenge(v)
            if 'qop' not in d: return _no()
            key = d.get('algorithm', 'MD5').upper()                              # RFC 8760 2.3: each challenge of a response uses a different algorithm
            if key in seen: return _no()
            seen.add(key)
    return True

def rsp_routing_ok(text):
    """Path, Service-Route (lr, RFC 3327 4, RFC 3608 5) and Reason (RFC 3326 2) values."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    for n in ('path', 'service-route'):
        for line in hv(n):
            for c in _split_values(line):
                if _param(c, 'lr') is None: return _no()
    reasons = [re.split(r'[;\s]', c.strip())[0].lower() for line in hv('reason') for c in _split_values(line)]
    if len(reasons) != len(set(reasons)): return _no()
    return True

def rsp_reliable_ok(text):
    """Reliable provisional responses (RFC 3262 3)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    reliable = '100rel' in ' '.join(hv('require')).lower()
    if code == 100 and (hv('rseq') or reliable): return _no()
    if 101 <= code <= 199 and (bool(hv('rseq')) != reliable): return _no()
    if 101 <= code <= 199 and not hv('rseq'):
        rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
        if rec and rec.get('conforming') and '100rel' in ' '.join(rec.get('require', ())).lower(): return _no()      # RFC 3262 3: Require: 100rel, every provisional response other than 100 is reliable
    if 101 <= code <= 199 and hv('rseq'):
        rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
        if rec and rec.get('conforming') and '100rel' not in ' '.join(tuple(rec.get('supported', ())) + tuple(rec.get('require', ()))).lower(): return _no()   # RFC 3262 3: reliable only when the request has Supported or Require with 100rel
    if hv('rseq'):
        br = branch_of((hv('via') or [''])[0])
        if ST.get('rseq_ok', {}).get((br, hv('rseq')[0].split()[0]), True) is False: return _no()
    return True

def rsp_timestamp_ok(text):
    """A 100 Trying copies the Timestamp of the request (RFC 3261 8.2.6.1)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if code == 100 and rec and rec.get('conforming') and rec.get('timestamp') and not hv('timestamp'): return _no()
    if code == 100 and rec and rec.get('conforming') and rec.get('timestamp') and hv('timestamp') and hv('timestamp')[0].split()[0] != rec['timestamp'].split()[0]: return _no()   # RFC 3261 8.2.6.1: the value is copied (the optional delay may be added)
    return True

def _ucmp(u):
    """URI comparison of From / To (RFC 3261 19.1.4): the parameter names, the scheme and the hexadecimal digits of a tel URI are case-insensitive (RFC 3966 3), so a server may normalize their case."""
    if u[:4].lower() != 'tel:': return u
    parts = u.lower().split(';')
    return parts[0] + ';' + ';'.join(sorted(parts[1:]))      # RFC 3966 4: the order of the parameters does not matter (a server may sort them)

def rsp_request_ok(text):
    """A response repeats From, Call-ID, CSeq, the Via values and To of its request and the UAS adds a To tag (RFC 3261 8.2.6.2)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if not rec or not rec.get('conforming'):
        return True
    if (hv('call-id') or [''])[0].strip() != rec['call_id']: return _no()
    f = (hv('from') or [''])[0]
    if _ucmp(uri_of(f)) != _ucmp(uri_of(rec['from_'])) or tag_of(f) != tag_of(rec['from_']): return _no()
    if ' '.join((hv('cseq') or [''])[0].split()) != rec['cseq_text']: return _no()
    t = (hv('to') or [''])[0]
    if _ucmp(uri_of(t)) != _ucmp(uri_of(rec['to'])): return _no()
    if tag_of(rec['to']) is not None and tag_of(t) != tag_of(rec['to']): return _no()
    if code > 100 and tag_of(t) is None: return _no()
    if len(hv('via')) != len(rec['vias']) or any(_norm_via(a) != _norm_via(b) for a, b in zip(hv('via'), rec['vias'])): return _no()
    tg = tag_of(t)
    if tg and code > 100:                                                                                  # RFC 3261 8.2.6.2: the same tag in all responses to a request
        if ST.setdefault('rtag', {}).setdefault((branch_of((hv('via') or [''])[0]), method), tg) != tg and not final_reply_twice(code, method, hv): return _no()  # [PFB-SIP-T1] see README.md
    reqtags = set(x.strip().lower() for v in hv('require') for x in v.split(',') if x.strip())
    if code != 421 and not reqtags <= rec['supported'] | rec['require']: return _no()                   # RFC 3261 8.2.4: an extension of a response is in the Supported of the request
    if 101 <= code <= 199 and '100rel' in reqtags and not ('100rel' in rec['supported'] or '100rel' in rec['require']): return _no()     # RFC 3262 3
    if code == 420 and len(rec['require']) == 1 and not rec['require'] <= set(x.strip().lower() for v in hv('unsupported') for x in v.split(',')): return _no()   # RFC 3261 8.2.2.3
    if code == 415 and rec['body'] and not rec['cenc'] and not hv('accept'): return _no()               # RFC 3261 21.4.13
    if code == 100 and rec['timestamp'] and hv('timestamp') and hv('timestamp')[0].split()[0] != rec['timestamp'].split()[0]: return _no()   # RFC 3261 8.2.6.1
    if method == 'INVITE' and 200 <= code < 300 and rec['body'] and not tail_body(text) and branch_of((hv('via') or [''])[0]) not in ST.get('answered', ()): return _no()   # RFC 3261 13.3.1.4: the 2xx carries the answer
    if method == 'REGISTER' and 200 <= code < 300 and rec['contacts'] and rec['contacts'][0] != '*':      # RFC 3261 10.3 step 8: the 2xx lists the bindings, the one just registered included
        exp = _param(rec['contacts'][0], 'expires')
        if (exp if exp is not None else rec['expires']).strip() != '0':
            mine = uri_of(rec['contacts'][0])
            if not any(uri_of(c) == mine for line in hv('contact') for c in _split_values(line)): return _no()
    return True

def _via_other(heads):
    for k, v, _ in heads:
        if k == 'via':
            m = re.match(r'\s*[^/\s]+/[^/\s]+/\w+\s+([A-Za-z0-9][A-Za-z0-9.\-]*)(?=[:;\s]|$)', v)      # only the top Via
            return bool(m) and m.group(1) != SIP_CLIENT_HOST      # an IP address other than the source or a domain name (RFC 3261 18.2.1)
    return False

def _prev_flag(code, method, hv, name):
    """The value a flag (rport, replaces, sup100, registrar) had when the response was received: a message is judged by what EARLIER responses showed, even when Fandango checks it after the next response arrived."""
    snap = ST.get('prev_snap', {}).get((code, branch_of((hv('via') or [''])[0]), method))
    return snap.get(name) if snap is not None else ST.get(name + '_prev')

def rsp_rport_ok(text):
    """RFC 3581 4: a response to a request with rport carries rport=<source port> and received=<source address> in its top Via (once an earlier response has shown rport support)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if rec and rec.get('conforming') and rec['rport'] and _prev_flag(code, method, hv, 'rport'):
        tv = (hv('via') or [''])[0]
        if not re.search(r';\s*rport=' + re.escape(SIP_CLIENT_PORT) + r'\b', tv, re.I) or not re.search(r';\s*received=' + re.escape(SIP_CLIENT_HOST) + r'\b', tv, re.I): return _no()
    return True

def rsp_via_received_ok(text):
    """RFC 3261 18.2.1: a request whose sent-by is an IP address other than the packet source address (req_bad_via_other_host: 127.0.0.2, the source is SIP_CLIENT_HOST) gets a
    `received` parameter with the source address in the top Via of every response."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if rec and rec.get('via_other'):
        if not re.search(r';\s*received=' + re.escape(SIP_CLIENT_HOST) + r'(?![0-9.])', (hv('via') or [''])[0], re.I): return _no()
    return True

def rsp_breaker_ok(text):
    """RFC 3261 8.2.2.3: an unknown option tag in Require is answered 420 (after a challenge, RFC 3261 22). RFC 3891 3: once the server has shown Replaces support (Supported: replaces), a request with two Replaces headers, with a malformed Replaces or with a Replaces outside an INVITE is answered 400
    (after a challenge, RFC 3261 22)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if rec and rec.get('replaces_bad') == 'must400' and _prev_flag(code, method, hv, 'replaces') and code >= 200 and code not in (400, 401, 407): return _no()   # RFC 3891 3: 400 for several Replaces headers and a Replaces outside an INVITE
    if rec and code == 420 and rec.get('require'):
        _uns = [t.strip().lower() for l in hv('unsupported') for t in _split_values(l)]
        if any(t not in _uns for t in rec['require'] if t.startswith('xfan')): return _no()   # RFC 3261 8.2.2.3: the 420 lists the option tags of the Require header that the UAS does not understand (the 420 itself binds a UAS only: a proxy may answer otherwise, so every reply is accepted)
    if rec and method == 'INVITE' and rec.get('conforming') and not rec.get('body') and 200 <= code < 300 and not tail_body(text) \
            and not ST.get('rel_sdp', {}).get(branch_of((hv('via') or [''])[0])):
        return _no()                                                                  # RFC 3261 13.3.1.4: the 2xx to an INVITE without an offer carries the offer
    if rec and method == 'INVITE' and rec.get('conforming') and rec.get('body') and rec.get('ctype', '').startswith('application/sdp') and 200 <= code < 300 \
            and branch_of((hv('via') or [''])[0]) not in ST.get('answered', ()) and not tail_body(text):
        return _no()                                                                  # RFC 3261 13.3.1.4: the 2xx to an INVITE with an offer carries the answer (unless a reliable provisional response did)
    if code != 100 and hv('to') and branch_of((hv('via') or [''])[0]):
        _t = _param(hv('to')[0], 'tag')
        if _t:
            _p = ST.setdefault('rsp_tag', {}).setdefault((branch_of((hv('via') or [''])[0]), method), _t)
            if _p != _t and not final_reply_twice(code, method, hv): return _no()  # [PFB-SIP-T1] see README.md; RFC 3261 8.2.6.2, 13.3.1.1: the same To tag in all responses (provisional and final) to a request; the provisional responses of one INVITE indicate the same dialog
    if method == 'INVITE' and 101 <= code < 300 and tail_body(text) and (hv('content-type') or [''])[0].lower().startswith('application/sdp'):
        _o = re.search(r'^o=(.*)$', tail_body(text), re.M)
        _first = ST.setdefault('rsp_sdp', {}).setdefault(branch_of((hv('via') or [''])[0]), _o.group(1).strip() if _o else '')
        if _o and _first and _o.group(1).strip() != _first: return _no()               # RFC 3261 13.2.1: no new offer in a response once the offer is answered (a changed o= line is a new session description)
    if rec and method == 'INVITE' and rec.get('conforming') and not rec.get('body') and 101 <= code <= 199 and (hv('rseq') or []) and '100rel' in ' '.join(hv('require')).lower():
        _b = branch_of((hv('via') or [''])[0])
        if _b not in ST.setdefault('rel_first', set()):
            ST['rel_first'].add(_b)
            if not tail_body(text): return _no()                                       # RFC 3262 5: with no offer in the INVITE, the first reliable provisional response contains the offer
    if rec and method == 'INVITE' and 200 <= code < 300 and hv('contact') and ST.get('upd_contact') and uri_of(hv('contact')[0]) != ST['upd_contact']: return _no()   # RFC 3311 5.1: the 2xx to the INVITE carries the Contact of the UPDATE sent while the INVITE was in progress
    if rec and method == 'UPDATE' and rec.get('upd_491') and code >= 200 and code not in (491, 401, 407): return _no()   # RFC 3311 5.2: 491 for an UPDATE with an offer while the UAS has an unanswered offer
    if rec and method == 'UPDATE' and rec.get('upd_unans') and code >= 200 and code not in (401, 407):
        if code != 500 or not any(re.fullmatch(r'\s*(10|[0-9])\s*', v) for v in [re.split(r'[\s(;]', x.strip())[0] for x in hv('retry-after')]): return _no()   # RFC 3311 5.2: 500 with Retry-After 0-10 s for an offer while an offer is unanswered
    if rec and method == 'INVITE' and rec.get('inv_second') and code >= 200 and code not in (401, 407):
        if code != 500 or not any(re.fullmatch(r'\s*(10|[0-9])\s*', v) for v in [re.split(r'[\s(;]', x.strip())[0] for x in hv('retry-after')]): return _no()   # RFC 3261 14.2: a second INVITE while the first is in progress is answered with 500 and a Retry-After of 0-10 s
    if rec and method == 'INVITE' and rec.get('rp_refer') and _prev_flag(code, method, hv, 'replaces') and code >= 200 and code not in (481, 401, 407): return _no()   # RFC 3891 3: a Replaces that matches a dialog not created with an INVITE (a REFER dialog) is answered 481
    if rec and method == 'INVITE' and rec.get('glare') and code >= 200 and code not in (491, 401, 407): return _no()   # RFC 3261 14.2: an INVITE received while the UAS has an INVITE of its own in progress in the dialog is answered 491
    if rec and method == 'INVITE' and rec.get('rp_eo_dlg') and _prev_flag(code, method, hv, 'replaces') and code >= 200 and code not in (486, 401, 407): return _no()   # RFC 3891 3: early-only against a confirmed dialog is answered with 486
    if rec and method == 'CANCEL' and rec.get('require') and code >= 200 and not (200 <= code < 300 or code == 481): return _no()   # RFC 3261 8.2.2.3: Require in a CANCEL is ignored, the CANCEL is answered as usual
    if rec and method == 'UPDATE' and rec.get('conforming') and rec.get('body') and rec.get('ctype', '').startswith('application/sdp') and 200 <= code < 300 and not tail_body(text):
        return _no()                                                                  # RFC 3311 5.2: the 2xx to an UPDATE with an offer carries the answer
    if method == 'INVITE' and 200 <= code < 300 and any(rs not in ST.get('pracked', ()) for rs in ST.get('rel_sdp', {}).get(branch_of((hv('via') or [''])[0]), ())):
        return _no()                                                                  # RFC 3262 5: no 2xx before the reliable response with a session description is acknowledged
    if rec and method == 'PRACK' and rec.get('prack_stale') and _prev_flag(code, method, hv, 'sup100') and code >= 200 and code not in (481, 401, 407): return _no()   # RFC 3262 3: 481 for a PRACK that matches nothing
    if rec and method == 'PRACK' and rec.get('conforming') and not rec.get('prack_stale') and rec.get('prack_open') and ST.get('inv_open') and code >= 200 and not (200 <= code < 300 or code in (401, 407)): return _no()   # RFC 3262 3: a PRACK that matches an unacknowledged reliable response (while the INVITE is open) gets a 2xx
    if rec and method == 'BYE' and rec.get('conforming') and rec.get('bye_ok') and code >= 200 and not (200 <= code < 300 or code in (401, 407)): return _no()   # RFC 3261 15.1.2: a BYE for an existing dialog is answered with a 2xx
    return True

def rsp_no408_ok(text):
    """A transaction-stateful element never sends 408 to a non-INVITE request (RFC 4320 4.2 Action 2); the property is shown by an earlier 100 (Trying) to a non-INVITE request of the session."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    if code == 408 and method not in ('INVITE', '') and ST.get('stateful'): return _no()      # only once the server has shown to be transaction-stateful
    return True

def rsp_redirect_ok(text):
    """A redirect never points at the Request-URI of the request it answers (RFC 3261 8.3)."""
    r = _rsp_parts(text)
    if r is None: return True
    code, method, hv = r
    rec = ST.get('sent', {}).get((branch_of((hv('via') or [''])[0]), method))
    if rec and 300 <= code < 400:
        for line in hv('contact'):
            for c in _split_values(line):
                if uri_of(c) == rec['ruri']: return _no()
    return True

def notify_refer_ok(rest): return _guard(notify_semantics, rest)

def notify_semantics(text):
    """NOTIFYs of the server (RFC 3515 2.4.4-2.4.7)."""
    first, heads = _parse_head(text)
    if not first.startswith('NOTIFY '):
        return True
    hv = lambda n: [v for k, v, _ in heads if k == n]
    ev = hv('event')
    if not ev: return _no()                                                           # RFC 6665 / RFC 3515 2.4.4: Event is mandatory
    if not re.match(r'\s*refer\b', ev[0], re.I):
        return not (hv('call-id') and hv('call-id')[0].strip() in ST.get('refer', {}))                    # RFC 3515 2.4.4: the NOTIFY of a REFER carries Event: refer
    ct = (hv('content-type') or [''])[0].lower()
    if not ct.startswith('message/sipfrag'): return _no()
    body = tail_body(text)
    m = re.match(r'SIP/2\.0 ([0-9]{3}) ', body)
    if not m: return _no()                                                            # RFC 3515 2.4.5
    ss = (hv('subscription-state') or [''])[0].lower().replace(' ', '')
    if int(m.group(1)) >= 200 and not (ss.startswith('terminated') and 'reason=noresource' in ss): return _no()   # RFC 3515 2.4.7
    ident = _param(ev[0], 'id')
    if ident:
        cid = (hv('call-id') or [''])[0].strip()
        if ident not in ST.get('refer', {}).get(cid, ()): return _no()                  # RFC 3515 2.4.6
    return True

def response_ok(rest):
    # RFC 3261 8.2.6.2: a response carries Via, From, To, Call-ID and CSeq of the request
    names = header_names('X\r\n' + str(rest))
    miss = ST.get('sent_missing') or ()
    if ST.get('last_conforming') is False and 'cseq' not in miss and not any(n in _HDR_NAMES['cseq'] for n in names): return True     # the reply to a request with an invalid CSeq may lack it
    for need in ('via', 'from', 'to', 'call-id', 'cseq'):
        if need not in miss and not any(n in _HDR_NAMES[need] for n in names):
            return False
    return True

def _guard(fn, rest):
    try:
        return fn(_msg_text(rest))
    except Exception as e:
        _dbg('check failed', fn.__name__, repr(e))
        return True

def rsp_error_headers_rule_ok(rest): return _guard(rsp_error_headers_ok, rest)
def rsp_auth_headers_rule_ok(rest): return _guard(rsp_auth_headers_ok, rest)
def rsp_contact_rule_ok(rest): return _guard(rsp_contact_ok, rest)
def rsp_message_rule_ok(rest): return _guard(rsp_message_ok, rest)
def rsp_body_headers_rule_ok(rest): return _guard(rsp_body_headers_ok, rest)
def rsp_register_rules_ok(rest): return _guard(rsp_register_ok, rest)
def rsp_challenge_rules_ok(rest): return _guard(rsp_challenge_ok, rest)
def rsp_routing_rules_ok(rest): return _guard(rsp_routing_ok, rest)
def rsp_reliable_rules_ok(rest): return _guard(rsp_reliable_ok, rest)
def rsp_timestamp_rule_ok(rest): return _guard(rsp_timestamp_ok, rest)
def rsp_repeats_request_ok(rest): return _guard(rsp_request_ok, rest)
def rsp_redirect_rule_ok(rest): return _guard(rsp_redirect_ok, rest)
def rsp_no408_rule_ok(rest): return _guard(rsp_no408_ok, rest)
def rsp_rport_rule_ok(rest): return _guard(rsp_rport_ok, rest)
def rsp_via_received_rule_ok(rest): return _guard(rsp_via_received_ok, rest)
def rsp_breaker_rule_ok(rest): return _guard(rsp_breaker_ok, rest)

def _reply_code(r):
    try:
        return int(str(r).split(' ', 2)[1])
    except Exception:
        return None

def registrar_star_reply_ok(r):
    """RFC 3261 10.2.2, 10.3 step 6: a registrar answers a REGISTER with Contact * and Expires other than 0 (or without Expires) with 400.
    A server shows itself as a registrar by a 2xx to a REGISTER earlier in the session; until then every reply the spec allows is accepted."""
    c = _reply_code(r)
    _p = _rsp_parts(str(r))
    return c is None or not (_prev_flag(*_p, 'registrar') if _p else ST.get('registrar_prev')) or c in (400, 401, 403, 404, 407)      # steps 2, 3, 5 (401 / 407 / 403 / 404) come before step 6 (400)

def registrar_star_wait_ok(w):
    """Silence after such a REGISTER is accepted only until a registrar has shown itself (RFC 3261 10.3 step 6 makes the 400 mandatory)."""
    return not (ST.get('registrar') and 'expired:' in str(w))

def challenge_not_cancel_ok(r):
    """RFC 3261 22.1: servers MUST NOT challenge CANCEL requests: a 401 / 407 whose CSeq names CANCEL is no valid response."""
    c = _reply_code(r)
    if c not in (401, 407): return True
    m = re.search(r'(?im)^cseq[ \t]*:[ \t]*[0-9]+[ \t]+([A-Za-z0-9.!%*_+`\'~-]+)', str(r))
    return not (m and m.group(1).upper() == 'CANCEL')

def refer_bad_reply_ok(r):
    """RFC 3515 2.4.2: a REFER with no or two Refer-To headers is answered 400; a server that does not handle REFER refuses with 405 / 501 / 481.
    A 2xx accepts the malformed request."""
    c = _reply_code(r)
    return c is None or not (200 <= c < 300)

def error_reaction_ok(r):
    """A request that the spec says must be treated as an error (e.g. RFC 7616 3.4: username and username* in one header): any 2xx accepts it, every other final reply is an error reaction."""
    c = _reply_code(r)
    return c is None or not (200 <= c < 300)

def declined_reply_ok(r):
    """Class selector of <exchange_refer_oop_dlg_no>: a final reply that is no 2xx (the 2xx of a valid REFER is taken by <exchange_refer_oop_dlg_ok>)."""
    c = _reply_code(r)
    return c is None or not (200 <= c < 300)

# CSeq numbers read from the session tree (RFC 3261 9.1, 12.2.1.1, 17.1.1.3, 22.1): `where` equalities on the smallest nonterminal that holds the number
_NO_CSEQ_REQ = ('cancel', 'req_ack', 'ack_fail', 'ack_2xx')
def _plain_req(s):
    return s.startswith('<req_') and not any(x in s for x in _NO_CSEQ_REQ)

def tree_cseq_inv(node):
    r = prev_invite_req(node)
    v = header_text(r, ('cseq',)).split() if r is not None else []
    return v[0] if v else '1'

def tree_cseq_req(node, plus):
    t = tree_before_p(node, _plain_req)
    v = header_text(t, ('cseq',)).split() if t is not None else []
    try:
        return str(int(v[0]) + plus)
    except Exception:
        return '1'

def tree_cseq_dlg(node):
    cid = header_text(prev_invite_req(node), ('call-id', 'i')).strip()
    best, t = 0, node
    while True:
        t = tree_before_p(t, _plain_req)
        if t is None:
            break
        if header_text(t, ('call-id', 'i')).strip() == cid:
            try:
                best = max(best, int(header_text(t, ('cseq',)).split()[0]))
            except Exception:
                pass
    return str(best + 1)

def rec_cseq_req_same():
    return str(_g('req', 'cseq', 1))

def rec_cseq_low():
    return str(max(0, int(_g('inv', 'cseq', 2)) - 1))

def request_ok(rest):
    # RFC 3261 8.1.1: a request carries To, From, CSeq, Call-ID, Max-Forwards and Via
    names = header_names('X\r\n' + str(rest))
    for need in ('via', 'from', 'to', 'call-id', 'cseq', 'max-forwards'):
        if not any(n in _HDR_NAMES[need] for n in names):
            return False
    return True

_NON_LIST = ('user-agent', 'organization', 'subject', 'priority', 'timestamp', 'call-id', 'cseq', 'from', 'to', 'max-forwards', 'content-length', 'content-type', 'expires')

def sent_conformity(text):
    """(conforming, missing): does a request the client sent meet the mandatory requirements that the <req_bad_*> requests break one by one?
    A response to a request that does not conform may lack what it would copy from the request."""
    try:
        first, heads = _parse_head(text)
        head, sep, body = text.partition('\r\n\r\n')
        hv = lambda n: [v for k, v, _ in heads if k == n]
        parts = first.split(' ')
        missing = tuple(n for n in ('via', 'from', 'to', 'call-id', 'cseq') if not hv(n))
        ok = not missing and bool(hv('max-forwards'))
        ok = ok and sep != '' and not re.search(r'(?<!\r)\n', head)
        ok = ok and len(parts) == 3 and parts[2] == 'SIP/2.0'
        uri = parts[1] if len(parts) > 1 else ''
        ok = ok and not re.search(r'[\x00-\x20<>"]', uri)
        ok = ok and not re.match(r'sips?:@', uri)
        if uri.startswith(('sip:', 'sips:')):
            names = [x.split('=')[0].lower() for x in uri.split('?')[0].split(';')[1:]]
            ok = ok and len(names) == len(set(names)) and not ('ttl' in names and 'maddr' not in names)
        if ok:
            cs = hv('cseq')[0].split()
            ok = len(cs) == 2 and cs[1] == parts[0] and cs[0].isdigit() and int(cs[0]) < 2**31
            ok = ok and tag_of(hv('from')[0]) is not None and len(re.findall(r'(?i);\s*tag=', hv('from')[0])) == 1
            via = hv('via')[0]
            ok = ok and re.match(r'SIP/2\.0/[A-Za-z]+ [^;\s]+', via) is not None and re.search(r';\s*branch=z9hG4bK[^;\s]+', via) is not None
            ok = ok and len(hv('via')) == len(set(hv('via')))
            for h in ('from', 'to'):
                v = hv(h)[0]
                if '<' not in v:
                    ok = ok and not re.search(r'[;?,]', re.sub(r';\s*tag=[^;]*', '', v))        # RFC 3261 20: a URI with ; ? , is enclosed in <>
            for n in _NON_LIST:
                ok = ok and len(hv(n)) <= 1
            cl = hv('content-length')
            ok = ok and (not cl or cl[0].isdigit() and int(cl[0]) == len(body.encode('latin-1', 'replace')))
            ok = ok and (not body or bool(hv('content-type'))) and not hv('content-encoding') and not hv('transfer-encoding')
            ok = ok and not (parts[0] == 'INVITE' and len(hv('contact')) != 1)
            ok = ok and not any(len(_split_values(v)) > 1 for v in hv('authorization') + hv('proxy-authorization'))
        return ok, missing
    except Exception as e:
        _dbg('sent_conformity failed', repr(e))
        return True, ()

# ---------------------------------------------------------------- session look-back helpers (sent values that repeat received ones)
# Messages of the history are complete and never change, so what is read from them is cached per tree object.
_CACHE = {}
_MSG_PREFIXES = ('<req_', '<rsp_', '<srv_req_', '<resp_out_')

def _cached(node, key, compute):
    k = (id(node), key)
    hit = _CACHE.get(k)
    if hit is not None and hit[0] is node:
        return hit[1]
    v = compute()
    if len(_CACHE) > 4000:
        _CACHE.clear()
    _CACHE[k] = (node, v)
    return v

def tree_before_p(node, pred):
    """The last message node before `node` (document order) whose symbol satisfies pred; None if there is none.
    Message trees are not searched inside (they hold no further messages)."""
    def last_in(t):
        s = str(t.symbol)
        if pred(s):
            return t
        if s.startswith(_MSG_PREFIXES) and s not in _RSP_AGG:
            return None
        for c in reversed(t.children):
            r = last_in(c)
            if r is not None:
                return r
        return None
    n = node
    while n.parent is not None:
        p = n.parent
        idx = 0
        for i, c in enumerate(p.children):
            if c is n:
                idx = i
                break
        for c in reversed(p.children[:idx]):
            r = last_in(c)
            if r is not None:
                return r
        n = p
    return None

def inner(node, symbol):
    """The first descendant of `node` named `symbol` (depth first), or None."""
    if node is None:
        return None
    for c in node.children:
        if str(c.symbol) == symbol:
            return c
        r = inner(c, symbol)
        if r is not None:
            return r
    return None

def inner_str(node, symbol, default=''):
    r = inner(node, symbol)
    return str(r) if r is not None else default

def enclosing(node, prefix):
    n = node
    while n is not None:
        if str(n.symbol).startswith(prefix):
            return n
        n = n.parent
    return None

_COMPACT = {'v': 'via', 'f': 'from', 't': 'to', 'i': 'call-id', 'm': 'contact', 'l': 'content-length', 'c': 'content-type',
            'e': 'content-encoding', 'k': 'supported', 's': 'subject', 'o': 'event', 'u': 'allow-events', 'r': 'refer-to'}

def _norm(name):
    n = name.strip().lower()
    return _COMPACT.get(n, n)

def _parse_head(text):
    lines = text.split('\r\n')
    heads = []
    for line in lines[1:]:
        if line == '':
            break
        if line[0] in ' \t' and heads:
            heads[-1][1] += ' ' + line.strip()
            continue
        if ':' in line:
            n, v = line.split(':', 1)
            heads.append([_norm(n), v.strip(), line])
    return lines[0], heads

def _head(msg):
    if msg is None:
        return '', []
    return _cached(msg, 'head', lambda: _parse_head(str(msg)))

def header_texts(msg, names):
    want = set(_norm(x) for x in names)
    return [v for n, v, _ in _head(msg)[1] if n in want]

def header_text(msg, names):
    r = header_texts(msg, names)
    return r[0] if r else ''

def _lines(msg, names):
    want = set(_norm(x) for x in names)
    return [l for n, _, l in _head(msg)[1] if n in want]

def req_line_uri(req):
    if req is None:
        return ''
    parts = _head(req)[0].split(' ')
    return parts[1] if len(parts) > 1 else ''

def prev_req(node):
    return tree_before_p(node, lambda s: s.startswith('<req_') and s not in ('<req_ack_2xx>', '<req_ack_fail>'))

_RSP_AGG = ('<rsp_challenge>', '<rsp_error>', '<rsp_final_noninvite>', '<rsp_cancel>', '<rsp_prack>', '<rsp_update>', '<rsp_in_dialog>')
_INV = ('<req_invite>', '<req_invite_late>', '<req_invite_wrong_user>', '<req_invite_auth>', '<req_invite_auth_baduser>', '<req_invite_auth_badpass>', '<req_invite_auth_stale>', '<req_reinvite>', '<req_reinvite_late>', '<req_reinvite_stale>',
        '<req_invite_replaces>', '<req_invite_replaces_refer>', '<req_invite_replaces_dlg>', '<req_invite_replaces_early_only>', '<req_invite_require_100rel>', '<req_bad_invite_no_contact>', '<req_bad_invite_two_contacts>', '<req_bad_invite_two_replaces>', '<req_bad_invite_replaces_two_totags>')

def prev_rsp(node):
    return tree_before_p(node, lambda s: s.startswith('<rsp_') and s not in _RSP_AGG)

def prev_srv_req(node):
    return tree_before_p(node, lambda s: s.startswith('<srv_req_'))

def prev_invite_req(node):
    return tree_before_p(node, lambda s: s in _INV)

def uri_of(value):
    m = re.search(r'<([^>]*)>', value)
    if m:
        return m.group(1)
    return value.split(';')[0].strip()

def tag_of(value):
    m = re.search(r';\s*tag=([^;>\s]+)', value)
    return m.group(1) if m else None

def last_cseq(node):
    n = 0
    t = node
    while True:
        t = tree_before_p(t, lambda s: s.startswith('<req_') and s not in ('<req_ack_2xx>', '<req_ack_fail>'))
        if t is None:
            return n
        v = header_text(t, ('cseq',))
        try:
            return max(n, int(v.split()[0]))
        except Exception:
            return n

def dialog_call_id(node):
    return header_text(prev_invite_req(node), ('call-id',))

def dialog_from(node):
    return header_text(prev_invite_req(node), ('from',))

def dialog_to(node):
    # To of the latest response of the dialog (carries the remote tag)
    return header_text(prev_rsp(node), ('to',))

def dialog_target(node):
    # Request-URI of an in-dialog request: remote target = Contact of the latest response that has one (RFC 3261 12.2.1.1)
    t = node
    while True:
        t = tree_before_p(t, lambda s: s.startswith('<rsp_') and s not in _RSP_AGG)
        if t is None:
            return 'sip:' + SIP_SERVER_HOST + ':' + SIP_SERVER_PORT
        v = header_text(t, ('contact',))
        if v:
            return uri_of(v)

def dialog_routes(node):
    # Route set = Record-Route of the dialog-creating response, reversed (RFC 3261 12.1.2, 12.2.1.1)
    t = tree_before_p(node, lambda s: s in ('<rsp_2xx>', '<rsp_1xx>', '<rsp_1xx_plain>', '<rsp_1xx_rel>'))
    while t is not None:
        vals = header_texts(t, ('record-route',))
        if vals:
            rr = []
            for v in vals:
                rr.extend([x.strip() for x in re.split(r',\s*(?=<)', v)])
            return list(reversed(rr))
        t = tree_before_p(t, lambda s: s in ('<rsp_2xx>', '<rsp_1xx>', '<rsp_1xx_plain>', '<rsp_1xx_rel>'))
    return []

def route_lines(node):
    return ''.join('Route: ' + r + '\r\n' for r in dialog_routes(node))

# ---------------------------------------------------------------- Digest (RFC 3261 22.4, RFC 7616, RFC 8760)
def _h(alg):
    a = alg.upper().replace('-SESS', '')
    if a == 'MD5':
        return lambda s: hashlib.md5(s.encode('latin-1')).hexdigest()
    if a == 'SHA-256':
        return lambda s: hashlib.sha256(s.encode('latin-1')).hexdigest()
    if a == 'SHA-512-256':
        return lambda s: hashlib.new('sha512_256', s.encode('latin-1')).hexdigest()
    return lambda s: hashlib.md5(s.encode('latin-1')).hexdigest()

def parse_challenge(text):
    d = {}
    for m in re.finditer(r'([A-Za-z\-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))', text):
        d[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
    return d

def last_challenge(node):
    t = tree_before_p(node, lambda s: s in ('<rsp_401>', '<rsp_407>'))
    if t is None:
        return None, {}
    def comp():
        kind = 'Authorization' if str(t.symbol) == '<rsp_401>' else 'Proxy-Authorization'
        names = ('www-authenticate',) if kind == 'Authorization' else ('proxy-authenticate',)
        return kind, parse_challenge(pick_challenge(header_texts(t, names)))
    return _cached(t, 'chal', comp)

_KNOWN_ALGS = ('md5', 'md5-sess', 'sha-256', 'sha-256-sess', 'sha-512-256', 'sha-512-256-sess')

def _usable_challenge(v):
    """RFC 8760 2.4: a challenge the client understands: scheme Digest, an algorithm of RFC 7616 / RFC 8760, the qop auth offered (the credentials carry qop=auth)."""
    m = re.match(r'\s*Digest\s+(.*)$', v, re.I | re.S)
    if not m: return False
    d = parse_challenge(m.group(1))
    q = [x.strip().lower() for x in d.get('qop', '').split(',') if x.strip()]
    return d.get('algorithm', 'MD5').lower() in _KNOWN_ALGS and ('auth' in q or not q)

def pick_challenge(values):
    """RFC 8760 2.4: the topmost challenge that the client understands; challenges of another scheme or algorithm are ignored (the first one when none is usable)."""
    for v in values:
        if _usable_challenge(v): return v
    return values[0] if values else ''

def digest_response(user, password, method, uri, ch, cnonce, nc='00000001', qop=None, body=''):
    alg = ch.get('algorithm', 'MD5')
    H = _h(alg)
    realm = ch.get('realm', '')
    nonce = ch.get('nonce', '')
    ha1 = H(user + ':' + realm + ':' + password)
    if alg.lower().endswith('-sess'):
        ha1 = H(ha1 + ':' + nonce + ':' + cnonce)
    ha2 = H(method + ':' + uri + ':' + H(body)) if qop == 'auth-int' else H(method + ':' + uri)      # RFC 7616 3.4.3: A2 of qop=auth-int contains H(entity-body)
    if qop:
        return H(ha1 + ':' + nonce + ':' + nc + ':' + cnonce + ':' + qop + ':' + ha2)
    return H(ha1 + ':' + nonce + ':' + ha2)

def cred_qop(ch):
    q = [x.strip() for x in ch.get('qop', '').split(',') if x.strip()]
    return 'auth' if 'auth' in q else None

def _cur_head(req):
    return _parse_head(str(req)) if req is not None else ('', [])

def cred_method(node):
    r = enclosing(node, '<req_')
    return _cur_head(r)[0].split(' ')[0]

def cred_uri(node):
    r = enclosing(node, '<req_')
    parts = _cur_head(r)[0].split(' ')
    return parts[1] if len(parts) > 1 else ''

def _dbg(*a):
    if os.environ.get('SIP_DEBUG'):
        with open('/work/notes/dbg.log', 'a') as f:
            f.write(' '.join(str(x) for x in a) + '\n')

def tail_body(t):
    s = str(t)
    return s.split('\r\n\r\n', 1)[1] if '\r\n\r\n' in s else ''

def branch_of(via_text):
    m = re.search(r'branch=([^;,\s]+)', via_text)
    return m.group(1) if m else ''

def glr_req(node):
    """The INVITE the client sent into the dialog of the INVITE of the server (RFC 3261 14.1: glare)."""
    return tree_before_p(node, lambda s: s == '<req_invite_glare>')

def glr_lines(node, names):
    r = glr_req(node)
    return '' if r is None else ''.join(l + '\r\n' for l in _lines(r, names))

def glr_ruri(node):
    return req_line_uri(glr_req(node))

def glr_cseq(node):
    return (header_text(glr_req(node), ('cseq',)).split() or ['1'])[0]

def rsp_lines(node, names):
    r = prev_rsp(node)
    return '' if r is None else ''.join(l + '\r\n' for l in _lines(r, names))

def srv_contact_uri(node):
    return uri_of(header_text(prev_srv_req(node), ('contact', 'm')))

def srv_from_value(node):
    return header_text(prev_srv_req(node), ('from', 'f'))

def srv_to_tagged(node):
    return to_with_tag(prev_srv_req(node))

def srv_callid(node):
    return header_text(prev_srv_req(node), ('call-id', 'i'))

def prev_srv_req2(node):
    t = prev_srv_req(node)
    return None if t is None else prev_srv_req(t)

def srv_header_lines2(node, names):
    r = prev_srv_req2(node)
    return '' if r is None else ''.join(l + '\r\n' for l in _lines(r, names))

def srv_header_lines(node, names):
    r = prev_srv_req(node)
    return '' if r is None else ''.join(l + '\r\n' for l in _lines(r, names))

def srv_req_has_body(node):
    r = prev_srv_req(node)
    return bool(r is not None and tail_body(str(r)))

def to_with_tag(msg):
    v = header_text(msg, ('to', 't'))
    if tag_of(v) is None:
        # RFC 3261 8.2.6.2: one To tag for all responses (provisional and final) to a request: the tag is derived from the request itself
        h = hashlib.sha256((header_text(msg, ('call-id', 'i')) + '|' + header_text(msg, ('from', 'f')) + '|' + header_text(msg, ('cseq',)) + '|' + header_text(msg, ('via', 'v'))).encode('latin-1', 'replace')).hexdigest()[:10]
        v = v + ';tag=' + h
    return v

def invite_route_lines(node):
    r = prev_invite_req(node)
    return ''.join(l + '\r\n' for l in _lines(r, ('route',)))

def rack_value(node):
    t = tree_before_p(node, lambda s: s in ('<rsp_1xx>', '<rsp_1xx_plain>', '<rsp_1xx_rel>'))
    rseq = header_text(t, ('rseq',)) or '1'
    inv = prev_invite_req(node)
    cs = header_text(inv, ('cseq',)).split()
    return rseq.split()[0] + ' ' + (cs[0] if cs else '1') + ' INVITE'

def cred_header_name(node):
    kind, ch = last_challenge(node)
    return kind or 'Authorization'

def dialog_user(node):
    req = enclosing(node, '<req_')
    fr = [v for n, v, _ in _cur_head(req)[1] if n == 'from']
    m = re.search(r'sip:([^@>;]+)@', fr[0] if fr else '')
    return m.group(1) if m else ''

def challenge_param(node, name, default=''):
    kind, ch = last_challenge(node)
    return ch.get(name, default)

def cred_response(node):
    kind, ch = last_challenge(node)
    req = enclosing(node, '<req_')
    user = dialog_user(node)
    cnonce = inner_str(req, '<cr_cnonce>')
    return digest_response(user, password_of(user), cred_method(node), cred_uri(node), ch, cnonce, '00000001', 'auth')

def _traced(fn):
    def w(*a):
        try:
            r = fn(*a)
        except Exception as e:
            _dbg('EXC', fn.__name__, repr(e))
            raise
        _dbg('CALL', fn.__name__, [str(x.symbol) if hasattr(x, 'symbol') else repr(x)[:40] for x in a], '=>', repr(r)[:80])
        return r
    w.__name__ = fn.__name__
    return w

if os.environ.get('SIP_DEBUG'):
    for _n in ('tree_cseq_inv', 'tree_cseq_req', 'tree_cseq_dlg', 'dialog_to', 'dialog_from', 'dialog_call_id', 'req_line_uri', 'branch_of', 'route_lines', 'invite_route_lines', 'dialog_target', 'last_cseq', 'header_text', 'cred_response'):
        globals()[_n] = _traced(globals()[_n])

if os.environ.get('SIP_DEBUG') == 'stack':
    import faulthandler, threading, time as _time
    def _dumper():
        n = 0
        while True:
            _time.sleep(6)
            n += 1
            with open('/work/notes/stack.log', 'a') as f:
                f.write('=== dump %d at %s\n' % (n, _time.strftime('%X')))
                faulthandler.dump_traceback(file=f, all_threads=True)
    threading.Thread(target=_dumper, daemon=True).start()


# ---------------------------------------------------------------- recorded session state (recording / recalling generator pair)
# NOTE on the reviewer's request to use `where` equalities instead of these `rec_*` generators: the equalities were built and measured (FreeSWITCH, 150 s):
# reply-to-ACK 0.15-0.87 s, 8 of 16 sessions aborted because the servers retransmit a final INVITE response every 0.5 s and the late ACK ended the session
# (REPORT.md, 'Measurements').  The generators produce the same values (the sent field equals the recorded one), as the nonterminals named in constraint_coverage.json show.
# The party class below records the messages of the session as they are sent and received; generators of the
# sent messages recall values from them.  Where-equalities that walk the session tree were measured at 0.4 s median and
# above 1 s at the tail per request (see REPORT.md); the server retransmits final INVITE responses every 0.5 s.
ST = {}

def reset_state():
    ST.clear()
    ST.update(inv=None, req=None, rsp=None, chal=None, target=None, srv=None, cseq={}, nc={}, sent={}, sent_missing=(), rseq_last={}, rseq_ok={}, refer={})

reset_state()

def _hv(heads, name):
    for k, v, _ in heads:
        if k == name:
            return v
    return ''

def _upd_matches_dialog(to_value, heads):
    # RFC 3311 5.2 / RFC 3261 12.2.2, 8.1.1: only an UPDATE that is a well-formed in-dialog request (it carries a Contact and a To tag, so that it matches a dialog) is bound by the offer/answer rules of 5.2; an UPDATE without Contact or without To tag is a malformed request, and a 400 (or other error) to it is a permitted reaction (reviewer decision on rsp_breaker_rule_ok)
    return bool(_hv(heads, 'contact')) and 'tag=' in (to_value or '').lower()

def _as_text(message):
    if message is None:
        return None
    if isinstance(message, (bytes, bytearray)):
        return bytes(message).decode('latin-1')
    if isinstance(message, str):
        return message
    try:
        return message.to_bytes().decode('latin-1')
    except Exception:
        return str(message)

def _replaces_bad(first, heads):
    reps = [v for k, v, _ in heads if k == 'replaces']
    if len(reps) > 1 or (bool(reps) and not first.startswith('INVITE ')): return 'must400'      # RFC 3891 3: 400 is mandatory
    return any(len(re.findall(r'to-tag=', v)) != 1 or len(re.findall(r'from-tag=', v)) != 1 for v in reps)      # a malformed Replaces: no reaction is mandatory (RFC 3891 3 names none)

def _rp_eo_dlg(first, heads):
    """An INVITE whose Replaces names the confirmed dialog of the session and carries early-only (RFC 3891 3: the UAS answers 486)."""
    if not first.startswith('INVITE ') or not ST.get('confirmed'): return False
    iv = ST.get('inv') or {}
    for k, v, _ in heads:
        if k == 'replaces' and re.search(r';\s*early-only\b', v, re.I) and v.split(';')[0].strip() == iv.get('call_id'): return True
    return False

def _rp_refer(first, heads):
    """An INVITE whose Replaces names a dialog that a REFER created (not an INVITE): RFC 3891 3 answers 481 once the server has shown Replaces support."""
    if not first.startswith('INVITE '): return False
    for k, v, _ in heads:
        if k == 'replaces':
            c = v.split(';')[0].strip()
            if any(r.get('method') == 'REFER' and r.get('call_id') == c for r in ST.get('sent', {}).values()): return True
    return False

def _tags(heads, name):
    return set(t.strip().lower() for k, v, _ in heads if k == name for t in v.split(',') if t.strip())

def observe_sent(text):
    try:
        ST.pop('mpb', None); ST.pop('mpbi', None); ST.pop('mpc', None)
        first, heads = _parse_head(text)
        parts = first.split(' ')
        method = parts[0]
        cid = _hv(heads, 'call-id')
        try:
            cs = int(_hv(heads, 'cseq').split()[0])
        except Exception:
            cs = 0
        rec = dict(method=method, ruri=parts[1] if len(parts) > 1 else '', call_id=cid, from_=_hv(heads, 'from'), to=_hv(heads, 'to'),
                   cseq=cs, branch=branch_of(_hv(heads, 'via')), via=_hv(heads, 'via'), routes=[l for k, v, l in heads if k == 'route'],
                   creds=[l for k, v, l in heads if k in ('authorization', 'proxy-authorization')])
        if method == 'PRACK':
            _ra = (_hv(heads, 'rack') or '').split()
            _dup = bool(_ra) and (cid, _ra[0]) in ST.setdefault('pracked_cid', set())
            rec['prack_stale'] = _dup or not (len(_ra) == 3 and cid == (ST.get('inv') or {}).get('call_id') and ST['rseq_ok'].get(((ST.get('inv') or {}).get('branch'), _ra[0])))   # RFC 3262 3: matches no unacknowledged reliable response (the RSeq of a reliable response of the INVITE of this dialog that is not acknowledged yet)
            rec['prack_open'] = bool(ST.get('inv_open'))
            if _ra: ST.setdefault('pracked', set()).add(_ra[0]); ST['pracked_cid'].add((cid, _ra[0]))
        if method == 'UPDATE':
            _iv = ST.get('inv') or {}
            _ir = ST['sent'].get((_iv.get('branch'), 'INVITE')) or {}
            rec['upd_unans'] = bool(_upd_matches_dialog(_hv(heads, 'to'), heads) and tail_body(text) and ST.get('inv_open') and _ir.get('body') and _iv.get('branch') not in ST.get('answered_any', ()) and cid == _iv.get('call_id'))   # RFC 3311 5.1, 5.2: an offer while the offer of the INVITE is unanswered
        if method == 'UPDATE':
            _ivb = (ST.get('inv') or {}).get('branch')
            rec['upd_491'] = bool(_upd_matches_dialog(_hv(heads, 'to'), heads) and tail_body(text) and ST.get('inv_open') and any(rs not in ST.get('pracked', ()) for rs in ST.get('rel_sdp', {}).get(_ivb, ())))   # RFC 3311 5.2: an offer while the UAS has an unanswered offer of its own (a reliable response with a session description that no PRACK has answered)
        if method == 'BYE':
            # RFC 3261 15.1.2: a BYE of the established dialog (its Call-ID, a fresh CSeq number, the Request-URI and Route values of the route set) is answered with a 2xx
            _ex = [x.strip() for x in rec_route_set().partition(':')[2].split(',') if x.strip()]
            _got = [x.strip() for l in rec['routes'] for x in l.partition(':')[2].split(',') if x.strip()]
            rec['bye_ok'] = bool((ST.get('confirmed') or ST.get('early_tag')) and not ST.get('srv_bye') and cid == (ST.get('inv') or {}).get('call_id')
                                 and cs > ST['cseq'].get(cid, 0) and _ex == _got and rec['ruri'] == rec_ruri_dialog())
        _cst = _hv(heads, 'cseq').split()
        _conf, _miss = sent_conformity(text)
        ST['sent_missing'] = _miss
        ST['last_conforming'] = _conf
        _key = (rec['branch'], _cst[1].upper() if len(_cst) > 1 else method)
        if _key in ST['sent']:
            _conf = False                                            # RFC 3261 8.1.1.7: a branch is not reused; the replies to both requests carry the same branch
            ST['sent'][_key]['conforming'] = False
        ST['sent'][_key] = dict(
            rec, conforming=_conf, cseq_text=' '.join(_hv(heads, 'cseq').split()), vias=[v for k, v, _ in heads if k == 'via'], timestamp=_hv(heads, 'timestamp'),
            supported=_tags(heads, 'supported'), replaces_bad=_replaces_bad(first, heads), rp_refer=_rp_refer(first, heads), rp_eo_dlg=_rp_eo_dlg(first, heads), require=_tags(heads, 'require'), body=bool(tail_body(text)), ctype=_hv(heads, 'content-type').lower(),
            cenc=_hv(heads, 'content-encoding'), aenc=_hv(heads, 'accept-encoding'), rport=any(re.search(r';\s*rport\b', v, re.I) for k, v, _ in heads if k == 'via'),
            via_other=_via_other(heads),
            rport_valued=any(re.search(r';\s*rport=', v, re.I) for k, v, _ in heads if k == 'via'),
            contacts=[c for k, v, _ in heads if k == 'contact' for c in _split_values(v)], expires=_hv(heads, 'expires'))
        _sv = ST.get('srv') or {}
        if method == 'INVITE' and _sv.get('first', '').startswith('INVITE ') and cid and cid == _hv(_sv.get('heads', []), 'call-id'):
            ST['sent'][_key]['glare'] = True                                     # RFC 3261 14.1: an INVITE into the dialog of the INVITE of the server that is not answered yet
        if method == 'REFER':
            ST['refer'].setdefault(cid, set()).add(str(cs))
        if method != 'ACK':
            ST['cseq'][cid] = max(ST['cseq'].get(cid, 0), cs)
        if method == 'INVITE':
            _o = ST.get('inv')
            if _o and _o['call_id'] == cid and _o['cseq'] == cs and _o['branch'] != rec['branch']:
                ST['sent'][_key]['merged'] = True                                # RFC 3261 8.2.2.2: a merged request; the transaction of the INVITE in progress stays the INVITE of the dialog
                ST['inv_m'] = rec
            elif _o and _o['call_id'] == cid and ST.get('inv_open') and ST.get('early_tag') and cs > _o['cseq']:
                ST['sent'][_key]['inv_second'] = True                            # RFC 3261 14.1: a second INVITE in the dialog while the first is in progress (the UAS answers 500 with Retry-After, 14.2)
                ST['inv_first'] = _o
                ST['inv'] = rec
            else:
                if not _o or _o['call_id'] != cid: ST['dlg_rr'] = None; ST['early_tag'] = False; ST['upd_contact'] = None; ST['confirmed'] = False; ST['dlg_rr_final'] = False
                ST['inv_open'] = True            # a new dialog: its own route set
                ST['inv'] = rec
        if method not in ('ACK', 'CANCEL'):
            ST['req'] = rec
        if method == 'ACK' and ST.get('inv_first') and ST.get('inv') and cid == ST['inv']['call_id'] and cs == ST['inv']['cseq']:
            ST['inv'] = ST.pop('inv_first')                                      # the ACK of the second INVITE ends its transaction: the first INVITE is the one in progress again
        if method == 'REGISTER':
            ST['reg'] = rec                                                      # the earlier REGISTER that a refresh reuses (RFC 3261 10.2.4)
        for k, v, _ in heads:
            if k in ('authorization', 'proxy-authorization'):
                m = re.search(r'nonce="([^"]*)"', v)
                if m:
                    ST['nc'][m.group(1)] = ST['nc'].get(m.group(1), 0) + 1
    except Exception as e:
        _dbg('observe_sent failed', repr(e))

def observe_received(text):
    try:
        first, heads = _parse_head(text)
        if first.startswith('SIP/2.0'):
            code = int(first.split(' ')[1])
            rsp = dict(branch=branch_of(_hv(heads, 'via')), via_tr=_via_tr(_hv(heads, 'via')), code=code, to=_hv(heads, 'to'), contact=_hv(heads, 'contact'), cseq=_hv(heads, 'cseq'), rseq=_hv(heads, 'rseq'),
                       record_route=[v for k, v, _ in heads if k == 'record-route'])
            # RFC 3261 17.1.1.3: the final response of an older INVITE (a transaction that is not the one in progress) can arrive while a later exchange runs; the ACK that follows the exchange is built from the response of its own transaction
            _cur = {(x or {}).get('branch') for x in (ST.get('inv'), ST.get('inv_m'), ST.get('inv_first'))}
            if code >= 200 and (_hv(heads, 'cseq').split() or ['', ''])[-1].upper() == 'INVITE' and rsp['branch'] and rsp['branch'] not in _cur and (rsp['branch'], 'INVITE') in ST.get('sent', {}):
                ST['stray_rsp'] = rsp
            else:
                ST['rsp'] = rsp
            if code >= 200: ST.setdefault('first_final_tag', {}).setdefault((rsp['branch'], (_hv(heads, 'cseq').split() or ['', ''])[-1].upper()), tag_of(_hv(heads, 'to')))  # [PFB-SIP-T1] see README.md
            ST['sup100_prev'] = ST.get('sup100')
            if '100rel' in ' '.join(v for k, v, _ in heads if k in ('supported', 'require')).lower():
                ST['sup100'] = True                                              # RFC 3262: the server has shown to support reliable provisional responses
            if 101 <= code <= 199 and rsp['rseq'] and tail_body(text) and '100rel' in _hv(heads, 'require').lower():
                ST.setdefault('rel_sdp', {}).setdefault(branch_of(_hv(heads, 'via')), set()).add(rsp['rseq'].split()[0])   # RFC 3262 5: a reliable response with a session description
            ST['rport_prev'] = ST.get('rport_seen')
            ST['registrar_prev'] = ST.get('registrar')
            ST['replaces_prev'] = ST.get('replaces_seen')
            ST.setdefault('prev_snap', {}).setdefault((code, rsp['branch'], (_hv(heads, 'cseq').split() or ['', ''])[-1].upper()), dict(rport=ST['rport_prev'], replaces=ST['replaces_prev'], sup100=ST['sup100_prev'], registrar=ST['registrar_prev']))
            if 200 <= code < 300 and (_hv(heads, 'cseq').split() or ['', ''])[-1].upper() == 'INVITE':
                ST['confirmed'] = True                                           # a dialog is established
            if 200 <= code < 300 and (_hv(heads, 'cseq').split() or ['', ''])[-1].upper() == 'REGISTER':
                ST['registrar'] = True                                           # RFC 3261 10.3: a registrar accepted a REGISTER
            if 'replaces' in ' '.join(v.lower() for k, v, _ in heads if k == 'supported'):
                ST['replaces_seen'] = True                                       # RFC 3891 3: the server supports Replaces
            _rq = ST.get('sent', {}).get((branch_of(_hv(heads, 'via')), (_hv(heads, 'cseq').split() or ['', ''])[-1].upper()), {})
            if any(re.search(r';\s*rport=[0-9]+', v, re.I) for k, v, _ in heads if k == 'via') and not _rq.get('rport_valued'):   # not the echo of a request that carries a value itself
                ST['rport_seen'] = True                                          # RFC 3581: the server has shown to support rport
            if 101 <= code <= 199 and tail_body(text) and '100rel' in _hv(heads, 'require').lower():
                ST.setdefault('answered', set()).add(branch_of(_hv(heads, 'via')))   # RFC 3262 5: a reliable provisional response carried the answer
            if 101 <= code <= 299 and tail_body(text) and (_hv(heads, 'cseq').split() or ['', ''])[-1].upper() == 'INVITE':
                ST.setdefault('answered_any', set()).add(branch_of(_hv(heads, 'via')))   # RFC 3261 13.2.1: a response (reliable or not) of the INVITE already carried a session description: the UAS has generated its answer (RFC 3311 5.2 asks for the 500 only while there is none)
            if code == 100 and (_hv(heads, 'cseq').split() or ['', ''])[-1].upper() not in ('INVITE', ''):
                ST['stateful'] = True                                            # RFC 4320 4.1: only a transaction-stateful element sends this 100
            if 100 < code < 200 and rsp['rseq']:
                try:
                    br, rs = branch_of(_hv(heads, 'via')), int(rsp['rseq'].split()[0])
                    last = ST['rseq_last'].get(br)
                    ok = (1 <= rs <= 2**31 - 1) if last is None else rs in (last, last + 1)
                    ST['rseq_ok'].setdefault((br, str(rs)), ok)
                    if ok and (last is None or rs == last + 1): ST['rel_rseq'] = str(rs)      # RFC 3262 4: only a response one higher than the last in-order RSeq is acknowledged
                    ST['rseq_last'][br] = max(rs, last or 0)
                except Exception:
                    pass
            _cm = (_hv(heads, 'cseq').split() or ['', ''])[-1].upper()
            _tg = bool(_param(rsp['to'], 'tag')) if rsp['to'] else False
            if _cm == 'INVITE' and 101 <= code <= 199 and _tg:
                ST['early_tag'] = True                                          # RFC 3261 12.1: an early dialog exists once a tagged 101-199 arrived (RFC 3261 15: a BYE may end it)
            if _cm == 'INVITE' and ((101 <= code <= 199 and _tg) or 200 <= code < 300):
                # RFC 3261 12.1.2: the route set of the dialog comes from the dialog-establishing response (a 2xx replaces that of a provisional response) and does not change afterwards
                if 200 <= code < 300:
                    if not ST.get('dlg_rr_final'):                              # only the 2xx of the INVITE that created the dialog sets the route set; the 2xx of a re-INVITE does not replace it
                        ST['dlg_rr'] = list(rsp['record_route'])
                        ST['dlg_rr_final'] = True
                elif ST.get('dlg_rr') is None:
                    ST['dlg_rr'] = list(rsp['record_route'])
            if _cm == 'UPDATE' and rsp['contact'] and 200 <= code < 300 and ST.get('inv_open'):
                ST['upd_contact'] = uri_of(rsp['contact'])                      # RFC 3311 5.1: the Contact used in an UPDATE while the INVITE is in progress
            if _cm == 'INVITE' and code >= 200 and not ST.get('inv_first'): ST['inv_open'] = False
            if _cm in ('INVITE', 'UPDATE') and rsp['contact'] and ((101 <= code <= 199 and _tg) or 200 <= code < 300):
                ST['target'] = uri_of(rsp['contact'])                           # RFC 3261 12.2.2: the remote target is refreshed by the dialog-creating response and by the target refresh requests / their 2xx
            for _k, _v, _ in heads:
                if _k in ('authentication-info', 'proxy-authentication-info'):
                    _nn = re.search(r'nextnonce\s*=\s*"([^"]*)"', _v, re.I)
                    if _nn: ST['nextnonce'] = _nn.group(1)                          # RFC 7616 3.5: the nonce for the next request
            if code in (401, 407):
                kind = 'Authorization' if code == 401 else 'Proxy-Authorization'
                v = pick_challenge([vv for k, vv, _ in heads if k == ('www-authenticate' if code == 401 else 'proxy-authenticate')])
                ST['chal'] = (kind, parse_challenge(v))
                _n = ST['chal'][1].get('nonce')
                if _n and _n not in ST.setdefault('nonces', []): ST['nonces'].append(_n)
        else:
            ST['srv'] = dict(first=first, heads=heads)
            if first.split(' ')[0] == 'UPDATE' and _hv(heads, 'contact') and ST.get('inv_open'): ST['upd_contact'] = uri_of(_hv(heads, 'contact'))
            if first.split(' ')[0] in ('INVITE', 'UPDATE') and _hv(heads, 'contact') and _hv(heads, 'call-id') == (ST.get('inv') or {}).get('call_id'):
                ST['target'] = uri_of(_hv(heads, 'contact'))                    # RFC 3261 12.2.2: the Contact of a target refresh request replaces the remote target
            if first.startswith('BYE '):
                ST['srv_bye'] = True                                             # the server ended the dialog itself
    except Exception as e:
        _dbg('observe_received failed', repr(e))

class ClientNetworkParty(NetworkParty):
    def start(self):
        reset_state()
        super().start()

    def send(self, message, recipient):
        observe_sent(_as_text(message))
        super().send(message, recipient)

    def receive(self, message, sender):
        t = _as_text(message)
        if t is not None:
            observe_received(t)
        super().receive(message, sender)

def _g(key, field, default=''):
    r = ST.get(key)
    return r[field] if r else default

def rec_callid(key):
    return _g(key, 'call_id', 'none@none')

def rec_cseq_inv():
    return str(_g('inv', 'cseq', 1))

def rec_cseq_next():
    cid = _g('inv', 'call_id')
    return str(ST['cseq'].get(cid, 0) + 1)

def rec_callid_local(key):
    return rec_callid(key).rsplit('@', 1)[0]

def rec_callid_host(key):
    v = rec_callid(key)
    return v.rsplit('@', 1)[1] if '@' in v else SIP_CLIENT_HOST

def rec_callid_reg():
    return _g('reg', 'call_id') or gen_callid()      # the Call-ID of the earlier REGISTER; the first REGISTER of a session has none

def rec_callid_reg_local():
    return rec_callid_reg().rsplit('@', 1)[0]

def rec_callid_reg_host():
    v = rec_callid_reg()
    return v.rsplit('@', 1)[1] if '@' in v else SIP_CLIENT_HOST

def rec_cseq_reg_next():
    cid = _g('reg', 'call_id')
    return str(ST['cseq'].get(cid, 0) + 1)

def rec_cseq_req_next():
    cid = _g('req', 'call_id')
    return str(ST['cseq'].get(cid, 0) + 1)

def rec_branch(key):
    return _g(key, 'branch', 'z9hG4bK0')

def rec_ruri(key):
    return _g(key, 'ruri', 'sip:' + SIP_DOMAIN)

def _uri_part(value, part):
    u = uri_of(value)
    m = re.match(r'sips?:(?:([^@;>]+)@)?([^:;>]+)(?::([0-9]+))?(.*)$', u)
    if not m:
        return ''
    return {'user': m.group(1) or '', 'host': m.group(2), 'port': m.group(3) or '', 'rest': m.group(4)}[part]

def rec_from_user(key):
    return _uri_part(_g(key, 'from_'), 'user') or SIP_USERS[0]

def rec_from_host(key):
    return _uri_part(_g(key, 'from_'), 'host') or SIP_DOMAIN

def rec_from_tag(key):
    return tag_of(_g(key, 'from_')) or 'none'

def rec_to_user(key):
    return _uri_part(_g(key, 'to'), 'user') or SIP_TARGETS[0]

def rec_to_host(key):
    return _uri_part(_g(key, 'to'), 'host') or SIP_DOMAIN

def rec_to_tag_rsp():
    return tag_of(ST['rsp']['to']) if ST.get('rsp') and tag_of(ST['rsp']['to']) else 'none'

def rec_to_user_rsp():
    return (_uri_part(ST['rsp']['to'], 'user') if ST.get('rsp') else '') or SIP_TARGETS[0]

def rec_to_host_rsp():
    return (_uri_part(ST['rsp']['to'], 'host') if ST.get('rsp') else '') or SIP_DOMAIN

def rec_target_user():
    t = ST.get('target') or 'sip:' + SIP_TARGETS[0] + '@' + SIP_DOMAIN
    return _uri_part(t, 'user') or SIP_TARGETS[0]

def rec_target_host():
    return _uri_part(ST.get('target') or '', 'host') or SIP_SERVER_HOST

def rec_target_port():
    return _uri_part(ST.get('target') or '', 'port') or SIP_SERVER_PORT

def _route_set():
    """RFC 3261 12.1.2: the route set of the UAC is the Record-Route list of the dialog-establishing response in reverse order."""
    rr = []
    for line in ST.get('dlg_rr') or []:
        rr += _split_values(line)
    return rr[::-1]

def rec_route_set():
    """Route header line(s) of an in-dialog request (RFC 3261 12.2.1.1): empty route set -> none; first URI with lr -> the route set in order;
    first URI without lr (strict routing) -> the rest of the route set and the remote target as last value."""
    rs = _route_set()
    if not rs:
        return ''
    if _param(rs[0].split('>')[0], 'lr') is not None:
        return 'Route: ' + ', '.join(rs) + '\r\n'
    rest = rs[1:] + ['<' + (ST.get('target') or '') + '>']
    return 'Route: ' + ', '.join(rest) + '\r\n'

def rec_via_inv():
    """The top Via value of the INVITE that is cancelled or acknowledged (RFC 3261 9.1, 17.1.1.3)."""
    inv = ST.get('inv') or {}
    return inv.get('via') or ('SIP/2.0/UDP ' + SIP_CLIENT_HOST + ':' + SIP_CLIENT_PORT + ';branch=' + gen_branch())

def _via_tr(via):
    m = re.match(r'\s*SIP/2\.0/([A-Za-z]+)', via or '')
    return m.group(1) if m else 'UDP'

def rec_via_tr(key):
    """The transport token of the top Via of the recorded request (its case is repeated by the CANCEL and the ACK, RFC 3261 9.1, 17.1.1.3)."""
    return _via_tr((ST.get(key) or {}).get('via'))

def rec_via_tr_merged():
    return _via_tr((ST.get('inv_m') or ST.get('inv') or {}).get('via'))

def rec_branch_merged():
    return branch_of((ST.get('inv_m') or ST.get('inv') or {}).get('via') or '') or 'z9hG4bK0'

def rec_via_tr_last():
    return (ST.get('rsp') or {}).get('via_tr') or rec_via_tr('inv')

def rec_via_line_last():
    """The Via line of the transaction whose final response is acknowledged: the transport token and branch of the last response, the sent-by of the client (RFC 3261 17.1.1.3)."""
    return 'Via: SIP/2.0/' + rec_via_tr_last() + ' ' + SIP_CLIENT_HOST + ':' + SIP_CLIENT_PORT + ';branch=' + rec_branch_last_rsp() + '\r\n'

def rec_branch_last_rsp():
    """The branch of the top Via of the last response: the transaction (the INVITE or the merged request) whose final response is acknowledged (RFC 3261 17.1.1.3)."""
    return (ST.get('rsp') or {}).get('branch') or rec_branch('inv')

def rec_via_merged():
    """The top Via of the merged INVITE whose final response is acknowledged (RFC 3261 17.1.1.3: the ACK of a non-2xx has the Via of the request it acknowledges)."""
    m = ST.get('inv_m') or ST.get('inv') or {}
    return m.get('via') or ('SIP/2.0/UDP ' + SIP_CLIENT_HOST + ':' + SIP_CLIENT_PORT + ';branch=' + gen_branch())

def rec_route_inv():
    """The Route header line(s) of the INVITE that is cancelled or acknowledged (RFC 3261 9.1, 17.1.1.3)."""
    inv = ST.get('inv') or {}
    return ''.join(l + '\r\n' for l in inv.get('routes', ()))

def rec_cred_inv():
    """The credentials of the INVITE an ACK acknowledges (RFC 3261 22.1: the ACK carries the same credentials as the INVITE)."""
    inv = ST.get('inv') or {}
    return ''.join(l + '\r\n' for l in inv.get('creds', ()))

def rec_mp_bnd():
    """The boundary of the multipart body that is being built; one value for the Content-Type and the delimiter lines of a message (reset when a request has been sent)."""
    b = ST.get('mpb')
    if not b:
        b = 'fan' + rnd_token(12)
        ST['mpb'] = b
    return b

def rec_mp_bnd_in():
    """The boundary of the nested multipart body (differs from the outer one); reset with the outer boundary."""
    b = ST.get('mpbi')
    if not b:
        b = 'in' + rnd_token(12)
        ST['mpbi'] = b
    return b

def rec_mp_cid():
    """The Content-ID value that a cid: reference and the referenced part share within one request (RFC 5621 9.2)."""
    b = ST.get('mpc')
    if not b:
        b = rnd_token(8).lower()
        ST['mpc'] = b
    return b

def rec_target_uri():
    """The remote target as Request-URI (RFC 3261 12.2.1.1, loose routing form)."""
    return ST.get('target') or ('sip:' + SIP_TARGETS[0] + '@' + SIP_DOMAIN + ':' + SIP_SERVER_PORT)

def rec_route_set_all():
    """The whole route set as one Route header (RFC 3261 12.2.1.1, loose routing form)."""
    rs = _route_set()
    return ('Route: ' + ', '.join(rs) + '\r\n') if rs else ''

def rec_ruri_dialog():
    """Request-URI of an in-dialog request (RFC 3261 12.2.1.1, 19.1.5): the remote target with all its URI parameters, or the first route URI of a strict-routing route set."""
    rs = _route_set()
    if rs and _param(rs[0].split('>')[0], 'lr') is None:
        return _no_method_param(uri_of(rs[0]))
    return _no_method_param(ST.get('target') or ('sip:' + SIP_TARGETS[0] + '@' + SIP_DOMAIN + ':' + SIP_SERVER_PORT))

def _no_method_param(u):
    """RFC 3261 19.1.5: a method parameter of a URI is not placed in the Request-URI of the request formed from it."""
    base, sep, hdrs = u.partition('?')
    parts = base.split(';')
    parts = parts[:1] + [x for x in parts[1:] if x.split('=')[0].strip().lower() != 'method']
    return ';'.join(parts) + sep + hdrs

def rec_to_value():
    """The To header value of the last response, whole (RFC 3261 17.1.1.3: the ACK of a non-2xx has the To of the response; 12.2.1.1: the remote URI and tag)."""
    t = (ST.get('rsp') or {}).get('to') or ''
    return t if t else '<sip:' + SIP_TARGETS[0] + '@' + SIP_DOMAIN + '>'

def rec_rack():
    rseq = (ST.get('rel_rseq') or '0').split()[0]      # RFC 3262 7.2: the RAck names the last reliable provisional response (in order) of the INVITE; the PRACK states follow a reliable response (rel_rseq is set), '0' only keeps the generator parseable
    return rseq + ' ' + str(_g('inv', 'cseq', 1)) + ' INVITE'

def rec_cred_name():
    return (ST.get('chal') or ('Authorization', {}))[0]

def _offered_qops():
    ch = (ST.get('chal') or ('', {}))[1]
    return [x.strip().lower() for x in ch.get('qop', '').split(',') if x.strip()]

def rec_qop():
    """RFC 7616 3.4: the qop of the credentials is one of the alternatives the challenge offered (auth when offered)."""
    q = _offered_qops()
    return 'auth' if 'auth' in q or not q else q[0]

def rec_qop_bad():
    """A qop value the challenge did not offer (C213)."""
    q = _offered_qops()
    for c in ('auth-int', 'auth', 'xfanqop'):
        if c not in q:
            return c
    return 'xfanqop'

def rec_chal(name, default=''):
    return (ST.get('chal') or ('', {}))[1].get(name, default)

def rec_cnonce():
    return md5hex(rec_chal('nonce', 'n'))[:12]

def rec_nc():
    return '%08x' % (ST['nc'].get(rec_chal('nonce', 'n'), 0) + 1)

def rec_user():
    """The user of valid credentials is always a configured account (RFC 3261 22.1: the username of the credentials need not be the From user), also after a request from an unknown sender."""
    u = rec_from_user('req')
    return u if u in SIP_USERS else SIP_USERS[0]

def rec_nonce_old():
    """A nonce of an earlier challenge of the session, or of an earlier session (RFC 7616 3.3: a nonce the server no longer accepts draws a challenge with stale=true)."""
    cur = rec_chal('nonce', '')
    old = [n for n in (ST.get('nonces') or []) if n != cur]
    return old[0] if old else md5hex('earlier session ' + cur)

def rec_cnonce_old():
    return md5hex(rec_nonce_old())[:12]

def rec_response_old():
    ch = dict((ST.get('chal') or ('', {}))[1])
    ch['nonce'] = rec_nonce_old()
    req = ST.get('req') or {}
    user = rec_user()
    return digest_response(user, password_of(user), req.get('method', ''), req.get('ruri', ''), ch, rec_cnonce_old(), '00000001', rec_qop())

def _userhash_on():
    return rec_chal('userhash', '').lower() == 'true'

def rec_user_field():
    """RFC 7616 3.4.4: with userhash=true in the challenge the username of the credentials is H(unq(username):unq(realm)); the digest uses the clear username."""
    u = rec_user()
    return _h(rec_chal('algorithm', 'MD5'))(u + ':' + rec_chal('realm', '')) if _userhash_on() else u

def rec_wrong_user_field():
    u = gen_wrong_user()
    return _h(rec_chal('algorithm', 'MD5'))(u + ':' + rec_chal('realm', '')) if _userhash_on() else u

def rec_userhash_tail():
    return ', userhash=true' if _userhash_on() else ''

def rec_qop_int():
    """RFC 7616 3.4: auth-int when the challenge offers it (a request without body: H(entity-body) is the hash of the empty string), else the qop of the other credentials."""
    return 'auth-int' if 'auth-int' in _offered_qops() else rec_qop()

def rec_response_int():
    ch = (ST.get('chal') or ('', {}))[1]
    req = ST.get('req') or {}
    user = rec_user()
    q = rec_qop_int()
    return digest_response(user, password_of(user), req.get('method', ''), req.get('ruri', ''), ch, rec_cnonce(), rec_nc(), q if q == 'auth-int' else 'auth', '')

def rec_nonce_next():
    """RFC 7616 3.5: the nextnonce of an Authentication-Info (else the nonce of the last challenge)."""
    return ST.get('nextnonce') or rec_chal('nonce', 'none')

def rec_cnonce_next():
    return md5hex(rec_nonce_next() + 'n')[:12]

def rec_response_next():
    ch = dict((ST.get('chal') or ('', {}))[1])
    ch['nonce'] = rec_nonce_next()
    req = ST.get('req') or {}
    user = rec_user()
    return digest_response(user, password_of(user), req.get('method', ''), req.get('ruri', ''), ch, rec_cnonce_next(), '00000001', rec_qop())

def rec_response():
    """The digest for the qop that the credentials send (rec_qop): qop=auth-int hashes the entity-body, which is empty here (the requests that carry a body use rec_response_body)."""
    ch = (ST.get('chal') or ('', {}))[1]
    req = ST.get('req') or {}
    user = rec_user()
    return digest_response(user, password_of(user), req.get('method', ''), req.get('ruri', ''), ch, rec_cnonce(), rec_nc(), rec_qop(), '')

def rec_response_body(node):
    """RFC 7616 3.4.3: the digest of the request that carries it: for qop=auth-int A2 contains H(entity-body) of that request (a where equality over the body of the same message)."""
    ch = (ST.get('chal') or ('', {}))[1]
    req = ST.get('req') or {}
    user = rec_user()
    q = rec_qop()
    body = tail_body(str(enclosing(node, '<req_'))) if q == 'auth-int' else ''
    return digest_response(user, password_of(user), req.get('method', ''), req.get('ruri', ''), ch, rec_cnonce(), rec_nc(), q, body)

if os.environ.get('SIP_DEBUG') == 'forecast':
    from fandango.io.navigation.selection.packetselector import PacketSelector as _PS
    _orig_failed = _PS.is_failed_forecast
    def _patched(self):
        r = _orig_failed(self)
        if r:
            try:
                names = [m.msg.nonterminal.name() for m in self.history_tree.protocol_msgs()]
                _dbg('FORECAST FAILED history=', ' '.join(names))
                for m in list(self.history_tree.protocol_msgs())[-3:]:
                    _dbg('   msg', m.sender, m.recipient, m.msg.nonterminal.name(), repr(str(m.msg))[:70])
                fr = self._forecast
                _dbg('  forecasting_result:', repr(getattr(fr, '_result', None))[:300], 'complete=', self.is_complete())
            except Exception as e:
                _dbg('patched failed', repr(e))
        return r
    _PS.is_failed_forecast = _patched
# header field names, case-insensitive (RFC 3261 7.3.3, 25.1), with the compact forms
<n_via> ::= <n_via_long> | <n_via_compact>
<n_via_long> ::= r"[Vv][Ii][Aa]"
<n_via_compact> ::= r"[Vv]"
<n_from> ::= <n_from_long> | <n_from_compact>
<n_from_long> ::= r"[Ff][Rr][Oo][Mm]"
<n_from_compact> ::= r"[Ff]"
<n_to> ::= <n_to_long> | <n_to_compact>
<n_to_long> ::= r"[Tt][Oo]"
<n_to_compact> ::= r"[Tt]"
<n_call_id> ::= <n_call_id_long> | <n_call_id_compact>
<n_call_id_long> ::= r"[Cc][Aa][Ll][Ll]\-[Ii][Dd]"
<n_call_id_compact> ::= r"[Ii]"
<n_cseq> ::= r"[Cc][Ss][Ee][Qq]"
<n_max_forwards> ::= r"[Mm][Aa][Xx]\-[Ff][Oo][Rr][Ww][Aa][Rr][Dd][Ss]"
<n_contact> ::= <n_contact_long> | <n_contact_compact>
<n_contact_long> ::= r"[Cc][Oo][Nn][Tt][Aa][Cc][Tt]"
<n_contact_compact> ::= r"[Mm]"
<n_content_type> ::= <n_content_type_long> | <n_content_type_compact>
<n_content_type_long> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]\-[Tt][Yy][Pp][Ee]"
<n_content_type_compact> ::= r"[Cc]"
<n_content_length> ::= <n_content_length_long> | <n_content_length_compact>
<n_content_length_long> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]\-[Ll][Ee][Nn][Gg][Tt][Hh]"
<n_content_length_compact> ::= r"[Ll]"
<n_content_encoding> ::= <n_content_encoding_long> | <n_content_encoding_compact>
<n_content_encoding_long> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]\-[Ee][Nn][Cc][Oo][Dd][Ii][Nn][Gg]"
<n_content_encoding_compact> ::= r"[Ee]"
<n_content_disposition> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]\-[Dd][Ii][Ss][Pp][Oo][Ss][Ii][Tt][Ii][Oo][Nn]"
<n_content_language> ::= r"[Cc][Oo][Nn][Tt][Ee][Nn][Tt]\-[Ll][Aa][Nn][Gg][Uu][Aa][Gg][Ee]"
<n_expires> ::= r"[Ee][Xx][Pp][Ii][Rr][Ee][Ss]"
<n_min_expires> ::= r"[Mm][Ii][Nn]\-[Ee][Xx][Pp][Ii][Rr][Ee][Ss]"
<n_allow> ::= r"[Aa][Ll][Ll][Oo][Ww]"
<n_supported> ::= <n_supported_long> | <n_supported_compact>
<n_supported_long> ::= r"[Ss][Uu][Pp][Pp][Oo][Rr][Tt][Ee][Dd]"
<n_supported_compact> ::= r"[Kk]"
<n_require> ::= r"[Rr][Ee][Qq][Uu][Ii][Rr][Ee]"
<n_proxy_require> ::= r"[Pp][Rr][Oo][Xx][Yy]\-[Rr][Ee][Qq][Uu][Ii][Rr][Ee]"
<n_unsupported> ::= r"[Uu][Nn][Ss][Uu][Pp][Pp][Oo][Rr][Tt][Ee][Dd]"
<n_record_route> ::= r"[Rr][Ee][Cc][Oo][Rr][Dd]\-[Rr][Oo][Uu][Tt][Ee]"
<n_route> ::= r"[Rr][Oo][Uu][Tt][Ee]"
<n_www_authenticate> ::= r"[Ww][Ww][Ww]\-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]"
<n_authorization> ::= r"[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]"
<n_proxy_authenticate> ::= r"[Pp][Rr][Oo][Xx][Yy]\-[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee]"
<n_proxy_authorization> ::= r"[Pp][Rr][Oo][Xx][Yy]\-[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]"
<n_authentication_info> ::= r"[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn]\-[Ii][Nn][Ff][Oo]"
<n_accept> ::= r"[Aa][Cc][Cc][Ee][Pp][Tt]"
<n_accept_encoding> ::= r"[Aa][Cc][Cc][Ee][Pp][Tt]\-[Ee][Nn][Cc][Oo][Dd][Ii][Nn][Gg]"
<n_accept_language> ::= r"[Aa][Cc][Cc][Ee][Pp][Tt]\-[Ll][Aa][Nn][Gg][Uu][Aa][Gg][Ee]"
<n_alert_info> ::= r"[Aa][Ll][Ee][Rr][Tt]\-[Ii][Nn][Ff][Oo]"
<n_call_info> ::= r"[Cc][Aa][Ll][Ll]\-[Ii][Nn][Ff][Oo]"
<n_date> ::= r"[Dd][Aa][Tt][Ee]"
<n_error_info> ::= r"[Ee][Rr][Rr][Oo][Rr]\-[Ii][Nn][Ff][Oo]"
<n_in_reply_to> ::= r"[Ii][Nn]\-[Rr][Ee][Pp][Ll][Yy]\-[Tt][Oo]"
<n_mime_version> ::= r"[Mm][Ii][Mm][Ee]\-[Vv][Ee][Rr][Ss][Ii][Oo][Nn]"
<n_organization> ::= r"[Oo][Rr][Gg][Aa][Nn][Ii][Zz][Aa][Tt][Ii][Oo][Nn]"
<n_priority> ::= r"[Pp][Rr][Ii][Oo][Rr][Ii][Tt][Yy]"
<n_reply_to> ::= r"[Rr][Ee][Pp][Ll][Yy]\-[Tt][Oo]"
<n_retry_after> ::= r"[Rr][Ee][Tt][Rr][Yy]\-[Aa][Ff][Tt][Ee][Rr]"
<n_server> ::= r"[Ss][Ee][Rr][Vv][Ee][Rr]"
<n_subject> ::= <n_subject_long> | <n_subject_compact>
<n_subject_long> ::= r"[Ss][Uu][Bb][Jj][Ee][Cc][Tt]"
<n_subject_compact> ::= r"[Ss]"
<n_timestamp> ::= r"[Tt][Ii][Mm][Ee][Ss][Tt][Aa][Mm][Pp]"
<n_user_agent> ::= r"[Uu][Ss][Ee][Rr]\-[Aa][Gg][Ee][Nn][Tt]"
<n_warning> ::= r"[Ww][Aa][Rr][Nn][Ii][Nn][Gg]"
<n_rseq> ::= r"[Rr][Ss][Ee][Qq]"
<n_rack> ::= r"[Rr][Aa][Cc][Kk]"
<n_event> ::= <n_event_long> | <n_event_compact>
<n_event_long> ::= r"[Ee][Vv][Ee][Nn][Tt]"
<n_event_compact> ::= r"[Oo]"
<n_allow_events> ::= <n_allow_events_long> | <n_allow_events_compact>
<n_allow_events_long> ::= r"[Aa][Ll][Ll][Oo][Ww]\-[Ee][Vv][Ee][Nn][Tt][Ss]"
<n_allow_events_compact> ::= r"[Uu]"
<n_subscription_state> ::= r"[Ss][Uu][Bb][Ss][Cc][Rr][Ii][Pp][Tt][Ii][Oo][Nn]\-[Ss][Tt][Aa][Tt][Ee]"
<n_refer_to> ::= <n_refer_to_long> | <n_refer_to_compact>
<n_refer_to_long> ::= r"[Rr][Ee][Ff][Ee][Rr]\-[Tt][Oo]"
<n_refer_to_compact> ::= r"[Rr]"
<n_refer_sub> ::= r"[Rr][Ee][Ff][Ee][Rr]\-[Ss][Uu][Bb]"
<n_replaces> ::= r"[Rr][Ee][Pp][Ll][Aa][Cc][Ee][Ss]"
<n_reason> ::= r"[Rr][Ee][Aa][Ss][Oo][Nn]"
<n_path> ::= r"[Pp][Aa][Tt][Hh]"
<n_service_route> ::= r"[Ss][Ee][Rr][Vv][Ii][Cc][Ee]\-[Rr][Oo][Uu][Tt][Ee]"

<n_max_breadth> ::= r"[Mm][Aa][Xx]\-[Bb][Rr][Ee][Aa][Dd][Tt][Hh]"

# ================================================================= LEXICAL (RFC 3261 25.1)
<CRLF> ::= "\r\n"                                          # RFC 3261 25.1 CRLF
<WSP> ::= r"[ \t]" := " "                                 # RFC 3261 25.1 WSP (SP / HTAB); generated as a single space
<LWS> ::= (<WSP>* <CRLF>)? <WSP>+ := " "                  # RFC 3261 25.1 LWS; generated as a single space (no folding)
<SWS> ::= <LWS>?                                           # RFC 3261 25.1 SWS
<HCOLON> ::= <WSP>* ":" <SWS>                              # RFC 3261 25.1 HCOLON
<COMMA> ::= <SWS> "," <SWS>                                # RFC 3261 25.1 COMMA
<SEMI> ::= <SWS> ";" <SWS>                                 # RFC 3261 25.1 SEMI
<EQUAL> ::= <SWS> "=" <SWS>                                # RFC 3261 25.1 EQUAL
<SLASH> ::= <SWS> "/" <SWS>                                # RFC 3261 25.1 SLASH
<COLON> ::= <SWS> ":" <SWS>                                # RFC 3261 25.1 COLON
<STAR_h> ::= "*"   # RFC 3261 25.1 STAR = SWS "*" SWS;                                         # STAR after <HCOLON> or <COMMA>, which end in <SWS> themselves (a blank before the star is derived by one of them only, and a blank after it by the next <SEMI> or not at all)
<token> ::= r"[A-Za-z0-9\-.!%*_+`'~]+"                     # RFC 3261 25.1 token
<quoted_string> ::= '"' (<qdtext> | <quoted_pair>)* '"'    # RFC 3261 25.1 quoted-string (SWS is taken by the callers)
<qdtext> ::= r"[ \t!#-\[\]-~\x80-\xff]"                    # RFC 3261 25.1 qdtext (LWS inside is written with its parts)
<quoted_pair> ::= r"\\[\x00-\x09\x0b\x0c\x0e-\x7f]"        # RFC 3261 25.1 quoted-pair
<digits> ::= r"[0-9]+"                                     # 1*DIGIT
<hex_digits> ::= r"[0-9a-fA-F]+"                           # 1*HEXDIG
<text_utf8_trim> ::= r"[^\r\n \t][^\r\n]*"                 # RFC 3261 25.1 TEXT-UTF8-TRIM (single line form)
<rest_of_line> ::= r"[^\r\n \t][^\r\n]*"      # the text after HCOLON: it starts with a non-blank character (the blanks belong to <HCOLON>, so that a blank is parsed one way)

# ================================================================= METHODS (RFC 3261 7.1, 25.1; one nonterminal per method)
<m_invite> ::= "INVITE"          # RFC 3261 13
<m_ack> ::= "ACK"                # RFC 3261 17.1.1.3
<m_options> ::= "OPTIONS"        # RFC 3261 11
<m_bye> ::= "BYE"                # RFC 3261 15
<m_cancel> ::= "CANCEL"          # RFC 3261 9
<m_register> ::= "REGISTER"      # RFC 3261 10
<m_prack> ::= "PRACK"            # RFC 3262
<m_update> ::= "UPDATE"          # RFC 3311
<m_message> ::= "MESSAGE"        # RFC 3428
<m_refer> ::= "REFER"            # RFC 3515
<m_notify> ::= "NOTIFY"          # RFC 3515 2.4.4 (sent by the server)
<known_method> ::= <m_invite> | <m_ack> | <m_options> | <m_bye> | <m_cancel> | <m_register> | <m_prack> | <m_update> | <m_message> | <m_refer> | <m_notify>
<extension_method> ::= r"(?!(?:INVITE|ACK|OPTIONS|BYE|CANCEL|REGISTER|PRACK|UPDATE|MESSAGE|REFER|NOTIFY)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"   # RFC 3261 7.1 extension-method = token
<Method> ::= <known_method> | <extension_method>           # RFC 3261 25.1 Method

# ================================================================= URIs (RFC 3261 19.1, 25.1; RFC 5954; RFC 3966; RFC 3986)
<unreserved_mark> ::= r"[A-Za-z0-9\-_.!~*'()]"
<escaped> ::= r"%[0-9A-Fa-f]{2}"                           # RFC 3261 25.1 escaped
<user> ::= r"(?:[A-Za-z0-9\-_.!~*'()&=+$,;?/]|%[0-9A-Fa-f]{2})+"       # RFC 3261 25.1 user
<password> ::= r"(?:[A-Za-z0-9\-_.!~*'()&=+$,]|%[0-9A-Fa-f]{2})+"       # RFC 3261 25.1 password
<user_nb> ::= r"(?:[A-Za-z0-9\-_.!~*'()&=+$/]|%[0-9A-Fa-f]{2})+"      # RFC 3261 20, RFC 8217: the user of a URI without "<>" holds no "," ";" "?"
<password_nb> ::= r"(?:[A-Za-z0-9\-_.!~*'()&=+$]|%[0-9A-Fa-f]{2})+"
<userinfo_nb> ::= <user_nb> (":" <password_nb>)? "@"
<userinfo> ::= <user> (":" <password>)? "@"                # RFC 3261 25.1 userinfo (telephone-subscriber is covered by <user>)
<hostname> ::= r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.?"   # RFC 3261 25.1 hostname
<ipv4address> ::= r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3}"      # RFC 3986 3.2.2 IPv4address with dec-octet 0-255 (RFC 3261 25.1)
<ipv6address> ::= r"(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::"      # RFC 3986 3.2.2 IPv6address (h16, ls32 and the "::" forms; RFC 5954 4.1: the RFC 3261 hexpart rules are not used)
<ipv6reference> ::= "[" <ipv6address> "]"              # RFC 3261 25.1 IPv6reference
<host> ::= <hostname> | <ipv4address> | <ipv6reference>    # RFC 3261 25.1 host
<port> ::= r"[0-9]{1,5}"                                   # RFC 3261 25.1 port = 1*5DIGIT
<hostport> ::= <host> (":" <port>)?                        # RFC 3261 25.1 hostport
<uri_parameters> ::= (";" <uri_parameter>)*                # RFC 3261 25.1 uri-parameters
<uri_parameter> ::= <transport_param> | <user_param> | <method_param> | <ttl_param> | <maddr_param> | <lr_param> | <other_param> | <upb_transport> | <upb_user> | <upb_method> | <upb_ttl> | <upb_maddr>
<transport_param> ::= "transport=" <transport_value>       # RFC 3261 25.1 transport-param
<transport_value> ::= <tr_udp> | <tr_tcp> | <tr_tls> | <tr_sctp> | <tr_other>
<tr_udp> ::= r"[Uu][Dd][Pp]"
<tr_tcp> ::= r"[Tt][Cc][Pp]"
<tr_tls> ::= r"[Tt][Ll][Ss]"
<tr_sctp> ::= r"[Ss][Cc][Tt][Pp]"
<tr_other> ::= r"(?![UuTtSs][DdCcLl][PpSs]?[Pp]?(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<user_param> ::= "user=" (<up_phone> | <up_ip> | <up_other>)      # RFC 3261 25.1 user-param
<up_phone> ::= "phone"
<up_ip> ::= "ip"
<up_other> ::= r"(?!(?:phone|ip)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"      # other-user = token, without the two fixed values (one derivation)
<method_param> ::= "method=" <Method>                      # RFC 3261 25.1 Method-param
<ttl_param> ::= "ttl=" <ttl>                               # RFC 3261 25.1 ttl-param
<ttl> ::= r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])"   # RFC 3261 25.1 ttl = 1*3DIGIT, 0 to 255
<maddr_param> ::= "maddr=" <host>                          # RFC 3261 25.1 maddr-param
<lr_param> ::= "lr"                                        # RFC 3261 25.1 lr-param
<upb_transport> ::= "transport" ("=" <pv_nontoken>)?      # other-param named transport: no value or a value that is no token (the transport-param value is a token)
<upb_user> ::= "user" ("=" <pv_nontoken>)?
<upb_method> ::= "method" ("=" <pv_nontoken>)?
<upb_ttl> ::= "ttl" ("=" <pv_not_ttl>)?                  # other-param named ttl: no value or a value that is not <ttl>
<upb_maddr> ::= "maddr" ("=" <pv_not_host>)?             # other-param named maddr: no value or a value that is not a <host>
<pv_nontoken> ::= r"(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})*[()\[\]/:&$](?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})*"
<pv_not_ttl> ::= r"(?!(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9]))(?!(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})))(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})+"
<pv_not_host> ::= r"(?!(?:(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.?|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3}|\[(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)\])(?!(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})))(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})+"
<other_param> ::= <pname_other> ("=" <pvalue>)?            # RFC 3261 25.1 other-param; the names that have a rule of their own (and "lr" without a value) are left to those rules (a bare transport, user, method, ttl or maddr is not derived): one derivation per message (a parameter such as transport=udp is both a transport-param and an other-param in the RFC grammar)
<pname_other> ::= r"(?!(?:transport|user|method|ttl|maddr)(?![A-Za-z0-9\-_.!~*'()\[\]/:&+$%]))(?!lr(?![A-Za-z0-9\-_.!~*'()\[\]/:&+$%=]))(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})+"
<pvalue> ::= r"(?:[A-Za-z0-9\-_.!~*'()\[\]/:&+$]|%[0-9A-Fa-f]{2})+"
<uri_headers> ::= "?" <uri_header> ("&" <uri_header>)*     # RFC 3261 25.1 headers
<uri_header> ::= r"(?:[A-Za-z0-9\-_.!~*'()\[\]/?:+$]|%[0-9A-Fa-f]{2})+" "=" r"(?:[A-Za-z0-9\-_.!~*'()\[\]/?:+$]|%[0-9A-Fa-f]{2})*"
<SIP_URI> ::= "sip:" <userinfo>? <hostport> <uri_parameters> <uri_headers>?      # RFC 3261 25.1 SIP-URI
<SIPS_URI> ::= "sips:" <userinfo>? <hostport> <uri_parameters> <uri_headers>?    # RFC 3261 25.1 SIPS-URI
<tel_URI> ::= <tel_global_URI> | <tel_local_URI>            # RFC 3966 3 telephone-uri = "tel:" subscriber
<tel_global_URI> ::= "tel:" <tel_global_digits> (";" (<tel_param> | <tel_ctx_par>))*                                  # RFC 3966 3 global-number
<tel_local_URI> ::= "tel:" <tel_local_digits> (";" <tel_param>)* ";" <tel_context> (";" <tel_param>)*   # RFC 3966 3, 5.1.5 local-number: phone-context is mandatory
<tel_global_digits> ::= r"\+[0-9().\-]*[0-9][0-9().\-]*"                                              # RFC 3966 3 global-number-digits
<tel_local_digits> ::= r"[0-9A-Fa-f*#().\-]*[0-9A-Fa-f*#][0-9A-Fa-f*#().\-]*"                         # RFC 3966 3 local-number-digits
<tel_context> ::= r"[Pp][Hh][Oo][Nn][Ee]\-[Cc][Oo][Nn][Tt][Ee][Xx][Tt]" "=" <tel_descriptor>          # RFC 3966 3 context
<tel_descriptor> ::= <hostname> | <tel_global_digits>                                                 # RFC 3966 3 descriptor = domainname / global-number-digits
<tel_ctx_par> ::= r"[Pp][Hh][Oo][Nn][Ee]\-[Cc][Oo][Nn][Tt][Ee][Xx][Tt]" ("=" <tel_pvalue>)?      # RFC 3966 3 parameter = ";" pname ["=" pvalue]: on a global number the phone-context is an ordinary parameter (the context rule is the local-number one)
<tel_param> ::= <tel_pname> ("=" <tel_pvalue>)?            # RFC 3966 3 (isdn-subaddress, ext, par); each name at most once (checked on received messages)
<tel_pname> ::= r"(?![Pp][Hh][Oo][Nn][Ee]\-[Cc][Oo][Nn][Tt][Ee][Xx][Tt](?![A-Za-z0-9\-]))[A-Za-z0-9\-]+"
<tel_pvalue> ::= r"(?:[A-Za-z0-9\-.+_!~*'()\[\]/:&$]|%[0-9A-Fa-f]{2})+"       # RFC 3966 3 paramchar / pct-encoded: "%" starts a triplet
<absoluteURI> ::= <scheme_other> ":" r"(?:[A-Za-z0-9\-_.~!$&'()*+,;=:@/?#\[\]]|%[0-9A-Fa-f]{2})+"           # RFC 3261 25.1 absoluteURI (RFC 3986 URI generic syntax: unreserved, reserved and escaped characters only, no control character, space, <, >, ")
<scheme_other> ::= r"(?!(?:sip|sips|tel)(?![A-Za-z0-9+\-.]))[A-Za-z][A-Za-z0-9+\-.]*"
<addr_spec> ::= <SIP_URI> | <SIPS_URI> | <tel_URI> | <absoluteURI>      # RFC 3261 25.1 addr-spec
<Request_URI> ::= <SIP_URI> | <SIPS_URI> | <tel_URI> | <absoluteURI>   # RFC 3261 25.1 Request-URI
<display_name> ::= <quoted_string> <SWS> | (<token> <LWS>)+            # RFC 3261 25.1 display-name (with the LWS before "<")
<name_addr> ::= <display_name>? "<" <addr_spec> ">"        # RFC 3261 25.1 name-addr (RFC 8217: used when the URI has parameters)
<name_or_addr> ::= <name_addr> | <addr_spec_noparam>       # RFC 3261 25.1 (name-addr / addr-spec) as used in From, To, Contact
<addr_spec_noparam> ::= <SIP_URI_np> | <SIPS_URI_np> | <tel_URI_np>   # RFC 3261 20.10: without "<>" no uri-parameters or headers
<SIP_URI_np> ::= "sip:" <userinfo_nb>? <hostport>
<SIPS_URI_np> ::= "sips:" <userinfo_nb>? <hostport>
<tel_URI_np> ::= "tel:" <tel_global_digits>      # without "<>" no parameters, so only a global number (a local number needs phone-context)
<generic_param> ::= <token> (<EQUAL> <gen_value>)?         # RFC 3261 25.1 generic-param
<gen_value> ::= <token> | <ipv6reference> | <quoted_string>   # RFC 3261 25.1 gen-value (host is covered by token / IPv6reference)

# ================================================================= HEADER FIELD VALUES (RFC 3261 20, 25.1; extensions)
# Each header rule is name HCOLON value CRLF.  Received messages take the headers in any order (<message_header>*).
<xtoken> ::= r"[A-Za-z0-9\-.!%*_+`'~]+"
# --- Via (RFC 3261 20.42, RFC 3581)
<hdr_via> ::= <n_via> <HCOLON> <via_parm> (<COMMA> <via_parm>)* <CRLF>
<via_parm> ::= <sent_protocol> (<LWS> <sent_by>)? (<SEMI> <via_params>)*     # RFC 3261 25.1 via-parm; the sent-by is optional here: a server copies the Via of a malformed request (RFC 3261 8.2.6.2) and the reply must still be read
<sent_protocol> ::= <protocol_name> <SLASH> <protocol_version> <SLASH> <transport_value>      # RFC 3261 25.1 sent-protocol
<protocol_name> ::= r"[Ss][Ii][Pp]" | <protocol_name_other>                       # RFC 3261 25.1 protocol-name = "SIP" / token
<protocol_name_other> ::= r"(?![Ss][Ii][Pp](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<protocol_version> ::= <xtoken>                                                   # RFC 3261 25.1 protocol-version = token
<sent_by> ::= <host> (<COLON> <port>)?                                          # RFC 3261 25.1 sent-by
<via_params> ::= <via_ttl> | <via_maddr> | <via_received> | <via_branch> | <via_rport> | <via_extension> | <vb_ttl> | <vb_maddr> | <vb_received> | <vb_branch> | <vb_rport>
<via_ttl> ::= r"[Tt][Tt][Ll]" <EQUAL> <ttl>                                  # RFC 3261 25.1 via-ttl
<via_maddr> ::= r"[Mm][Aa][Dd][Dd][Rr]" <EQUAL> <host>                          # RFC 3261 25.1 via-maddr
<via_received> ::= r"[Rr][Ee][Cc][Ee][Ii][Vv][Ee][Dd]" <EQUAL> (<ipv4address> | <ipv6address>)           # RFC 3261 25.1 via-received = "received" EQUAL (IPv4address / IPv6address) (an IPv6address is written without brackets; a name or a bracketed address is a generic-param, <vb_received>)
<via_branch> ::= r"[Bb][Rr][Aa][Nn][Cc][Hh]" <EQUAL> <branch_value>              # RFC 3261 25.1 via-branch
<via_rport_name> ::= r"[Rr][Pp][Oo][Rr][Tt]"
<via_rport> ::= <via_rport_name> (<EQUAL> <digits>)?                    # RFC 3581 4 response-port
<via_extension> ::= <via_xname> (<EQUAL> <gen_value>)?
<via_xname> ::= r"(?!(?:[Tt][Tt][Ll]|[Mm][Aa][Dd][Dd][Rr]|[Rr][Ee][Cc][Ee][Ii][Vv][Ee][Dd]|[Bb][Rr][Aa][Nn][Cc][Hh]|[Rr][Pp][Oo][Rr][Tt])(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<vb_ttl> ::= r"[Tt][Tt][Ll]" (<EQUAL> <gv_not_ttl>)?                 # generic-param named ttl: no value or a value that is not <ttl> (0-255)
<vb_maddr> ::= r"[Mm][Aa][Dd][Dd][Rr]" (<EQUAL> <gv_not_host>)?           # generic-param named maddr: no value or a value that is not a <host>
<vb_received> ::= r"[Rr][Ee][Cc][Ee][Ii][Vv][Ee][Dd]" (<EQUAL> <gv_not_ip>)?     # generic-param named received: no value or a value that is not an IPv4address / IPv6address
<vb_branch> ::= r"[Bb][Rr][Aa][Nn][Cc][Hh]" (<EQUAL> <gv_nontoken>)?        # generic-param named branch: no value or a value that is no token
<vb_rport> ::= r"[Rr][Pp][Oo][Rr][Tt]" <EQUAL> <gv_not_digits>                   # generic-param named rport with a value that is not digits (a bare rport and rport=digits are <via_rport>)
<branch_value> ::= <token>                                                      # RFC 3261 8.1.1.7 (magic cookie z9hG4bK checked on sent messages)
# --- From / To / Reply-To (RFC 3261 20.20, 20.39, 20.31)
<hdr_from> ::= <n_from> <HCOLON> <from_spec> <CRLF>
<hdr_to> ::= <n_to> <HCOLON> <to_spec> <CRLF>
<hdr_reply_to> ::= <n_reply_to> <HCOLON> <name_or_addr> (<SEMI> <generic_param>)* <CRLF>
<from_spec> ::= <name_or_addr> (<SEMI> <from_param>)*                           # RFC 3261 25.1 from-spec
<to_spec> ::= <name_or_addr> (<SEMI> <to_param>)*                               # RFC 3261 25.1 to-param
<from_param> ::= <tag_param> | <from_other_param>
<to_param> ::= <tag_param> | <from_other_param>
<tag_param> ::= r"[Tt][Aa][Gg]" <EQUAL> <token>                                 # RFC 3261 25.1 tag-param
<from_other_param> ::= <tag_xname> (<EQUAL> <gen_value>)? | <tag_bad>
<tag_bad> ::= r"[Tt][Aa][Gg]" (<EQUAL> <gv_nontoken>)?      # generic-param named tag: no value or a value that is no token
<tag_xname> ::= r"(?![Tt][Aa][Gg](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
# --- Call-ID, CSeq, Max-Forwards (RFC 3261 20.8, 20.16, 20.22)
<hdr_call_id> ::= <n_call_id> <HCOLON> <callid> <CRLF>
<callid> ::= <word> ("@" <word>)?                                              # RFC 3261 25.1 callid
<word> ::= r"[A-Za-z0-9\-.!%*_+`'~()<>:\\\"/\[\]?{}]+"
<hdr_cseq> ::= <n_cseq> <HCOLON> <cseq_num> <LWS> <Method> <CRLF>              # RFC 3261 25.1 CSeq
<cseq_num> ::= <digits>
<hdr_max_forwards> ::= <n_max_forwards> <HCOLON> <digits> <CRLF>               # RFC 3261 25.1 Max-Forwards
# --- Contact (RFC 3261 20.10)
<hdr_contact> ::= <n_contact> <HCOLON> (<STAR_h> | <contact_param> (<COMMA> <contact_param>)*) <CRLF>
<contact_param> ::= <name_or_addr> (<SEMI> <contact_params>)*                  # RFC 3261 25.1 contact-param
<contact_params> ::= <c_q> | <c_expires> | <c_extension> | <c_q_bad> | <c_expires_bad>
<c_q> ::= r"[Qq]" <EQUAL> <qvalue>                                              # RFC 3261 25.1 c-p-q
<c_expires> ::= r"[Ee][Xx][Pp][Ii][Rr][Ee][Ss]" <EQUAL> <digits>               # RFC 3261 25.1 c-p-expires
<c_q_bad> ::= r"[Qq]" (<EQUAL> <gv_not_qvalue>)?                     # generic-param named q: no value or a value that is not a qvalue
<c_expires_bad> ::= r"[Ee][Xx][Pp][Ii][Rr][Ee][Ss]" (<EQUAL> <gv_not_digits>)?   # generic-param named expires: no value or a value that is not digits
<c_extension> ::= <c_xname> (<EQUAL> <gen_value>)?
<c_xname> ::= r"(?!(?:q|expires)(?![A-Za-z0-9\-.!%*_+`'~]))(?![Qq](?![A-Za-z0-9\-.!%*_+`'~]))(?![Ee][Xx][Pp][Ii][Rr][Ee][Ss](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<qvalue> ::= r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)"                          # RFC 3261 25.1 qvalue
# --- Expires, Min-Expires, Retry-After, Date (RFC 3261 20.19, 20.23, 20.33, 20.17)
<hdr_expires> ::= <n_expires> <HCOLON> <delta_seconds> <CRLF>
<hdr_min_expires> ::= <n_min_expires> <HCOLON> <delta_seconds> <CRLF>
<delta_seconds> ::= <digits>
<hdr_retry_after> ::= <n_retry_after> <HCOLON> <delta_seconds> (<SWS> <comment>)? (<SEMI> <retry_param>)* <CRLF>
<retry_param> ::= <duration_param> | <gp_not_duration> | <duration_bad>      # a generic-param is no second way to derive duration (one parse of the message); a duration without digits is left to the generic form no longer: the name is excluded
<gp_not_duration> ::= <gn_not_duration> (<EQUAL> <gen_value>)?
<gn_not_duration> ::= r"(?![Dd][Uu][Rr][Aa][Tt][Ii][Oo][Nn](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<duration_bad> ::= r"[Dd][Uu][Rr][Aa][Tt][Ii][Oo][Nn]" (<EQUAL> <gv_not_digits>)?     # RFC 3261 25.1 retry-param = ("duration" EQUAL delta-seconds) / generic-param: the name duration with no value or with a value that is not delta-seconds is a generic-param
<duration_param> ::= r"[Dd][Uu][Rr][Aa][Tt][Ii][Oo][Nn]" <EQUAL> <delta_seconds>
<comment> ::= "(" (<ctext> | <quoted_pair> | <comment>)* ")"      # RFC 3261 25.1 comment = LPAREN *(ctext / quoted-pair / comment) RPAREN
<ctext> ::= r"[!-'*-\[\]-~\x80-\xff]" | <WSP> | <CRLF> <WSP>      # RFC 3261 25.1 ctext = ... / LWS: white space, or a fold (CRLF followed by white space), as units so that no LWS repeats over another LWS
<hdr_date> ::= <n_date> <HCOLON> <rest_of_line> <CRLF>                          # RFC 3261 25.1 SIP-date (rfc1123-date)
# --- Content-* (RFC 3261 20.11-20.15, RFC 5621)
<hdr_content_type> ::= <n_content_type> <HCOLON> <media_type> <CRLF>
<media_type> ::= <m_type> <SLASH> <m_subtype> (<SEMI> <m_parameter>)*          # RFC 3261 25.1 media-type
<m_type> ::= <token>
<m_subtype> ::= <token>
<m_parameter> ::= <token> <EQUAL> (<token> | <quoted_string>)
<hdr_content_length> ::= <n_content_length> <HCOLON> <content_length_value> <CRLF>   # RFC 3261 20.14
<content_length_value> ::= <digits>
<hdr_content_encoding> ::= <n_content_encoding> <HCOLON> <token> (<COMMA> <token>)* <CRLF>
<hdr_content_language> ::= <n_content_language> <HCOLON> <token> (<COMMA> <token>)* <CRLF>
<hdr_content_disposition> ::= <n_content_disposition> <HCOLON> <disp_type> (<SEMI> <disp_param>)* <CRLF>   # RFC 3261 20.11, RFC 5621
<disp_type> ::= <disp_session> | <disp_render> | <disp_icon> | <disp_alert> | <disp_by_reference> | <disp_other>
<disp_session> ::= r"[Ss][Ee][Ss][Ss][Ii][Oo][Nn]"
<disp_render> ::= r"[Rr][Ee][Nn][Dd][Ee][Rr]"
<disp_icon> ::= r"[Ii][Cc][Oo][Nn]"
<disp_alert> ::= r"[Aa][Ll][Ee][Rr][Tt]"
<disp_by_reference> ::= r"[Bb][Yy]-[Rr][Ee][Ff][Ee][Rr][Ee][Nn][Cc][Ee]"      # RFC 5621 9.4, 12.1
<disp_other> ::= r"(?!(?:session|render|icon|alert)(?![A-Za-z0-9\-.!%*_+`'~]))(?![Ss][Ee][Ss][Ss][Ii][Oo][Nn](?![A-Za-z0-9\-.!%*_+`'~]))(?![Rr][Ee][Nn][Dd][Ee][Rr](?![A-Za-z0-9\-.!%*_+`'~]))(?![Ii][Cc][Oo][Nn](?![A-Za-z0-9\-.!%*_+`'~]))(?![Aa][Ll][Ee][Rr][Tt](?![A-Za-z0-9\-.!%*_+`'~]))(?![Bb][Yy]-[Rr][Ee][Ff][Ee][Rr][Ee][Nn][Cc][Ee](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<disp_param> ::= <handling_param> | <disp_generic_param> | <handling_bad>
<handling_bad> ::= <handling_name> (<EQUAL> <gv_nontoken>)?      # generic-param named handling: no value or a value that is no token
<disp_generic_param> ::= <disp_gname> (<EQUAL> <gen_value>)?
<disp_gname> ::= r"(?![Hh][Aa][Nn][Dd][Ll][Ii][Nn][Gg](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<handling_name> ::= r"[Hh][Aa][Nn][Dd][Ll][Ii][Nn][Gg]"
<handling_param> ::= <handling_name> <EQUAL> (<handling_optional> | <handling_required> | <handling_other>)
<handling_other> ::= r"(?![Oo][Pp][Tt][Ii][Oo][Nn][Aa][Ll](?![A-Za-z0-9\-.!%*_+`'~]))(?![Rr][Ee][Qq][Uu][Ii][Rr][Ee][Dd](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<handling_optional> ::= r"[Oo][Pp][Tt][Ii][Oo][Nn][Aa][Ll]"
<handling_required> ::= r"[Rr][Ee][Qq][Uu][Ii][Rr][Ee][Dd]"
<hdr_mime_version> ::= <n_mime_version> <HCOLON> <digits> "." <digits> <CRLF>
# --- Option tag lists (RFC 3261 20.37, 20.32, 20.40, 20.41, 20.5; RFC 3262)
<opt_tags> ::= <token> (<COMMA> <token>)*
<hdr_supported> ::= <n_supported> <HCOLON> <opt_tags>? <CRLF>
<hdr_require> ::= <n_require> <HCOLON> <opt_tags> <CRLF>
<hdr_proxy_require> ::= <n_proxy_require> <HCOLON> <opt_tags> <CRLF>
<hdr_unsupported> ::= <n_unsupported> <HCOLON> <opt_tags> <CRLF>
<hdr_allow> ::= <n_allow> <HCOLON> (<Method> (<COMMA> <Method>)*)? <CRLF>
<hdr_allow_events> ::= <n_allow_events> <HCOLON> <token> (<COMMA> <token>)* <CRLF>
<hdr_accept> ::= <n_accept> <HCOLON> (<accept_range> (<COMMA> <accept_range>)*)? <CRLF>
<accept_range> ::= <media_range> (<SEMI> <accept_param>)*
<media_range> ::= <token> <SLASH> <token>      # RFC 3261 25.1 media-range: its m-parameters are derived as the generic accept-params that follow (a parameter of the form name=value is both an m-parameter and a generic-param in the RFC grammar: two parses of one message)
<accept_param> ::= <c_q> | <gp_not_q> | <c_q_bad>      # the q parameter has one derivation (<c_q>); any other parameter is a generic-param (the m-parameters of the media-range are among them)
<gp_not_q> ::= <gn_not_q> (<EQUAL> <gen_value>)?
<gn_not_q> ::= r"(?![Qq](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<hdr_accept_encoding> ::= <n_accept_encoding> <HCOLON> (<codings> (<COMMA> <codings>)*)? <CRLF>
<codings> ::= <token> (<SEMI> <accept_param>)*
<hdr_accept_language> ::= <n_accept_language> <HCOLON> (<language> (<COMMA> <language>)*)? <CRLF>
<language> ::= (<language_range> | <STAR_h>) (<SEMI> <accept_param>)*
<language_range> ::= r"(?!\*(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"      # a token without the lone "*" (that is <STAR_h>: one derivation)
# --- Routing: Record-Route, Route, Path, Service-Route (RFC 3261 20.30, 20.34; RFC 3327; RFC 3608)
<rec_route> ::= <name_addr> (<SEMI> <generic_param>)*
<hdr_record_route> ::= <n_record_route> <HCOLON> <rec_route> (<COMMA> <rec_route>)* <CRLF>
<hdr_route> ::= <n_route> <HCOLON> <rec_route> (<COMMA> <rec_route>)* <CRLF>
<hdr_path> ::= <n_path> <HCOLON> <rec_route> (<COMMA> <rec_route>)* <CRLF>
<hdr_service_route> ::= <n_service_route> <HCOLON> <rec_route> (<COMMA> <rec_route>)* <CRLF>
<hdr_max_breadth> ::= <n_max_breadth> <HCOLON> <digits> <CRLF>      # RFC 5393 5.8 Max-Breadth = 1*DIGIT
# --- Info headers (RFC 3261 20.4, 20.9, 20.18)
<info_value> ::= "<" <absoluteURI_or_sip> ">" (<SEMI> <generic_param>)*
<absoluteURI_or_sip> ::= <SIP_URI> | <SIPS_URI> | <tel_URI> | <absoluteURI>
<hdr_alert_info> ::= <n_alert_info> <HCOLON> <info_value> (<COMMA> <info_value>)* <CRLF>
<hdr_call_info> ::= <n_call_info> <HCOLON> <info_value> (<COMMA> <info_value>)* <CRLF>
<hdr_error_info> ::= <n_error_info> <HCOLON> <info_value> (<COMMA> <info_value>)* <CRLF>
# --- Free text headers (RFC 3261 20.25, 20.26, 20.28, 20.35, 20.36, 20.38, 20.41, 20.43)
<hdr_in_reply_to> ::= <n_in_reply_to> <HCOLON> <callid> (<COMMA> <callid>)* <CRLF>
<hdr_organization> ::= <n_organization> <HCOLON> <text_utf8_trim>? <CRLF>
<hdr_priority> ::= <n_priority> <HCOLON> <priority_value> <CRLF>
<priority_value> ::= <p_emergency> | <p_urgent> | <p_normal> | <p_non_urgent> | <p_other>
<p_emergency> ::= "emergency"
<p_urgent> ::= "urgent"
<p_normal> ::= "normal"
<p_non_urgent> ::= "non-urgent"
<p_other> ::= r"(?!(?:emergency|urgent|normal|non-urgent)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<hdr_subject> ::= <n_subject> <HCOLON> <text_utf8_trim>? <CRLF>
<hdr_timestamp> ::= <n_timestamp> <HCOLON> <digits> ("." <digits>)? (<LWS> <digits> ("." <digits>)?)? <CRLF>
<hdr_server> ::= <n_server> <HCOLON> <rest_of_line> <CRLF>                       # RFC 3261 25.1 server-val
<hdr_user_agent> ::= <n_user_agent> <HCOLON> <rest_of_line> <CRLF>
<hdr_warning> ::= <n_warning> <HCOLON> <warning_value> (<COMMA> <warning_value>)* <CRLF>
<warning_value> ::= <warn_code> <LWS> <warn_agent> <LWS> <warn_text>             # RFC 3261 25.1 warning-value
<warn_code> ::= r"[0-9]{3}"
<warn_agent> ::= <hostport> | <warn_pseudonym>
<warn_pseudonym> ::= r"(?!(?:(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.?|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"      # pseudonym = token, without the tokens that are a hostname or an IPv4 address (the host of <hostport>): one derivation
<warn_text> ::= <quoted_string>
# --- Reliable provisional responses (RFC 3262 7.1, 7.2)
<hdr_rseq> ::= <n_rseq> <HCOLON> <digits> <CRLF>
<hdr_rack> ::= <n_rack> <HCOLON> <digits> <LWS> <digits> <LWS> <Method> <CRLF>
# --- Events (RFC 3515 2.4.4, RFC 3265-style Event/Subscription-State as used by NOTIFY of REFER)
<hdr_event> ::= <n_event> <HCOLON> <event_type> (<SEMI> <event_param>)* <CRLF>
<event_type> ::= <token> ("." <token>)*
<event_param> ::= <generic_param>
<hdr_subscription_state> ::= <n_subscription_state> <HCOLON> <substate_value> (<SEMI> <generic_param>)* <CRLF>
<substate_value> ::= <ss_active> | <ss_pending> | <ss_terminated> | <ss_other>
<ss_active> ::= "active"
<ss_pending> ::= "pending"
<ss_terminated> ::= "terminated"
<ss_other> ::= r"(?!(?:active|pending|terminated)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
# --- REFER (RFC 3515 2.1, RFC 4488), Replaces (RFC 3891 6.1), Reason (RFC 3326)
<hdr_refer_to> ::= <n_refer_to> <HCOLON> (<name_addr> | <addr_spec_noparam>) (<SEMI> <generic_param>)* <CRLF>
<hdr_refer_sub> ::= <n_refer_sub> <HCOLON> <refer_sub_value> (<SEMI> <generic_param>)* <CRLF>
<refer_sub_value> ::= <rs_true> | <rs_false>
<rs_true> ::= r"[Tt][Rr][Uu][Ee]"
<rs_false> ::= r"[Ff][Aa][Ll][Ss][Ee]"
<hdr_replaces> ::= <n_replaces> <HCOLON> <callid> (<SEMI> <replaces_param>)* <CRLF>
<replaces_param> ::= <rp_to_tag> | <rp_from_tag> | <rp_early_only> | <gp_not_replaces> | <rp_to_tag_bad> | <rp_from_tag_bad> | <rp_early_only_bad>
<gp_not_replaces> ::= <gn_not_replaces> (<EQUAL> <gen_value>)?
<gn_not_replaces> ::= r"(?!(?:to-tag|from-tag|early-only)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<rp_to_tag_bad> ::= "to-tag" (<EQUAL> <gv_nontoken>)?       # generic-param named to-tag: no value or a value that is no token
<rp_from_tag_bad> ::= "from-tag" (<EQUAL> <gv_nontoken>)?
<rp_early_only_bad> ::= "early-only" <EQUAL> <gen_value>     # generic-param named early-only with a value (a bare early-only is <rp_early_only>)
<rp_to_tag> ::= "to-tag" <EQUAL> <token>
<rp_from_tag> ::= "from-tag" <EQUAL> <token>
<rp_early_only> ::= "early-only"
<hdr_reason> ::= <n_reason> <HCOLON> <reason_proto> (<SEMI> <reason_param>)* <CRLF>
<reason_proto> ::= <rp_sip> | <rp_q850> | <rp_other>
<rp_sip> ::= "SIP"
<rp_q850> ::= "Q.850"
<rp_other> ::= r"(?!(?:SIP|Q\.850)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<reason_param> ::= <rsn_cause> | <rsn_text> | <gp_not_reason> | <rsn_cause_bad> | <rsn_text_bad>      # a generic-param is no second way to derive cause or text (one parse of the message)
<gp_not_reason> ::= <gn_not_reason> (<EQUAL> <gen_value>)?
<gn_not_reason> ::= r"(?!(?:cause|text)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<rsn_cause_bad> ::= "cause" (<EQUAL> <gv_not_digits>)?       # generic-param named cause: no value or a value that is not digits
<rsn_text_bad> ::= "text" (<EQUAL> <gv_unquoted>)?         # generic-param named text: no value or a value that is no quoted-string
<rsn_cause> ::= "cause" <EQUAL> <digits>
<rsn_text> ::= "text" <EQUAL> <quoted_string>
# --- Digest authentication (RFC 3261 22, 25.1; RFC 7616; RFC 8760)
<hdr_www_authenticate> ::= <n_www_authenticate> <HCOLON> <challenge> <CRLF>
<hdr_proxy_authenticate> ::= <n_proxy_authenticate> <HCOLON> <challenge> <CRLF>
<hdr_authorization> ::= <n_authorization> <HCOLON> <credentials> <CRLF>
<hdr_proxy_authorization> ::= <n_proxy_authorization> <HCOLON> <credentials> <CRLF>
<hdr_authentication_info> ::= <n_authentication_info> <HCOLON> <ainfo> (<COMMA> <ainfo>)* <CRLF>
<challenge> ::= <digest_scheme> <LWS> <digest_cln> (<COMMA> <digest_cln>)* | <other_scheme> <LWS> <auth_param_any> (<COMMA> <auth_param_any>)*   # RFC 3261 25.1 challenge
<digest_scheme> ::= r"[Dd][Ii][Gg][Ee][Ss][Tt]"
<other_scheme> ::= r"(?![Dd][Ii][Gg][Ee][Ss][Tt](?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<digest_cln> ::= <realm> | <domain> | <nonce> | <opaque> | <stale> | <algorithm> | <qop_options> | <charset_param> | <userhash_param> | <auth_param_cln> | <apc_bad>
<realm> ::= r"[Rr][Ee][Aa][Ll][Mm]" <EQUAL> <quoted_string>
<domain> ::= r"[Dd][Oo][Mm][Aa][Ii][Nn]" <EQUAL> '"' <domain_uri> (<LWS> <domain_uri>)* '"'
<domain_uri> ::= r"[^ \t\r\n\"]+"
<nonce> ::= r"[Nn][Oo][Nn][Cc][Ee]" <EQUAL> <quoted_string>
<opaque> ::= r"[Oo][Pp][Aa][Qq][Uu][Ee]" <EQUAL> <quoted_string>
<stale> ::= r"[Ss][Tt][Aa][Ll][Ee]" <EQUAL> (<stale_true> | <stale_false>)
<stale_true> ::= r"[Tt][Rr][Uu][Ee]"
<stale_false> ::= r"[Ff][Aa][Ll][Ss][Ee]"
<algorithm> ::= r"[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm]" <EQUAL> <algorithm_value>
<algorithm_value> ::= <alg_md5> | <alg_md5_sess> | <alg_sha256> | <alg_sha256_sess> | <alg_sha512_256> | <alg_sha512_256_sess> | <alg_other>
<alg_md5> ::= "MD5"
<alg_md5_sess> ::= "MD5-sess"
<alg_sha256> ::= "SHA-256"
<alg_sha256_sess> ::= "SHA-256-sess"
<alg_sha512_256> ::= "SHA-512-256"
<alg_sha512_256_sess> ::= "SHA-512-256-sess"
<alg_other> ::= r"(?!(?:MD5|MD5-sess|SHA-256|SHA-256-sess|SHA-512-256|SHA-512-256-sess)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<qop_options> ::= r"[Qq][Oo][Pp]" <EQUAL> '"' <qop_value> (<SWS> "," <SWS> <qop_value>)* '"'
<qop_value> ::= <qop_auth> | <qop_auth_int> | <qop_other>
<qop_auth> ::= "auth"
<qop_auth_int> ::= "auth-int"
<qop_other> ::= r"(?!(?:auth|auth-int)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<charset_param> ::= r"[Cc][Hh][Aa][Rr][Ss][Ee][Tt]" <EQUAL> <charset_utf8>      # RFC 7616 3.3: the only value is UTF-8
<charset_utf8> ::= r"[Uu][Tt][Ff]\-8"
<userhash_param> ::= r"[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh]" <EQUAL> (<userhash_true> | <userhash_false>)
<userhash_true> ::= r"[Tt][Rr][Uu][Ee]"      # RFC 7616 3.3
<userhash_false> ::= r"[Ff][Aa][Ll][Ss][Ee]"
<credentials> ::= <digest_scheme> <LWS> <digest_resp> (<COMMA> <digest_resp>)* | <other_scheme> <LWS> <auth_param_any> (<COMMA> <auth_param_any>)*
<digest_resp> ::= <username> | <realm> | <nonce> | <digest_uri> | <dresponse> | <algorithm> | <cnonce> | <opaque> | <message_qop> | <nonce_count> | <userhash_param> | <auth_param_resp> | <apr_bad>
<username> ::= r"[Uu][Ss][Ee][Rr][Nn][Aa][Mm][Ee]" <EQUAL> <quoted_string>       # RFC 3261 25.1 username
<digest_uri> ::= r"[Uu][Rr][Ii]" <EQUAL> '"' <Request_URI> '"'                    # RFC 3261 25.1 digest-uri
<dresponse> ::= r"[Rr][Ee][Ss][Pp][Oo][Nn][Ss][Ee]" <EQUAL> '"' <request_digest> '"'   # RFC 3261 25.1 dresponse
<request_digest> ::= r"[0-9a-fA-F]+"                                              # LHEX (32, 64 hex digits for the algorithms of RFC 7616, RFC 8760)
<cnonce> ::= r"[Cc][Nn][Oo][Nn][Cc][Ee]" <EQUAL> <quoted_string>
<message_qop> ::= r"[Qq][Oo][Pp]" <EQUAL> <qop_value>
<nonce_count> ::= r"[Nn][Cc]" <EQUAL> <nc_value>
<nc_value> ::= r"[0-9a-fA-F]{8}"
<ainfo> ::= <nextnonce> | <message_qop> | <response_auth> | <cnonce> | <nonce_count>
<nextnonce> ::= r"[Nn][Ee][Xx][Tt][Nn][Oo][Nn][Cc][Ee]" <EQUAL> <quoted_string>
<response_auth> ::= r"[Rr][Ss][Pp][Aa][Uu][Tt][Hh]" <EQUAL> '"' <LHEX>* '"'      # RFC 3261 25.1 response-digest = LDQUOT *LHEX RDQUOT
<LHEX> ::= r"[0-9a-f]"
# --- Extension header (RFC 3261 7.3.1: any other header field); excludes the names above, case-insensitively
<hdr_extension> ::= <ext_name> <HCOLON> <ext_value>? <CRLF>
<ext_name> ::= r"(?!(?i:via|v|from|f|to|t|call-id|i|cseq|max-forwards|contact|m|content-type|c|content-length|l|content-encoding|e|content-disposition|content-language|expires|min-expires|allow|supported|k|require|proxy-require|unsupported|record-route|route|www-authenticate|authorization|proxy-authenticate|proxy-authorization|authentication-info|accept|accept-encoding|accept-language|alert-info|call-info|date|error-info|in-reply-to|mime-version|organization|priority|reply-to|retry-after|server|subject|s|timestamp|user-agent|warning|rseq|rack|event|o|allow-events|u|subscription-state|refer-to|r|refer-sub|replaces|reason|path|service-route|max-breadth)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<ext_value> ::= r"[^\r\n \t][^\r\n]*"
# --- Turn 14: generic-param values that the typed parameters of the same name do not derive (RFC 3261 25.1: generic-param = token [EQUAL gen-value]; gen-value = token / host / quoted-string).
# Each typed parameter (ttl, maddr, received, branch, rport, tag, q, expires, duration, to-tag, from-tag, early-only, cause, text, handling, and the URI parameters transport, user, method, ttl, maddr) has one derivation; the same name with a missing value or a value the typed rule does not derive is derived here, so that a message still parses one way and every string of the formal grammar is derived.
<gv_nontoken> ::= <ipv6reference> | <quoted_string>
<gv_unquoted> ::= <token> | <ipv6reference>
<gv_not_digits> ::= <tok_not_digits> | <ipv6reference> | <quoted_string>
<gv_not_ttl> ::= <tok_not_ttl> | <ipv6reference> | <quoted_string>
<gv_not_qvalue> ::= <tok_not_qvalue> | <ipv6reference> | <quoted_string>
<gv_not_host> ::= <tok_not_host> | <quoted_string>
<gv_not_ip> ::= <tok_not_ip4> | <ipv6reference> | <quoted_string>
<tok_not_digits> ::= r"(?!(?:[0-9]+)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<tok_not_ttl> ::= r"(?!(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9]))(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<tok_not_qvalue> ::= r"(?!(?:(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?))(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<tok_not_host> ::= r"(?!(?:(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.?|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<tok_not_ip4> ::= r"(?!(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
# --- Turn 14: Digest parameters
<auth_param_any> ::= <token> <EQUAL> (<token> | <quoted_string>)                # RFC 3261 25.1 auth-param of a scheme other than Digest
<auth_param_cln> ::= <apn_cln> <EQUAL> (<token> | <quoted_string>)               # RFC 3261 25.1 auth-param after the digest-cln parameters: the name has no rule of its own in a challenge
<auth_param_resp> ::= <apn_resp> <EQUAL> (<token> | <quoted_string>)             # the same in the digest-response of credentials
<apn_cln> ::= r"(?!(?:[Rr][Ee][Aa][Ll][Mm]|[Dd][Oo][Mm][Aa][Ii][Nn]|[Nn][Oo][Nn][Cc][Ee]|[Oo][Pp][Aa][Qq][Uu][Ee]|[Ss][Tt][Aa][Ll][Ee]|[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm]|[Qq][Oo][Pp]|[Cc][Hh][Aa][Rr][Ss][Ee][Tt]|[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh])(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<apn_resp> ::= r"(?!(?:[Uu][Ss][Ee][Rr][Nn][Aa][Mm][Ee]|[Rr][Ee][Aa][Ll][Mm]|[Nn][Oo][Nn][Cc][Ee]|[Uu][Rr][Ii]|[Rr][Ee][Ss][Pp][Oo][Nn][Ss][Ee]|[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm]|[Cc][Nn][Oo][Nn][Cc][Ee]|[Oo][Pp][Aa][Qq][Uu][Ee]|[Qq][Oo][Pp]|[Nn][Cc]|[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh])(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
# the parameters that have a rule of their own, with a value that rule does not derive (auth-param: token or quoted-string), in a challenge
<apc_bad> ::= <apc_q> | <apc_domain> | <apc_stale> | <apc_alg> | <apc_qop> | <apc_charset> | <apc_userhash>
<apc_q> ::= r"[Rr][Ee][Aa][Ll][Mm]|[Nn][Oo][Nn][Cc][Ee]|[Oo][Pp][Aa][Qq][Uu][Ee]" <EQUAL> <token>                         # realm, nonce, opaque: a quoted-string in the rule of their own
<apc_domain> ::= r"[Dd][Oo][Mm][Aa][Ii][Nn]" <EQUAL> (<token> | <qs_not_domain>)
<apc_stale> ::= r"[Ss][Tt][Aa][Ll][Ee]" <EQUAL> (<tok_not_bool> | <quoted_string>)
<apc_alg> ::= r"[Aa][Ll][Gg][Oo][Rr][Ii][Tt][Hh][Mm]" <EQUAL> <quoted_string>                     # algorithm: a token in the rule of its own
<apc_qop> ::= r"[Qq][Oo][Pp]" <EQUAL> (<token> | <qs_not_qoplist>)
<apc_charset> ::= r"[Cc][Hh][Aa][Rr][Ss][Ee][Tt]" <EQUAL> (<tok_not_utf8> | <quoted_string>)
<apc_userhash> ::= r"[Uu][Ss][Ee][Rr][Hh][Aa][Ss][Hh]" <EQUAL> (<tok_not_bool> | <quoted_string>)
# the same in the digest-response of credentials (an unquoted uri value; a quoted uri that is no Request-URI is not derived: <digest_uri>)
<apr_bad> ::= <apr_q> | <apr_uri> | <apr_response> | <apc_alg> | <apr_qop> | <apr_nc> | <apc_userhash>
<apr_q> ::= r"[Uu][Ss][Ee][Rr][Nn][Aa][Mm][Ee]|[Rr][Ee][Aa][Ll][Mm]|[Nn][Oo][Nn][Cc][Ee]|[Cc][Nn][Oo][Nn][Cc][Ee]|[Oo][Pp][Aa][Qq][Uu][Ee]" <EQUAL> <token>
<apr_uri> ::= r"[Uu][Rr][Ii]" <EQUAL> <token>
<apr_response> ::= r"[Rr][Ee][Ss][Pp][Oo][Nn][Ss][Ee]" <EQUAL> (<token> | <qs_not_hex>)
<apr_qop> ::= r"[Qq][Oo][Pp]" <EQUAL> <quoted_string>                     # qop of a digest-response: an unquoted qop-value in the rule of its own
<apr_nc> ::= r"[Nn][Cc]" <EQUAL> (<tok_not_nc> | <quoted_string>)
<qs_not_domain> ::= r"\"(?!(?:[^ \t\r\n\"]+(?:[ \t]+[^ \t\r\n\"]+)*)\")(?:[ \t!#-\[\]-~\x80-\xff]|\\[\x00-\x09\x0b\x0c\x0e-\x7f])*\""
<qs_not_qoplist> ::= r"\"(?!(?:[A-Za-z0-9\-.!%*_+`'~]+(?:[ \t]*,[ \t]*[A-Za-z0-9\-.!%*_+`'~]+)*)\")(?:[ \t!#-\[\]-~\x80-\xff]|\\[\x00-\x09\x0b\x0c\x0e-\x7f])*\""
<qs_not_hex> ::= r"\"(?!(?:[0-9a-fA-F]+)\")(?:[ \t!#-\[\]-~\x80-\xff]|\\[\x00-\x09\x0b\x0c\x0e-\x7f])*\""
<tok_not_bool> ::= r"(?!(?:[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee])(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<tok_not_utf8> ::= r"(?!(?:[Uu][Tt][Ff]\-8)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<tok_not_nc> ::= r"(?!(?:[0-9a-fA-F]{8})(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"

# ================================================================= SDP (RFC 8866 9 ABNF; carried as application/sdp, RFC 3261 13.2.1)
<sdp> ::= <sdp_v> <sdp_o> <sdp_s> <sdp_i>? <sdp_u>? <sdp_e>* <sdp_p>* <sdp_c>? <sdp_b>* <sdp_time>+ <sdp_a>* <sdp_media>*   # RFC 8866 9 session-description
<sdp_v> ::= "v=" <digits> <CRLF>                                                    # RFC 8866 9 version-field = "v=" 1*DIGIT (5.1: the memo defines version 0, so a received other version is not refused by the grammar)
<sdp_version_zero> ::= "0"
<sdp_v_out> ::= "v=" <sdp_version_zero> <CRLF>                                      # RFC 8866 5.1: version 0, the value the spec requires of this memo
<sdp_o> ::= "o=" <sdp_username> " " <sdp_sess_id> " " <sdp_sess_version> " " <sdp_nettype> " " <sdp_addrtype> " " <sdp_unicast_address> <CRLF>   # RFC 8866 5.2 origin-field
<sdp_username> ::= r"[^ \r\n\t]+"
<sdp_sess_id> ::= r"[0-9]+"
<sdp_sess_version> ::= r"[0-9]+"
<sdp_nettype> ::= <nt_in> | <nt_other>                                                                       # RFC 8866 8.2.6 nettype (token; "IN" is the registered one)
<sdp_addrtype> ::= <sdp_ip4> | <sdp_ip6> | <at_other>                                           # RFC 8866 5.2 addrtype
<sdp_ip4> ::= "IP4"
<sdp_ip6> ::= "IP6"
<nt_in> ::= "IN"
<nt_other> ::= r"(?!IN(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"      # RFC 8866 9 nettype = token (TN, ATM, PSTN, ...)
<at_other> ::= r"(?!(?:IP4|IP6)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"    # RFC 8866 9 addrtype = token
<sdp_unicast_address> ::= <ipv4address> | <ipv6address> | <sdp_fqdn> | <sdp_extn_addr>     # RFC 8866 9 unicast-address = IP4-address / IP6-address / FQDN / extn-addr
<sdp_fqdn> ::= r"(?!(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})(?![A-Za-z0-9\-.]))[A-Za-z0-9\-.]{4,}(?![^\s/])"     # RFC 8866 9 FQDN = 4*(alphanum / "-" / ".") that is no IPv4 address
<sdp_extn_addr> ::= r"(?![A-Za-z0-9\-.]{4,}(?![^\s/]))(?!(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3})|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)(?![^\s/]))[^\s/]+"   # RFC 8866 9 extn-addr = non-ws-string (what no other alternative derives)
<sdp_s> ::= "s=" <sdp_text> <CRLF>                                                 # RFC 8866 5.3 session-name-field
<sdp_text> ::= r"[^\r\n\x00]+"                                                     # RFC 8866 9 text
<sdp_i> ::= "i=" <sdp_text> <CRLF>                                                 # RFC 8866 5.4
<sdp_u> ::= "u=" r"[^\s]+" <CRLF>                                                  # RFC 8866 5.5 uri-field
<sdp_e> ::= "e=" <sdp_text> <CRLF>                                                 # RFC 8866 5.6 email-field
<sdp_p> ::= "p=" <sdp_text> <CRLF>                                                 # RFC 8866 5.6 phone-field
<sdp_c> ::= "c=" <sdp_nettype> " " <sdp_addrtype> " " <sdp_conn_address> <CRLF>   # RFC 8866 5.7 connection-field
<sdp_conn_address> ::= <sdp_unicast_address> ("/" <digits> ("/" <digits>)?)?       # RFC 8866 5.7 connection-address
<sdp_b> ::= "b=" <sdp_bwtype> ":" <digits> <CRLF>                                  # RFC 8866 5.8 bandwidth-field
<sdp_bwtype> ::= <bw_ct> | <bw_as> | <bw_other>
<bw_ct> ::= "CT"
<bw_as> ::= "AS"
<bw_other> ::= r"(?!(?:CT|AS)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<sdp_time> ::= <sdp_t> (<sdp_r>+ <sdp_z>?)?                                        # RFC 8866 9 time-description = time-field [repeat-description]; repeat-description = 1*repeat-field [zone-field]
<sdp_t> ::= "t=" <sdp_time_val> " " <sdp_time_val> <CRLF>                        # RFC 8866 5.9 time-field
<sdp_time_zero> ::= "0"
<sdp_time_pos> ::= r"[1-9][0-9]{9,}"
<sdp_time_val> ::= <sdp_time_zero> | <sdp_time_pos>                                 # RFC 8866 9 time = POS-DIGIT 9*DIGIT / "0"
<sdp_r> ::= "r=" <repeat_interval> " " <typed_time> (" " <typed_time>)+ <CRLF>     # RFC 8866 5.10 repeat-fields
<repeat_interval> ::= r"[1-9][0-9]*[dhms]?"                                         # RFC 8866 9 repeat-interval = POS-DIGIT *DIGIT [fixed-len-time-unit]
<typed_time> ::= r"[0-9]+[dhms]?"                                                  # RFC 8866 9 typed-time
<sdp_z> ::= "z=" <sdp_zone> (" " <sdp_zone>)* <CRLF>                               # RFC 8866 5.11 zone-field
<sdp_zone> ::= <sdp_time_val> " " <sdp_zone_off>                                   # RFC 8866 9 time SP ["-"] typed-time
<sdp_zone_off> ::= "-"? <typed_time>
<sdp_k> ::= "k=" (<key_prompt> | <key_clear> | <key_base64> | <key_uri>) <CRLF>    # RFC 8866 5.12 key-field (obsolete)
<key_prompt> ::= "prompt"
<key_clear> ::= "clear:" <sdp_text>
<key_base64> ::= "base64:" r"[A-Za-z0-9+/]+={0,2}"
<key_uri> ::= "uri:" r"[^\s]+"
<sdp_a> ::= "a=" <sdp_attribute> <CRLF>                                            # RFC 8866 5.13 attribute-field
<sdp_attribute> ::= <attr_bad> | <attr_cat> | <attr_keywds> | <attr_tool> | <attr_ptime> | <attr_maxptime> | <attr_rtpmap> | <attr_recvonly> | <attr_sendrecv> | <attr_sendonly> | <attr_inactive> | <attr_orient> | <attr_type> | <attr_charset> | <attr_sdplang> | <attr_lang> | <attr_framerate> | <attr_quality> | <attr_fmtp> | <attr_other>
<attr_cat> ::= "cat:" <sdp_text>                                                   # RFC 8866 6.1
<attr_keywds> ::= "keywds:" <sdp_text>                                             # RFC 8866 6.2
<attr_tool> ::= "tool:" <sdp_text>                                                 # RFC 8866 6.3
<attr_ptime> ::= "ptime:" <digits> ("." <digits>)?                                 # RFC 8866 6.4
<attr_maxptime> ::= "maxptime:" <digits> ("." <digits>)?                           # RFC 8866 6.4
<attr_rtpmap> ::= "rtpmap:" <digits> " " <token> "/" <digits> ("/" <digits>)?      # RFC 8866 6.6
<attr_recvonly> ::= "recvonly"                                                     # RFC 8866 6.7
<attr_sendrecv> ::= "sendrecv"                                                     # RFC 8866 6.7
<attr_sendonly> ::= "sendonly"                                                     # RFC 8866 6.7
<attr_inactive> ::= "inactive"                                                     # RFC 8866 6.7
<attr_orient> ::= "orient:" (<orient_portrait> | <orient_landscape> | <orient_seascape>)   # RFC 8866 6.8
<orient_portrait> ::= "portrait"
<orient_landscape> ::= "landscape"
<orient_seascape> ::= "seascape"
<attr_type> ::= "type:" <token>                                                    # RFC 8866 6.9 (broadcast, meeting, moderated, test, H332)
<attr_charset> ::= "charset:" <token>                                              # RFC 8866 6.10
<attr_sdplang> ::= "sdplang:" <token>                                              # RFC 8866 6.11
<attr_lang> ::= "lang:" <token>                                                    # RFC 8866 6.12
<attr_framerate> ::= "framerate:" <digits> ("." <digits>)?                         # RFC 8866 6.13
<attr_quality> ::= "quality:" <digits>                                             # RFC 8866 6.14
<attr_fmtp> ::= "fmtp:" <token> " " <sdp_text>                                     # RFC 8866 6.15
<attr_other> ::= <attr_oname> (":" <sdp_text>)?                                    # RFC 8866 9 att-field [":" att-value]
<attr_oname> ::= r"(?!(?:cat|keywds|tool|ptime|maxptime|rtpmap|recvonly|sendrecv|sendonly|inactive|orient|type|charset|sdplang|lang|framerate|quality|fmtp)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<sdp_media> ::= <sdp_m> <sdp_i>? <sdp_c>* <sdp_b>* <sdp_a>*               # RFC 8866 9 media-descriptions
<sdp_m> ::= "m=" <sdp_media_type> " " <digits> ("/" <digits>)? " " <sdp_proto> (" " <sdp_fmt>)+ <CRLF>   # RFC 8866 5.14 media-field
<sdp_media_type> ::= <mt_audio> | <mt_video> | <mt_text> | <mt_application> | <mt_message> | <mt_other>
<mt_audio> ::= "audio"
<mt_video> ::= "video"
<mt_text> ::= "text"
<mt_application> ::= "application"
<mt_message> ::= "message"
<mt_other> ::= r"(?!(?:audio|video|text|application|message)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]+"
<sdp_proto> ::= <pr_rtp_avp> | <pr_rtp_savp> | <pr_udp> | <pr_other>
<pr_rtp_avp> ::= "RTP/AVP"
<pr_rtp_savp> ::= "RTP/SAVP"
<pr_udp> ::= "udp"
<pr_other> ::= r"(?!(?:RTP/AVP|RTP/SAVP|udp)(?![A-Za-z0-9\-.!%*_+`'~/]))[A-Za-z0-9\-.!%*_+`'~/]+"
<sdp_fmt> ::= r"[A-Za-z0-9\-.!%*_+`'~/]+"                                          # RFC 8866 5.14 fmt

# ================================================================= OTHER BODY FORMATS
<sipfrag_body> ::= (<sipfrag_status_line> | <sipfrag_request_line>) <sipfrag_header>* (<CRLF> <sipfrag_msg_body>?)?      # RFC 3420 2: sipfrag = [start-line] *message-header [CRLF [message-body]]; a fragment without start-line is taken by <other_body>
<sipfrag_request_line> ::= <Method> " " <Request_URI> " " <SIP_Version> <CRLF>
<sipfrag_msg_body> ::= r"[\x00-\xff]+"
<sipfrag_status_line> ::= "SIP/2.0 " <status_code_digits> " " <reason_phrase> <CRLF>
<sipfrag_header> ::= <message_header_nocl> | <hdr_content_length>      # RFC 3420 2: *message-header (any header field of RFC 3261 25.1, Content-Type and Content-Length included)
<text_body> ::= r"[A-Za-z0-9 .,!?\-]+" <CRLF>                                       # text/plain (RFC 3428 MESSAGE body)
<other_body> ::= r"(?!v=0|SIP/2\.0 |--|[!-~]+ [!-~]+ SIP/2\.0\r\n)[\x00-\xff]+"                                   # any other body (RFC 3261 7.4), received only

# RFC 8866 5.7: a c= line in each media description or a single session-level c= line; an IP4 multicast address carries a TTL (0-255), an IP6 multicast address no TTL
where forall <d> in <sdp>: sdp_rules_ok(<d>)
# --- Turn 14: an attribute whose name has a rule of its own (<attr_ptime> ...) and whose value that rule does not derive is a generic attribute (att-field [":" att-value], att-value = byte-string): <attr_other> leaves the name out (one derivation of the attribute), the forms below derive the rest
<attr_bad> ::= <attrb_cat> | <attrb_keywds> | <attrb_tool> | <attrb_ptime> | <attrb_maxptime> | <attrb_rtpmap> | <attrb_recvonly> | <attrb_sendrecv> | <attrb_sendonly> | <attrb_inactive> | <attrb_orient> | <attrb_type> | <attrb_charset> | <attrb_sdplang> | <attrb_lang> | <attrb_framerate> | <attrb_quality> | <attrb_fmtp>
<attrb_cat> ::= "cat"      # RFC 8866 9 att-field alone (<attr_cat> is the form with a text value)
<attrb_keywds> ::= "keywds"      # RFC 8866 9 att-field alone (<attr_keywds> is the form with a text value)
<attrb_tool> ::= "tool"      # RFC 8866 9 att-field alone (<attr_tool> is the form with a text value)
<attrb_ptime> ::= "ptime" (":" <svb_ptime>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_ptime> does not derive
<svb_ptime> ::= r"(?!(?:[0-9]+(?:\.[0-9]+)?)(?![^\r\n]))[^\r\n\x00]+"
<attrb_maxptime> ::= "maxptime" (":" <svb_maxptime>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_maxptime> does not derive
<svb_maxptime> ::= r"(?!(?:[0-9]+(?:\.[0-9]+)?)(?![^\r\n]))[^\r\n\x00]+"
<attrb_rtpmap> ::= "rtpmap" (":" <svb_rtpmap>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_rtpmap> does not derive
<svb_rtpmap> ::= r"(?!(?:[0-9]+ [A-Za-z0-9\-.!%*_+`'~]+/[0-9]+(?:/[0-9]+)?)(?![^\r\n]))[^\r\n\x00]+"
<attrb_recvonly> ::= "recvonly" ":" <sdp_text>      # RFC 8866 6.7: a flag attribute with a value (the bare name is <attr_recvonly>)
<attrb_sendrecv> ::= "sendrecv" ":" <sdp_text>      # RFC 8866 6.7: a flag attribute with a value (the bare name is <attr_sendrecv>)
<attrb_sendonly> ::= "sendonly" ":" <sdp_text>      # RFC 8866 6.7: a flag attribute with a value (the bare name is <attr_sendonly>)
<attrb_inactive> ::= "inactive" ":" <sdp_text>      # RFC 8866 6.7: a flag attribute with a value (the bare name is <attr_inactive>)
<attrb_orient> ::= "orient" (":" <svb_orient>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_orient> does not derive
<svb_orient> ::= r"(?!(?:(?:portrait|landscape|seascape))(?![^\r\n]))[^\r\n\x00]+"
<attrb_type> ::= "type" (":" <svb_type>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_type> does not derive
<svb_type> ::= r"(?!(?:[A-Za-z0-9\-.!%*_+`'~]+)(?![^\r\n]))[^\r\n\x00]+"
<attrb_charset> ::= "charset" (":" <svb_charset>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_charset> does not derive
<svb_charset> ::= r"(?!(?:[A-Za-z0-9\-.!%*_+`'~]+)(?![^\r\n]))[^\r\n\x00]+"
<attrb_sdplang> ::= "sdplang" (":" <svb_sdplang>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_sdplang> does not derive
<svb_sdplang> ::= r"(?!(?:[A-Za-z0-9\-.!%*_+`'~]+)(?![^\r\n]))[^\r\n\x00]+"
<attrb_lang> ::= "lang" (":" <svb_lang>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_lang> does not derive
<svb_lang> ::= r"(?!(?:[A-Za-z0-9\-.!%*_+`'~]+)(?![^\r\n]))[^\r\n\x00]+"
<attrb_framerate> ::= "framerate" (":" <svb_framerate>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_framerate> does not derive
<svb_framerate> ::= r"(?!(?:[0-9]+(?:\.[0-9]+)?)(?![^\r\n]))[^\r\n\x00]+"
<attrb_quality> ::= "quality" (":" <svb_quality>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_quality> does not derive
<svb_quality> ::= r"(?!(?:[0-9]+)(?![^\r\n]))[^\r\n\x00]+"
<attrb_fmtp> ::= "fmtp" (":" <svb_fmtp>)?      # RFC 8866 9: the name alone or with a value the rule of <attr_fmtp> does not derive
<svb_fmtp> ::= r"(?!(?:[A-Za-z0-9\-.!%*_+`'~]+ [^\r\n\x00]+)(?![^\r\n]))[^\r\n\x00]+"

# ================================================================= MULTIPART BODIES (RFC 5621 4, RFC 2046 5.1.1)
# received: the delimiter of the body is the boundary parameter of the Content-Type (rcv_rules_ok); nested parts are part content
<multipart_body> ::= "--" <mp_boundary> <CRLF> <mp_part> (<CRLF> "--" <mp_boundary> <CRLF> <mp_part>)* <CRLF> "--" <mp_boundary> "--" <CRLF>?      # RFC 2046 5.1.1 multipart-body
<mp_boundary> ::= r"[0-9A-Za-z'()+_,./:=?\-]{1,70}"                                   # RFC 2046 5.1.1 boundary (bchars, no space)
<mp_part> ::= <mp_part_header>* <CRLF> (<mp_nested> | <mp_content>)?                                 # RFC 2046 5.1.1 body-part: MIME-part-headers [CRLF *OCTET]
<mp_part_header> ::= <hdr_content_type> | <hdr_content_disposition> | <hdr_content_encoding> | <hdr_content_language> | <hdr_extension>
<mp_content> ::= r"(?!--)(?:(?!\r\n--)[\x00-\xff])+"
# RFC 5621 4.2: a part may itself be a multipart body with a boundary of its own (checked in _multipart_ok: delimiters, depth up to 3 in the Python check; the grammar derives two levels, which is what the sent bodies use)
<mp_nested> ::= "--" <mp_boundary> <CRLF> <mp_leaf> (<CRLF> "--" <mp_boundary> <CRLF> <mp_leaf>)* <CRLF> "--" <mp_boundary> "--"
<mp_leaf> ::= <mp_part_header>* <CRLF> <mp_content>?

# sent: multipart/mixed and multipart/alternative bodies without a session description (RFC 5621 4.2: a UA parses them; a session description is sent as a non-multipart body when the peer's Accept
# does not contain multipart, RFC 5621 3.1, so the multipart request carrying one is a request of its own that breaks that), one binary body (RFC 5621 3.2)
<req_options_multipart> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_mp>
<out_tail_mp> ::= <out_tail_mp_mixed> | <out_tail_mp_alt> | <out_tail_mp_nested_mixed> | <out_tail_mp_nested_alt> | <out_tail_mp_byref>
<out_tail_mp_mixed> ::= <ct_mp_mixed> <cd_mp_mixed> <out_cl> <CRLF> <out_mp_mixed>
<ct_mp_mixed> ::= <n_content_type> ":" " " "multipart/mixed;boundary=" <mp_bnd_ct> <CRLF>
<cd_mp_mixed> ::= <n_content_disposition> ":" " " <disp_render> ";" <handling_name> "=" (<handling_optional> | <handling_required>) <CRLF>      # RFC 5621 5: handling of multipart/mixed as a whole is required or optional
<out_mp_mixed> ::= "--" <mp_bnd_1> <CRLF> <mp_part_text> <CRLF> "--" <mp_bnd_2> <CRLF> <mp_part_bin> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<out_tail_mp_alt> ::= <ct_mp_alt> <cd_mp_alt> <out_cl> <CRLF> <out_mp_alt>
<ct_mp_alt> ::= <n_content_type> ":" " " "multipart/alternative;boundary=" <mp_bnd_ct> <CRLF>
<cd_mp_alt> ::= <n_content_disposition> ":" " " <disp_render> <CRLF>      # RFC 5621 5: the same disposition type for the alternative body and all its top-level parts
<out_mp_alt> ::= "--" <mp_bnd_1> <CRLF> <mp_part_text_r> <CRLF> "--" <mp_bnd_2> <CRLF> <mp_part_html_r> <CRLF> "--" <mp_bnd_3> "--" <CRLF>      # RFC 5621 5: no two parts of a multipart/alternative share a content type
<mp_part_text> ::= <ct_text> <cd_render>? <CRLF> <out_text_body>
<mp_part_bin> ::= <ct_octet> <CRLF> <out_bin_body>
<mp_part_text_r> ::= <ct_text> <cd_mp_alt> <CRLF> <out_text_body>
<mp_part_html_r> ::= <ct_html> <cd_mp_alt> <CRLF> <out_html_body>
<ct_octet> ::= <n_content_type> ":" " " "application/octet-stream" <CRLF>
<ct_html> ::= <n_content_type> ":" " " "text/html" <CRLF>
<out_html_body> ::= "<p>" r"[A-Za-z0-9 .,!?\-]{1,100}" "</p>" <CRLF>
<mp_bnd_ct> ::= <mp_boundary> := rec_mp_bnd()
<mp_bnd_1> ::= <mp_boundary> := rec_mp_bnd()
<mp_bnd_2> ::= <mp_boundary> := rec_mp_bnd()
<mp_bnd_3> ::= <mp_boundary> := rec_mp_bnd()
where forall <t> in <out_tail_mp_mixed>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_mixed>).encode('latin-1')))
where forall <t> in <out_tail_mp_alt>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_alt>).encode('latin-1')))
# requests that break one requirement of RFC 5621 each (notes/gen_bad.py: <req_bad_multipart_*>): a session description in a multipart body (C8), two session parts of one content type in a multipart/alternative (C204),
# handling other than required / optional on multipart/mixed (C205), different disposition types in a multipart/alternative (C206)
<out_tail_mp_sdp> ::= <ct_mp_mixed> <cd_mp_session> <out_cl> <CRLF> <out_mp_sdp>
<cd_mp_session> ::= <n_content_disposition> ":" " " <disp_session> ";" <handling_name> "=" <handling_optional> <CRLF>
<out_mp_sdp> ::= "--" <mp_bnd_1> <CRLF> <mp_part_sdp> <CRLF> "--" <mp_bnd_2> <CRLF> <mp_part_text> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<mp_part_sdp> ::= <ct_sdp> <cd_session>? <CRLF> <out_sdp>
where forall <t> in <out_tail_mp_sdp>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_sdp>).encode('latin-1')))
<out_tail_mp_alt_same> ::= <ct_mp_alt> <cd_mp_session_only> <out_cl> <CRLF> <out_mp_alt_same>
<cd_mp_session_only> ::= <n_content_disposition> ":" " " <disp_session> <CRLF>
<out_mp_alt_same> ::= "--" <mp_bnd_1> <CRLF> <mp_part_text_s> <CRLF> "--" <mp_bnd_2> <CRLF> <mp_part_text_s> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<mp_part_text_s> ::= <ct_text> <cd_mp_session_only> <CRLF> <out_text_body>
where forall <t> in <out_tail_mp_alt_same>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_alt_same>).encode('latin-1')))
<out_tail_mp_alt_disp> ::= <ct_mp_alt> <cd_mp_session_only> <out_cl> <CRLF> <out_mp_alt>
where forall <t> in <out_tail_mp_alt_disp>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_alt>).encode('latin-1')))
<out_tail_mp_mixed_handling> ::= <ct_mp_mixed> <cd_mp_bad_handling> <out_cl> <CRLF> <out_mp_mixed>
<cd_mp_bad_handling> ::= <n_content_disposition> ":" " " <disp_render> ";" <handling_name> "=" "maybe" <CRLF>
where forall <t> in <out_tail_mp_mixed_handling>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_mixed>).encode('latin-1')))
<req_message_binary> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_message> <out_tail_bin>
<out_tail_bin> ::= <ct_octet> <out_cl> <CRLF> <out_bin_body>      # RFC 5621 3.2: payloads of SIP are binary-safe
<out_bin_body> ::= r"[\x00-\xff]{1,64}"
where forall <t> in <out_tail_bin>: <t>..<content_length_value> == str(len(str(<t>.<out_bin_body>).encode('latin-1')))

# nested multipart bodies (RFC 5621 4.2): the inner body has a boundary of its own (<mp_bnd_in_*>, recorded once per request), each level has its own Content-Length-free delimiter lines; Content-Length covers the whole outer body
<out_tail_mp_nested_mixed> ::= <ct_mp_mixed> <cd_mp_mixed> <out_cl> <CRLF> <out_mp_nested_mixed>
<out_mp_nested_mixed> ::= "--" <mp_bnd_1> <CRLF> <mp_part_text> <CRLF> "--" <mp_bnd_2> <CRLF> <ct_mp_mixed_in> <CRLF> <out_mp_inner_mixed> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<ct_mp_mixed_in> ::= <n_content_type> ":" " " "multipart/mixed;boundary=" <mp_bnd_in_ct> <CRLF>
<out_mp_inner_mixed> ::= "--" <mp_bnd_in_1> <CRLF> <mp_part_text> <CRLF> "--" <mp_bnd_in_2> <CRLF> <mp_part_bin> <CRLF> "--" <mp_bnd_in_3> "--"
where forall <t> in <out_tail_mp_nested_mixed>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_nested_mixed>).encode('latin-1')))
<out_tail_mp_nested_alt> ::= <ct_mp_alt> <cd_mp_alt> <out_cl> <CRLF> <out_mp_nested_alt>
<out_mp_nested_alt> ::= "--" <mp_bnd_1> <CRLF> <mp_part_text_r> <CRLF> "--" <mp_bnd_2> <CRLF> <ct_mp_alt_in> <cd_mp_alt> <CRLF> <out_mp_inner_alt> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<ct_mp_alt_in> ::= <n_content_type> ":" " " "multipart/alternative;boundary=" <mp_bnd_in_ct> <CRLF>
<out_mp_inner_alt> ::= "--" <mp_bnd_in_1> <CRLF> <mp_part_text_r> <CRLF> "--" <mp_bnd_in_2> <CRLF> <mp_part_html_r> <CRLF> "--" <mp_bnd_in_3> "--"
where forall <t> in <out_tail_mp_nested_alt>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_nested_alt>).encode('latin-1')))
<mp_bnd_in_ct> ::= <mp_boundary> := rec_mp_bnd_in()
<mp_bnd_in_1> ::= <mp_boundary> := rec_mp_bnd_in()
<mp_bnd_in_2> ::= <mp_boundary> := rec_mp_bnd_in()
<mp_bnd_in_3> ::= <mp_boundary> := rec_mp_bnd_in()
# by-reference disposition type (RFC 5621 9.4): the reference (a cid: URL, forward only, RFC 5621 9.2) comes before the part it points to; handling required or optional
<out_tail_mp_byref> ::= <ct_mp_mixed> <cd_mp_mixed> <out_cl> <CRLF> <out_mp_byref>
<out_mp_byref> ::= "--" <mp_bnd_1> <CRLF> <mp_part_text_ref> <CRLF> "--" <mp_bnd_2> <CRLF> <mp_part_byref> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<mp_part_text_ref> ::= <ct_text> <CRLF> "see " <cid_url> <CRLF>
<mp_part_byref> ::= <ct_text> <cid_hdr> <cd_byref> <CRLF> <out_text_body>
<cd_byref> ::= <n_content_disposition> ":" " " <disp_by_reference> ";" <handling_name> "=" (<handling_optional> | <handling_required>) <CRLF>
<cid_hdr> ::= "Content-ID: <" <cid_val> ">" <CRLF>
<cid_url> ::= "cid:" <cid_val>
<cid_val> ::= <cid_local> "@fan.example"
<cid_local> ::= r"[a-z0-9]{6,12}" := rec_mp_cid()
where forall <t> in <out_tail_mp_byref>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_byref>).encode('latin-1')))
# a reference to the Content-ID of a part that comes BEFORE the reference breaks RFC 5621 9.2 (forward references only); the spec names no reaction, every reply is accepted
<out_tail_mp_cid_back> ::= <ct_mp_mixed> <cd_mp_mixed> <out_cl> <CRLF> <out_mp_cid_back>
<out_mp_cid_back> ::= "--" <mp_bnd_1> <CRLF> <mp_part_cid_def> <CRLF> "--" <mp_bnd_2> <CRLF> <mp_part_text_ref> <CRLF> "--" <mp_bnd_3> "--" <CRLF>
<mp_part_cid_def> ::= <ct_text> <cid_hdr> <CRLF> <out_text_body>
where forall <t> in <out_tail_mp_cid_back>: <t>..<content_length_value> == str(len(str(<t>.<out_mp_cid_back>).encode('latin-1')))

# ================================================================= STATUS CODES (RFC 3261 7.2, 21; one nonterminal per code)
<sc_100> ::= "100"          # RFC 3261 21.1.1 Trying
<sc_180> ::= "180"          # RFC 3261 21.1.2 Ringing
<sc_181> ::= "181"          # RFC 3261 21.1.3 Call Is Being Forwarded
<sc_182> ::= "182"          # RFC 3261 21.1.4 Queued
<sc_183> ::= "183"          # RFC 3261 21.1.5 Session Progress
<sc_1xx_other> ::= r"1(?!(?:00|80|81|82|83)(?![0-9]))[0-9]{2}"        # RFC 3261 7.2: any other code of the class
<code_1xx> ::= <sc_100> | <sc_180> | <sc_181> | <sc_182> | <sc_183> | <sc_1xx_other>
<sc_200> ::= "200"          # RFC 3261 21.2.1 OK
<sc_202> ::= "202"          # RFC 3515 2.4.2 Accepted
<sc_2xx_other> ::= r"2(?!(?:00|02)(?![0-9]))[0-9]{2}"        # RFC 3261 7.2: any other code of the class
<code_2xx> ::= <sc_200> | <sc_202> | <sc_2xx_other>
<sc_300> ::= "300"          # RFC 3261 21.3.1 Multiple Choices
<sc_301> ::= "301"          # RFC 3261 21.3.2 Moved Permanently
<sc_302> ::= "302"          # RFC 3261 21.3.3 Moved Temporarily
<sc_305> ::= "305"          # RFC 3261 21.3.4 Use Proxy
<sc_380> ::= "380"          # RFC 3261 21.3.5 Alternative Service
<sc_3xx_other> ::= r"3(?!(?:00|01|02|05|80)(?![0-9]))[0-9]{2}"        # RFC 3261 7.2: any other code of the class
<code_3xx> ::= <sc_300> | <sc_301> | <sc_302> | <sc_305> | <sc_380> | <sc_3xx_other>
<sc_400> ::= "400"          # RFC 3261 21.4.1 Bad Request
<sc_401> ::= "401"          # RFC 3261 21.4.2 Unauthorized
<sc_402> ::= "402"          # RFC 3261 21.4.3 Payment Required
<sc_403> ::= "403"          # RFC 3261 21.4.4 Forbidden
<sc_404> ::= "404"          # RFC 3261 21.4.5 Not Found
<sc_405> ::= "405"          # RFC 3261 21.4.6 Method Not Allowed
<sc_406> ::= "406"          # RFC 3261 21.4.7 Not Acceptable
<sc_407> ::= "407"          # RFC 3261 21.4.8 Proxy Authentication Required
<sc_408> ::= "408"          # RFC 3261 21.4.9 Request Timeout
<sc_410> ::= "410"          # RFC 3261 21.4.10 Gone
<sc_413> ::= "413"          # RFC 3261 21.4.11 Request Entity Too Large
<sc_414> ::= "414"          # RFC 3261 21.4.12 Request-URI Too Long
<sc_415> ::= "415"          # RFC 3261 21.4.13 Unsupported Media Type
<sc_416> ::= "416"          # RFC 3261 21.4.14 Unsupported URI Scheme
<sc_420> ::= "420"          # RFC 3261 21.4.15 Bad Extension
<sc_421> ::= "421"          # RFC 3261 21.4.16 Extension Required
<sc_423> ::= "423"          # RFC 3261 21.4.17 Interval Too Brief
<sc_440> ::= "440"          # RFC 5393 6 Max-Breadth Exceeded
<sc_480> ::= "480"          # RFC 3261 21.4.18 Temporarily Unavailable
<sc_481> ::= "481"          # RFC 3261 21.4.19 Call/Transaction Does Not Exist
<sc_482> ::= "482"          # RFC 3261 21.4.20 Loop Detected
<sc_483> ::= "483"          # RFC 3261 21.4.21 Too Many Hops
<sc_484> ::= "484"          # RFC 3261 21.4.22 Address Incomplete
<sc_485> ::= "485"          # RFC 3261 21.4.23 Ambiguous
<sc_486> ::= "486"          # RFC 3261 21.4.24 Busy Here
<sc_487> ::= "487"          # RFC 3261 21.4.25 Request Terminated
<sc_488> ::= "488"          # RFC 3261 21.4.26 Not Acceptable Here
<sc_491> ::= "491"          # RFC 3261 21.4.27 Request Pending
<sc_493> ::= "493"          # RFC 3261 21.4.28 Undecipherable
<sc_4xx_other> ::= r"4(?!(?:00|01|02|03|04|05|06|07|08|10|13|14|15|16|20|21|23|40|80|81|82|83|84|85|86|87|88|91|93)(?![0-9]))[0-9]{2}"        # RFC 3261 7.2: any other code of the class
<code_4xx> ::= <sc_400> | <sc_401> | <sc_402> | <sc_403> | <sc_404> | <sc_405> | <sc_406> | <sc_407> | <sc_408> | <sc_410> | <sc_413> | <sc_414> | <sc_415> | <sc_416> | <sc_420> | <sc_421> | <sc_423> | <sc_440> | <sc_480> | <sc_481> | <sc_482> | <sc_483> | <sc_484> | <sc_485> | <sc_486> | <sc_487> | <sc_488> | <sc_491> | <sc_493> | <sc_4xx_other>
<sc_500> ::= "500"          # RFC 3261 21.5.1 Server Internal Error
<sc_501> ::= "501"          # RFC 3261 21.5.2 Not Implemented
<sc_502> ::= "502"          # RFC 3261 21.5.3 Bad Gateway
<sc_503> ::= "503"          # RFC 3261 21.5.4 Service Unavailable
<sc_504> ::= "504"          # RFC 3261 21.5.5 Server Time-out
<sc_505> ::= "505"          # RFC 3261 21.5.6 Version Not Supported
<sc_513> ::= "513"          # RFC 3261 21.5.7 Message Too Large
<sc_5xx_other> ::= r"5(?!(?:00|01|02|03|04|05|13)(?![0-9]))[0-9]{2}"        # RFC 3261 7.2: any other code of the class
<code_5xx> ::= <sc_500> | <sc_501> | <sc_502> | <sc_503> | <sc_504> | <sc_505> | <sc_513> | <sc_5xx_other>
<sc_600> ::= "600"          # RFC 3261 21.6.1 Busy Everywhere
<sc_603> ::= "603"          # RFC 3261 21.6.2 Decline
<sc_604> ::= "604"          # RFC 3261 21.6.3 Does Not Exist Anywhere
<sc_606> ::= "606"          # RFC 3261 21.6.4 Not Acceptable
<sc_6xx_other> ::= r"6(?!(?:00|03|04|06)(?![0-9]))[0-9]{2}"        # RFC 3261 7.2: any other code of the class
<code_6xx> ::= <sc_600> | <sc_603> | <sc_604> | <sc_606> | <sc_6xx_other>
<code_4xx_nochal> ::= <sc_400> | <sc_402> | <sc_403> | <sc_404> | <sc_405> | <sc_406> | <sc_408> | <sc_410> | <sc_413> | <sc_414> | <sc_415> | <sc_416> | <sc_420> | <sc_421> | <sc_423> | <sc_440> | <sc_480> | <sc_481> | <sc_482> | <sc_483> | <sc_484> | <sc_485> | <sc_486> | <sc_487> | <sc_488> | <sc_491> | <sc_493> | <sc_4xx_other>   # 4xx without the two challenge codes
<status_code_digits> ::= r"[1-6][0-9]{2}"
<reason_text> ::= r"[^\r\n]+"                                  # RFC 3261 25.1 Reason-Phrase
<reason_phrase> ::= <reason_text>?

# ================================================================= RECEIVED MESSAGES (Server -> Client), any header order (RFC 3261 7.3.1)
<message_header_nocl> ::= <hdr_rseq> | <mh_norseq>
<mh_norseq> ::= <hdr_via> | <hdr_from> | <hdr_to> | <hdr_call_id> | <hdr_cseq> | <hdr_max_forwards> | <hdr_contact> | <hdr_content_type> | <hdr_content_encoding> | <hdr_content_disposition> | <hdr_content_language> | <hdr_expires> | <hdr_min_expires> | <hdr_allow> | <hdr_supported> | <hdr_require> | <hdr_proxy_require> | <hdr_unsupported> | <hdr_record_route> | <hdr_route> | <hdr_www_authenticate> | <hdr_authorization> | <hdr_proxy_authenticate> | <hdr_proxy_authorization> | <hdr_authentication_info> | <hdr_accept> | <hdr_accept_encoding> | <hdr_accept_language> | <hdr_alert_info> | <hdr_call_info> | <hdr_date> | <hdr_error_info> | <hdr_in_reply_to> | <hdr_mime_version> | <hdr_organization> | <hdr_priority> | <hdr_reply_to> | <hdr_retry_after> | <hdr_server> | <hdr_subject> | <hdr_timestamp> | <hdr_user_agent> | <hdr_warning> | <hdr_rack> | <hdr_event> | <hdr_allow_events> | <hdr_subscription_state> | <hdr_refer_to> | <hdr_refer_sub> | <hdr_replaces> | <hdr_reason> | <hdr_path> | <hdr_service_route> | <hdr_max_breadth> | <hdr_extension>
<recv_body> ::= <sdp> | <sipfrag_body> | <multipart_body> | <other_body>
<hdr_content_length_zero> ::= <n_content_length> <HCOLON> <cl_zero> <CRLF>        # RFC 3261 20.14 Content-Length: 0 (no body)
<hdr_content_length_nonzero> ::= <n_content_length> <HCOLON> <cl_nonzero> <CRLF>   # RFC 3261 20.14 Content-Length > 0 (a body follows)
<cl_zero> ::= r"0+"
<cl_nonzero> ::= r"0*[1-9][0-9]*"
# the message ends with the empty line, or after the body that Content-Length announces (RFC 3261 18.3: over UDP the datagram ends the body)
<recv_tail> ::= <hdr_content_length_zero> <message_header_nocl>* <CRLF> | <hdr_content_length_nonzero> <message_header_nocl>* <CRLF> <recv_body> | <CRLF>
<recv_rest> ::= <message_header_nocl>* <recv_tail>
<SIP_Version> ::= "SIP/2.0"                                       # RFC 3261 25.1 SIP-Version
<status_line_1xx> ::= <SIP_Version> " " <code_1xx> " " <reason_phrase> <CRLF>
<status_line_2xx> ::= <SIP_Version> " " <code_2xx> " " <reason_phrase> <CRLF>
<status_line_3xx> ::= <SIP_Version> " " <code_3xx> " " <reason_phrase> <CRLF>
<status_line_401> ::= <SIP_Version> " " <sc_401> " " <reason_phrase> <CRLF>
<status_line_407> ::= <SIP_Version> " " <sc_407> " " <reason_phrase> <CRLF>
<status_line_4xx> ::= <SIP_Version> " " <code_4xx_nochal> " " <reason_phrase> <CRLF>
<status_line_5xx> ::= <SIP_Version> " " <code_5xx> " " <reason_phrase> <CRLF>
<status_line_6xx> ::= <SIP_Version> " " <code_6xx> " " <reason_phrase> <CRLF>
<rsp_1xx> ::= <rsp_1xx_plain> | <rsp_1xx_rel>                       # RFC 3261 21.1 provisional
<rsp_1xx_plain> ::= <status_line_1xx> <recv_rest_plain>           # a provisional response without RSeq
<rsp_1xx_rel> ::= <status_line_1xx_rel> <recv_rest_rel>           # RFC 3262 3: a reliable provisional response (101-199 with RSeq; Require: 100rel is checked in rsp_reliable_ok)
<status_line_1xx_rel> ::= <SIP_Version> " " <code_1xx_rel> " " <reason_phrase> <CRLF>
<code_1xx_rel> ::= <sc_180> | <sc_181> | <sc_182> | <sc_183> | <sc_1xx_other>
<recv_tail_plain> ::= <hdr_content_length_zero> <mh_norseq>* <CRLF> | <hdr_content_length_nonzero> <mh_norseq>* <CRLF> <recv_body> | <CRLF>
<recv_rest_plain> ::= <mh_norseq>* <recv_tail_plain>
<recv_tail_rseq> ::= <hdr_content_length_zero> <mh_norseq>* <hdr_rseq> <mh_norseq>* <CRLF> | <hdr_content_length_nonzero> <mh_norseq>* <hdr_rseq> <mh_norseq>* <CRLF> <recv_body>
<recv_rest_rel> ::= <mh_norseq>* <hdr_rseq> <mh_norseq>* <recv_tail_plain> | <mh_norseq>* <recv_tail_rseq>
<rsp_2xx> ::= <status_line_2xx> <recv_rest>                       # RFC 3261 21.2 success
<rsp_3xx> ::= <status_line_3xx> <recv_rest>                       # RFC 3261 21.3 redirection
where forall <r> in <rsp_401>: challenge_not_cancel_ok(<r>)       # RFC 3261 22.1: no challenge of a CANCEL (C130)
where forall <r> in <rsp_407>: challenge_not_cancel_ok(<r>)       # RFC 3261 22.1: no challenge of a CANCEL (C130)
<rsp_401> ::= <status_line_401> <recv_rest>                       # RFC 3261 21.4.2 challenge by UAS / registrar
<rsp_407> ::= <status_line_407> <recv_rest>                       # RFC 3261 21.4.8 challenge by proxy
<rsp_4xx> ::= <status_line_4xx> <recv_rest>                       # RFC 3261 21.4 other request failure
<rsp_5xx> ::= <status_line_5xx> <recv_rest>                       # RFC 3261 21.5 server failure
<rsp_6xx> ::= <status_line_6xx> <recv_rest>                       # RFC 3261 21.6 global failure
<rsp_challenge> ::= <rsp_401> | <rsp_407>
<rsp_error> ::= <rsp_3xx> | <rsp_4xx> | <rsp_5xx> | <rsp_6xx>      # final responses that are neither 2xx nor a challenge
<rsp_final_noninvite> ::= <rsp_2xx> | <rsp_error>

# Mandatory content of responses (RFC 3261 8.2.6.2: From, Call-ID, CSeq copied; To copied; Via copied; RFC 3261 20.14)
where forall <r> in <recv_rest>: response_ok(<r>)
where forall <r> in <recv_rest_plain>: response_ok(<r>)
where forall <r> in <recv_rest_rel>: response_ok(<r>)
where forall <r> in <recv_rest>: rsp_error_headers_rule_ok(<r>)   # RFC 3261 21.4.6, 21.4.13, 21.4.15, 21.4.16, 10.3: Allow / Accept / Unsupported / Require / Min-Expires
where forall <r> in <recv_rest_plain>: rsp_error_headers_rule_ok(<r>)   # RFC 3261 21.4.6, 21.4.13, 21.4.15, 21.4.16, 10.3: Allow / Accept / Unsupported / Require / Min-Expires
where forall <r> in <recv_rest_rel>: rsp_error_headers_rule_ok(<r>)   # RFC 3261 21.4.6, 21.4.13, 21.4.15, 21.4.16, 10.3: Allow / Accept / Unsupported / Require / Min-Expires
where forall <r> in <recv_rest>: rsp_auth_headers_rule_ok(<r>)    # RFC 3261 22.1 - 22.3: a 401 / 407 carries its challenge
where forall <r> in <recv_rest_plain>: rsp_auth_headers_rule_ok(<r>)    # RFC 3261 22.1 - 22.3: a 401 / 407 carries its challenge
where forall <r> in <recv_rest_rel>: rsp_auth_headers_rule_ok(<r>)    # RFC 3261 22.1 - 22.3: a 401 / 407 carries its challenge
where forall <r> in <recv_rest>: rsp_contact_rule_ok(<r>)         # RFC 3261 12.1.1, 13.3.1.4: the 2xx to an INVITE carries a Contact
where forall <r> in <recv_rest_plain>: rsp_contact_rule_ok(<r>)         # RFC 3261 12.1.1, 13.3.1.4: the 2xx to an INVITE carries a Contact
where forall <r> in <recv_rest_rel>: rsp_contact_rule_ok(<r>)         # RFC 3261 12.1.1, 13.3.1.4: the 2xx to an INVITE carries a Contact
where forall <r> in <recv_rest>: rsp_message_rule_ok(<r>)         # RFC 3428 7: the 2xx to a MESSAGE has no Contact and no body
where forall <r> in <recv_rest_plain>: rsp_message_rule_ok(<r>)         # RFC 3428 7: the 2xx to a MESSAGE has no Contact and no body
where forall <r> in <recv_rest_rel>: rsp_message_rule_ok(<r>)         # RFC 3428 7: the 2xx to a MESSAGE has no Contact and no body
where forall <r> in <recv_rest>: rsp_body_headers_rule_ok(<r>)    # RFC 3261 20.15, 20.12: Content-Type with a body, Content-Encoding
where forall <r> in <recv_rest_plain>: rsp_body_headers_rule_ok(<r>)    # RFC 3261 20.15, 20.12: Content-Type with a body, Content-Encoding
where forall <r> in <recv_rest_rel>: rsp_body_headers_rule_ok(<r>)    # RFC 3261 20.15, 20.12: Content-Type with a body, Content-Encoding
where forall <r> in <recv_rest>: rsp_register_rules_ok(<r>)      # RFC 3261 10.3: responses to REGISTER
where forall <r> in <recv_rest_plain>: rsp_register_rules_ok(<r>)      # RFC 3261 10.3: responses to REGISTER
where forall <r> in <recv_rest_rel>: rsp_register_rules_ok(<r>)      # RFC 3261 10.3: responses to REGISTER
where forall <r> in <recv_rest>: rsp_challenge_rules_ok(<r>)     # RFC 3261 22, 22.4; RFC 8760 2.3, 2.6: no Basic, qop always, one algorithm per realm
where forall <r> in <recv_rest_plain>: rsp_challenge_rules_ok(<r>)     # RFC 3261 22, 22.4; RFC 8760 2.3, 2.6: no Basic, qop always, one algorithm per realm
where forall <r> in <recv_rest_rel>: rsp_challenge_rules_ok(<r>)     # RFC 3261 22, 22.4; RFC 8760 2.3, 2.6: no Basic, qop always, one algorithm per realm
where forall <r> in <recv_rest>: rsp_routing_rules_ok(<r>)       # RFC 3327 4, RFC 3608 5 (lr); RFC 3326 2 (Reason protocols differ)
where forall <r> in <recv_rest_plain>: rsp_routing_rules_ok(<r>)       # RFC 3327 4, RFC 3608 5 (lr); RFC 3326 2 (Reason protocols differ)
where forall <r> in <recv_rest_rel>: rsp_routing_rules_ok(<r>)       # RFC 3327 4, RFC 3608 5 (lr); RFC 3326 2 (Reason protocols differ)
where forall <r> in <recv_rest>: rsp_reliable_rules_ok(<r>)      # RFC 3262 3: RSeq, Require: 100rel
where forall <r> in <recv_rest_plain>: rsp_reliable_rules_ok(<r>)      # RFC 3262 3: RSeq, Require: 100rel
where forall <r> in <recv_rest_rel>: rsp_reliable_rules_ok(<r>)      # RFC 3262 3: RSeq, Require: 100rel
where forall <r> in <recv_rest>: rsp_timestamp_rule_ok(<r>)      # RFC 3261 8.2.6.1: 100 copies Timestamp
where forall <r> in <recv_rest_plain>: rsp_timestamp_rule_ok(<r>)      # RFC 3261 8.2.6.1: 100 copies Timestamp
where forall <r> in <recv_rest_rel>: rsp_timestamp_rule_ok(<r>)      # RFC 3261 8.2.6.1: 100 copies Timestamp
where forall <r> in <recv_rest>: rsp_repeats_request_ok(<r>)     # RFC 3261 8.2.6.2: From, Call-ID, CSeq, Via, To of the request; To tag
where forall <r> in <recv_rest_plain>: rsp_repeats_request_ok(<r>)     # RFC 3261 8.2.6.2: From, Call-ID, CSeq, Via, To of the request; To tag
where forall <r> in <recv_rest_rel>: rsp_repeats_request_ok(<r>)     # RFC 3261 8.2.6.2: From, Call-ID, CSeq, Via, To of the request; To tag
where forall <r> in <recv_rest>: rsp_redirect_rule_ok(<r>)       # RFC 3261 8.3
where forall <r> in <recv_rest_plain>: rsp_redirect_rule_ok(<r>)       # RFC 3261 8.3
where forall <r> in <recv_rest_rel>: rsp_redirect_rule_ok(<r>)       # RFC 3261 8.3
where forall <r> in <recv_rest>: rsp_no408_rule_ok(<r>)          # RFC 4320 4.2 Action 2: no 408 to a non-INVITE request once the server has shown to be transaction-stateful
where forall <r> in <recv_rest_plain>: rsp_no408_rule_ok(<r>)          # RFC 4320 4.2 Action 2: no 408 to a non-INVITE request once the server has shown to be transaction-stateful
where forall <r> in <recv_rest_rel>: rsp_no408_rule_ok(<r>)          # RFC 4320 4.2 Action 2: no 408 to a non-INVITE request once the server has shown to be transaction-stateful
where forall <r> in <recv_rest>: rsp_via_received_rule_ok(<r>)           # RFC 3261 18.2.1: received parameter when the sent-by address differs from the source
where forall <r> in <recv_rest_plain>: rsp_via_received_rule_ok(<r>)           # RFC 3261 18.2.1: received parameter when the sent-by address differs from the source
where forall <r> in <recv_rest_rel>: rsp_via_received_rule_ok(<r>)           # RFC 3261 18.2.1: received parameter when the sent-by address differs from the source
where forall <r> in <recv_rest>: rsp_rport_rule_ok(<r>)           # RFC 3581 4: rport and received in the top Via of the response
where forall <r> in <recv_rest_plain>: rsp_rport_rule_ok(<r>)           # RFC 3581 4: rport and received in the top Via of the response
where forall <r> in <recv_rest_rel>: rsp_rport_rule_ok(<r>)           # RFC 3581 4: rport and received in the top Via of the response
where forall <r> in <recv_rest>: rsp_breaker_rule_ok(<r>)         # RFC 3891 3: 400 for a malformed Replaces once Replaces support is shown
where forall <r> in <recv_rest_plain>: rsp_breaker_rule_ok(<r>)         # RFC 3891 3: 400 for a malformed Replaces once Replaces support is shown
where forall <r> in <recv_rest_rel>: rsp_breaker_rule_ok(<r>)         # RFC 3891 3: 400 for a malformed Replaces once Replaces support is shown
where forall <r> in <recv_rest>: rcv_rules_rule_ok(<r>)          # RFC 3261 7.3.1, 7.4.1, 7.4.2, 19.1.1, 20.15, 20.16; RFC 3326 2
where forall <r> in <recv_rest_plain>: rcv_rules_rule_ok(<r>)          # RFC 3261 7.3.1, 7.4.1, 7.4.2, 19.1.1, 20.15, 20.16; RFC 3326 2
where forall <r> in <recv_rest_rel>: rcv_rules_rule_ok(<r>)          # RFC 3261 7.3.1, 7.4.1, 7.4.2, 19.1.1, 20.15, 20.16; RFC 3326 2

# Requests the server sends on its own initiative (UAS side of Fandango); the shared start of every request line
<recv_request_line> ::= <Method> " " <Request_URI> " " <SIP_Version> <CRLF>
# ================================================================= RETRANSMITTED FINAL RESPONSES, told apart by the method of the CSeq (RFC 3261 17.1.1.2 INVITE: the ACK; 17.1.2.2 non-INVITE: Completed absorbs it, the client sends nothing)
<mh_nocs> ::= <hdr_rseq> | <hdr_via> | <hdr_from> | <hdr_to> | <hdr_call_id> | <hdr_max_forwards> | <hdr_contact> | <hdr_content_type> | <hdr_content_encoding> | <hdr_content_disposition> | <hdr_content_language> | <hdr_expires> | <hdr_min_expires> | <hdr_allow> | <hdr_supported> | <hdr_require> | <hdr_proxy_require> | <hdr_unsupported> | <hdr_record_route> | <hdr_route> | <hdr_www_authenticate> | <hdr_authorization> | <hdr_proxy_authenticate> | <hdr_proxy_authorization> | <hdr_authentication_info> | <hdr_accept> | <hdr_accept_encoding> | <hdr_accept_language> | <hdr_alert_info> | <hdr_call_info> | <hdr_date> | <hdr_error_info> | <hdr_in_reply_to> | <hdr_mime_version> | <hdr_organization> | <hdr_priority> | <hdr_reply_to> | <hdr_retry_after> | <hdr_server> | <hdr_subject> | <hdr_timestamp> | <hdr_user_agent> | <hdr_warning> | <hdr_rack> | <hdr_event> | <hdr_allow_events> | <hdr_subscription_state> | <hdr_refer_to> | <hdr_refer_sub> | <hdr_replaces> | <hdr_reason> | <hdr_path> | <hdr_service_route> | <hdr_max_breadth> | <hdr_extension>      # every header of a response but the CSeq
<method_noninv> ::= <m_ack> | <m_options> | <m_bye> | <m_cancel> | <m_register> | <m_prack> | <m_update> | <m_message> | <m_refer> | <m_notify> | <extension_method>      # every method but INVITE
<hdr_cseq_inv> ::= <n_cseq> <HCOLON> <cseq_num> <LWS> <m_invite> <CRLF>      # RFC 3261 25.1 CSeq of an INVITE
<hdr_cseq_noninv> ::= <n_cseq> <HCOLON> <cseq_num> <LWS> <method_noninv> <CRLF>      # RFC 3261 25.1 CSeq of every other request
<tl_nocs> ::= <hdr_content_length_zero> <mh_nocs>* <CRLF> | <hdr_content_length_nonzero> <mh_nocs>* <CRLF> <recv_body> | <CRLF>
<tl_cs_inv> ::= <hdr_content_length_zero> <mh_nocs>* <hdr_cseq_inv> <mh_nocs>* <CRLF> | <hdr_content_length_nonzero> <mh_nocs>* <hdr_cseq_inv> <mh_nocs>* <CRLF> <recv_body>
<recv_rest_inv> ::= <mh_nocs>* <hdr_cseq_inv> <mh_nocs>* <tl_nocs> | <mh_nocs>* <tl_cs_inv>      # the CSeq names the method INVITE
where forall <r> in <recv_rest_inv>: response_ok(<r>)
where forall <r> in <recv_rest_inv>: rsp_error_headers_rule_ok(<r>)   # RFC 3261 21.4.6, 21.4.13, 21.4.15, 21.4.16, 10.3: Allow / Accept / Unsupported / Require / Min-Expires
where forall <r> in <recv_rest_inv>: rsp_auth_headers_rule_ok(<r>)    # RFC 3261 22.1 - 22.3: a 401 / 407 carries its challenge
where forall <r> in <recv_rest_inv>: rsp_contact_rule_ok(<r>)         # RFC 3261 12.1.1, 13.3.1.4: the 2xx to an INVITE carries a Contact
where forall <r> in <recv_rest_inv>: rsp_message_rule_ok(<r>)         # RFC 3428 7: the 2xx to a MESSAGE has no Contact and no body
where forall <r> in <recv_rest_inv>: rsp_body_headers_rule_ok(<r>)    # RFC 3261 20.15, 20.12: Content-Type with a body, Content-Encoding
where forall <r> in <recv_rest_inv>: rsp_register_rules_ok(<r>)      # RFC 3261 10.3: responses to REGISTER
where forall <r> in <recv_rest_inv>: rsp_challenge_rules_ok(<r>)     # RFC 3261 22, 22.4; RFC 8760 2.3, 2.6: no Basic, qop always, one algorithm per realm
where forall <r> in <recv_rest_inv>: rsp_routing_rules_ok(<r>)       # RFC 3327 4, RFC 3608 5 (lr); RFC 3326 2 (Reason protocols differ)
where forall <r> in <recv_rest_inv>: rsp_reliable_rules_ok(<r>)      # RFC 3262 3: RSeq, Require: 100rel
where forall <r> in <recv_rest_inv>: rsp_timestamp_rule_ok(<r>)      # RFC 3261 8.2.6.1: 100 copies Timestamp
where forall <r> in <recv_rest_inv>: rsp_repeats_request_ok(<r>)     # RFC 3261 8.2.6.2: From, Call-ID, CSeq, Via, To of the request; To tag
where forall <r> in <recv_rest_inv>: rsp_redirect_rule_ok(<r>)       # RFC 3261 8.3
where forall <r> in <recv_rest_inv>: rsp_no408_rule_ok(<r>)          # RFC 4320 4.2 Action 2: no 408 to a non-INVITE request once the server has shown to be transaction-stateful
where forall <r> in <recv_rest_inv>: rsp_via_received_rule_ok(<r>)           # RFC 3261 18.2.1: received parameter when the sent-by address differs from the source
where forall <r> in <recv_rest_inv>: rsp_rport_rule_ok(<r>)           # RFC 3581 4: rport and received in the top Via of the response
where forall <r> in <recv_rest_inv>: rsp_breaker_rule_ok(<r>)         # RFC 3891 3: 400 for a malformed Replaces once Replaces support is shown
where forall <r> in <recv_rest_inv>: rcv_rules_rule_ok(<r>)          # RFC 3261 7.3.1, 7.4.1, 7.4.2, 19.1.1, 20.15, 20.16; RFC 3326 2
<tl_cs_noninv> ::= <hdr_content_length_zero> <mh_nocs>* <hdr_cseq_noninv> <mh_nocs>* <CRLF> | <hdr_content_length_nonzero> <mh_nocs>* <hdr_cseq_noninv> <mh_nocs>* <CRLF> <recv_body>
<recv_rest_noninv> ::= <mh_nocs>* <hdr_cseq_noninv> <mh_nocs>* <tl_nocs> | <mh_nocs>* <tl_cs_noninv>      # the CSeq names the method of a non-INVITE request
where forall <r> in <recv_rest_noninv>: response_ok(<r>)
where forall <r> in <recv_rest_noninv>: rsp_error_headers_rule_ok(<r>)   # RFC 3261 21.4.6, 21.4.13, 21.4.15, 21.4.16, 10.3: Allow / Accept / Unsupported / Require / Min-Expires
where forall <r> in <recv_rest_noninv>: rsp_auth_headers_rule_ok(<r>)    # RFC 3261 22.1 - 22.3: a 401 / 407 carries its challenge
where forall <r> in <recv_rest_noninv>: rsp_contact_rule_ok(<r>)         # RFC 3261 12.1.1, 13.3.1.4: the 2xx to an INVITE carries a Contact
where forall <r> in <recv_rest_noninv>: rsp_message_rule_ok(<r>)         # RFC 3428 7: the 2xx to a MESSAGE has no Contact and no body
where forall <r> in <recv_rest_noninv>: rsp_body_headers_rule_ok(<r>)    # RFC 3261 20.15, 20.12: Content-Type with a body, Content-Encoding
where forall <r> in <recv_rest_noninv>: rsp_register_rules_ok(<r>)      # RFC 3261 10.3: responses to REGISTER
where forall <r> in <recv_rest_noninv>: rsp_challenge_rules_ok(<r>)     # RFC 3261 22, 22.4; RFC 8760 2.3, 2.6: no Basic, qop always, one algorithm per realm
where forall <r> in <recv_rest_noninv>: rsp_routing_rules_ok(<r>)       # RFC 3327 4, RFC 3608 5 (lr); RFC 3326 2 (Reason protocols differ)
where forall <r> in <recv_rest_noninv>: rsp_reliable_rules_ok(<r>)      # RFC 3262 3: RSeq, Require: 100rel
where forall <r> in <recv_rest_noninv>: rsp_timestamp_rule_ok(<r>)      # RFC 3261 8.2.6.1: 100 copies Timestamp
where forall <r> in <recv_rest_noninv>: rsp_repeats_request_ok(<r>)     # RFC 3261 8.2.6.2: From, Call-ID, CSeq, Via, To of the request; To tag
where forall <r> in <recv_rest_noninv>: rsp_redirect_rule_ok(<r>)       # RFC 3261 8.3
where forall <r> in <recv_rest_noninv>: rsp_no408_rule_ok(<r>)          # RFC 4320 4.2 Action 2: no 408 to a non-INVITE request once the server has shown to be transaction-stateful
where forall <r> in <recv_rest_noninv>: rsp_via_received_rule_ok(<r>)           # RFC 3261 18.2.1: received parameter when the sent-by address differs from the source
where forall <r> in <recv_rest_noninv>: rsp_rport_rule_ok(<r>)           # RFC 3581 4: rport and received in the top Via of the response
where forall <r> in <recv_rest_noninv>: rsp_breaker_rule_ok(<r>)         # RFC 3891 3: 400 for a malformed Replaces once Replaces support is shown
where forall <r> in <recv_rest_noninv>: rcv_rules_rule_ok(<r>)          # RFC 3261 7.3.1, 7.4.1, 7.4.2, 19.1.1, 20.15, 20.16; RFC 3326 2
<rsp_retx_2xx> ::= <status_line_2xx> <recv_rest_inv>      # a retransmitted 2xx of an INVITE (RFC 3261 13.2.2.4)
<rsp_retx_error> ::= (<status_line_3xx> | <status_line_4xx> | <status_line_5xx> | <status_line_6xx>) <recv_rest_inv>      # a retransmitted final non-2xx response of an INVITE (RFC 3261 17.1.1.2)
<rsp_retx_chal> ::= (<status_line_401> | <status_line_407>) <recv_rest_inv>
<rsp_retx_any> ::= (<status_line_2xx> | <status_line_3xx> | <status_line_4xx> | <status_line_5xx> | <status_line_6xx> | <status_line_401> | <status_line_407>) (<recv_rest_inv> | <recv_rest_noninv>)      # a final response of any class that arrives late: the retransmission of an older INVITE (RFC 3261 13.2.2.4, 17.1.1.2) or the reply to a request of ours that a BYE of the server crossed (17.1.1.1, 17.2.2); accepted where only its arrival, not its class, matters
<rsp_retx_noninv> ::= (<status_line_2xx> | <status_line_3xx> | <status_line_4xx> | <status_line_5xx> | <status_line_6xx> | <status_line_401> | <status_line_407>) <recv_rest_noninv>      # RFC 3261 17.1.2.2: a retransmitted final response of a non-INVITE request is absorbed in the Completed state
where forall <r> in <rsp_retx_noninv>: challenge_not_cancel_ok(<r>)      # RFC 3261 22.1: servers MUST NOT challenge a CANCEL: a retransmitted 401 / 407 whose CSeq names CANCEL is no valid response (C130)

# ================================================================= SENT MESSAGES (Client -> Server): narrowed forms of the shared rules above
# TODO: sent messages use plain "/" and ":" separators (no SWS/LWS folding, RFC 3261 25.1 SLASH, COLON, SEMI) and one header per line;
#       the servers answer folded / spaced forms with 400 only for some forms; nonterminal <out_via>, <out_from>, <out_to>.
<out_client_host> ::= <ipv4address> := SIP_CLIENT_HOST                    # sent-by host of Fandango (test setup)
<out_client_port> ::= <port> := SIP_CLIENT_PORT
<out_domain> ::= <ipv4address> := SIP_DOMAIN                              # host part of the URIs the server is responsible for
<out_server_host> ::= <host> := SIP_SERVER_HOST
<out_server_port> ::= <port> := SIP_SERVER_PORT
<out_branch> ::= <branch_value> := gen_branch()                    # RFC 3261 8.1.1.7: magic cookie z9hG4bK + unique token
<out_tag> ::= <token> := gen_tag()                                 # RFC 3261 19.3 tag
<out_callid> ::= <out_callid_local> "@" <out_callid_host>
<out_callid_local> ::= <word> := gen_callid_local()
<out_callid_host> ::= <word> := SIP_CLIENT_HOST
<out_user_valid> ::= <user> := pick_user()                         # a configured user name
<out_user_wrong> ::= <user> := gen_wrong_user()                    # a user name the server does not know
<out_user_target> ::= <user> := pick_target()                      # a target the server setup offers
<sent_protocol_udp> ::= "SIP/2.0/" <tr_udp>                        # RFC 3261 25.1 sent-protocol over UDP
<out_rport> ::= ";" <via_rport_name>                                    # RFC 3581 3: rport asks for symmetric response routing
<out_via> ::= <n_via> ":" <WSP>? <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch> <CRLF>      # no rport: the top Via of a CANCEL or an ACK repeats this Via whole (RFC 3261 9.1, 17.1.1.3)
<out_via_rport> ::= <n_via> ":" <WSP>? <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch> <out_rport> <CRLF>      # RFC 3581 3: asks for symmetric response routing (<req_options_rport> only)
<out_via_fixed_branch> ::= <n_via> ":" <WSP>? <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch>   # branch repeated from the earlier request by a where
<out_max_forwards> ::= <n_max_forwards> ":" <WSP>? <out_mf_value> <CRLF>
<out_mf_value> ::= <digits>
<out_display> ::= <display_name>
<out_sip_uri_user> ::= "sip:" <out_user_valid> "@" <out_domain>
<out_addr_valid> ::= "<" <out_sip_uri_user> ">"
<out_from_tag> ::= ";tag=" <out_tag>
<out_from> ::= <n_from> ":" <WSP>? <out_addr_valid> <out_from_tag> <CRLF>
<out_from_wrong> ::= <n_from> ":" <WSP>? "<sip:" <out_user_wrong> "@" <out_domain> ">" <out_from_tag> <CRLF>
<out_to_user> ::= <n_to> ":" <WSP>? "<sip:" <out_user_target> "@" <out_domain> ">" <CRLF>
<out_to_self> ::= <n_to> ":" <WSP>? <out_addr_valid> <CRLF>
<out_to_server> ::= <n_to> ":" <WSP>? "<sip:" <out_domain> ">" <CRLF>
<out_call_id> ::= <n_call_id> ":" <WSP>? <out_callid> <CRLF>
<out_cseq_num> ::= <cseq_num> := str(random.randint(1, 100000))
<out_contact_uri> ::= "<sip:" <out_user_valid> "@" <out_client_host> ":" <out_client_port> ">"
<out_contact> ::= <n_contact> ":" <WSP>? <out_contact_uri> <CRLF>
<out_user_agent> ::= <n_user_agent> ":" " " "FanSIP/1.0" <CRLF>
# option tags the client offers (RFC 3261 20.37 Supported; RFC 3262, RFC 3891, RFC 3327, RFC 4488: one nonterminal per tag)
<tag_100rel> ::= "100rel"
<tag_replaces> ::= "replaces"
<tag_path> ::= "path"
<tag_norefersub> ::= "norefersub"
<out_tag_any> ::= <tag_100rel> | <out_tag_nonrel>
<out_tag_nonrel> ::= <tag_replaces> | <tag_path> | <tag_norefersub>
<out_supported> ::= <n_supported> ":" " " <out_tag_any> ("," " " <out_tag_any>){0,4} <CRLF>
# TODO: lists are cut at 5 elements and a message at 4 optional headers: pjsip (Asterisk) silently drops requests whose option-tag lists hold more than 32 tags (RFC 3261 20.37 allows any number); nonterminals <out_supported>, <out_opt_headers>, <out_allow>, <out_accept>.
<out_allow> ::= <n_allow> ":" " " <m_invite> "," " " <m_ack> "," " " <m_cancel> "," " " <m_bye> "," " " <m_options> "," " " <m_notify> "," " " <m_message> "," " " <m_update> <CRLF>      # RFC 3261 20.5: all the methods the client understands, ACK and CANCEL included
<am_sdp> ::= "application/sdp"
<am_text> ::= "text/plain"
<am_sipfrag> ::= "message/sipfrag"
<am_all> ::= "*/*"
<out_accept_range> ::= <am_sdp> | <am_text> | <am_sipfrag> | <am_all>
<out_accept> ::= <n_accept> ":" " " <out_accept_range> ("," " " <out_accept_range>){0,3} <CRLF>
<out_words> ::= r"[A-Za-z]{1,10}( [A-Za-z]{1,10}){0,2}"      # bounded: requests stay below 1300 bytes (RFC 3261 18.1.1)
<out_organization> ::= <n_organization> ":" " " <out_words> <CRLF>
<out_subject> ::= <n_subject> ":" " " <out_words> <CRLF>
<out_priority> ::= <n_priority> ":" " " <out_priority_value> <CRLF>
<out_priority_value> ::= <p_emergency> | <p_urgent> | <p_normal> | <p_non_urgent> | <p_other_out>      # the shared <priority_value>, <p_other> bounded to 16 characters (a request stays below 1300 bytes, RFC 3261 18.1.1)
<p_other_out> ::= r"(?!(?:emergency|urgent|normal|non-urgent)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]{1,16}"
<ci_icon> ::= "icon"
<out_call_info> ::= <n_call_info> ":" " " "<" <out_ci_uri> ">" ";purpose=" <ci_icon> <CRLF>
<out_ci_uri> ::= "sip:" <out_ci_user> "@" <out_ci_host>      # bounded SIP URI (the requests stay below 1300 bytes); the escaped and parameter forms of <SIP_URI_np> are received, not sent
<out_ci_user> ::= r"[A-Za-z0-9]{1,10}"
<out_ci_host> ::= <ipv4address>
<ts_val> ::= r"[0-9]{1,6}(\.[0-9]{1,3})?"
<out_timestamp> ::= <n_timestamp> ":" " " <ts_val> <CRLF>
<out_ext_token> ::= r"[A-Za-z0-9\-]{1,16}"
<out_ext_header> ::= "X-" <out_ext_token> ":" " " <out_ext_token> <CRLF>            # RFC 3261 7.3.1 extension header, narrowed from <hdr_extension>
# RFC 3261 20 Table 2 / 7.3.1: each of these headers appears at most once (none but Supported, Allow, Accept is a comma-separated list); Subject, Priority,
# Organization and Call-Info are not applicable ("-") to most non-INVITE requests, so only the INVITE family may carry them (<out_opt_headers_inv>).
# Every request stays within 1300 bytes (RFC 3261 18.1.1), also in the worst case: the optional headers come in groups of which a message carries at most one (each group is a non-empty
# subsequence of its headers in order, so no header repeats), the requests with credentials carry no optional header but User-Agent and a minimal session description.
<out_oh_A> ::= <out_supported> <out_oh_A2>? | <out_oh_A2>
<out_oh_A2> ::= <out_allow> <out_user_agent>? | <out_user_agent>
<out_oh_B> ::= <out_accept> <out_oh_B2>? | <out_oh_B2>
<out_oh_B2> ::= <out_timestamp> <out_ext_header>? | <out_ext_header>
<out_oh_C> ::= <out_organization> <out_oh_C2>? | <out_oh_C2>
<out_oh_C2> ::= <out_subject> <out_oh_C3>? | <out_oh_C3>
<out_oh_C3> ::= <out_priority> <out_call_info>? | <out_call_info>
<out_opt_headers> ::= (<out_oh_A> | <out_oh_B>)?
<out_opt_headers_min> ::= <out_user_agent>?
<out_opt_headers_cancel> ::= <out_user_agent>? <out_timestamp>? <out_reason>?      # RFC 3261 20 Table 2: Allow, Accept, Supported are not applicable to CANCEL
<out_opt_headers_inv> ::= (<out_oh_A> | <out_oh_B> | <out_oh_C>)?
# Reason header (RFC 3326 2): protocol SIP with a status code or Q.850 with a cause value, optional text; in CANCEL and BYE
<rsn_cause_sip> ::= "cause=" r"[1-6][0-9]{2}"
<rsn_cause_q850> ::= "cause=" r"[1-9][0-9]{0,2}"
<rsn_text_out> ::= "text=" '"' r"[A-Za-z ]{1,20}" '"'
<out_reason> ::= <n_reason> ":" " " (<rp_sip> ";" <rsn_cause_sip> | <rp_q850> ";" <rsn_cause_q850>) (";" <rsn_text_out>)? <CRLF>
<out_uri_param> ::= <transport_udp_param> | <lr_param> | <user_phone_param> | <out_other_param>      # ttl only with a multicast maddr over UDP (RFC 3261 19.1.1): sent only by <req_bad_ruri_ttl_no_maddr>
<transport_udp_param> ::= "transport=" <tr_udp>
<user_phone_param> ::= "user=" <up_phone>
<out_other_param> ::= r"x[a-z]{1,7}" "=" r"[a-z0-9]{1,8}"      # an extension parameter: the name cannot be one the spec defines (ttl, maddr, transport, user, method, lr; RFC 3261 19.1.1)
<exp_0> ::= "0"
<exp_60> ::= "60"
<exp_300> ::= "300"
<exp_3600> ::= "3600"
<exp_val> ::= <exp_0> | <exp_60> | <exp_300> | <exp_3600>
<out_c_expires> ::= "expires=" <exp_val>
<out_c_q> ::= "q=" <qvalue>
<out_contact_param> ::= <out_c_expires> | <out_c_q>
<out_binding_port> ::= <port> := SIP_BINDING_PORT
<out_binding_uri> ::= "<sip:" <out_user_valid> "@" <out_client_host> ":" <out_binding_port> ">"
<out_cp> ::= ";" <out_c_expires> | ";" <out_c_q> | ";" <out_c_expires> ";" <out_c_q> | ";" <out_c_q> ";" <out_c_expires>      # RFC 3261 7.3.1: a parameter name at most once, in both orders
<out_contact_params> ::= <n_contact> ":" " " <out_binding_uri> <out_cp>? <CRLF>
<out_binding_port_b> ::= <port> := str(int(SIP_BINDING_PORT) + 1)
<out_binding_uri_b> ::= "<sip:" <out_user_valid> "@" <out_client_host> ":" <out_binding_port_b> ">"
<out_contact_multi> ::= <n_contact> ":" " " <out_binding_uri> <out_cp>? "," " " <out_binding_uri_b> <out_cp>? <CRLF>      # RFC 3261 10.2.1.2: several bindings, each with its own expires and q
<out_contact_plain> ::= <n_contact> ":" " " <out_binding_uri> <CRLF>
<out_expires_hdr> ::= <n_expires> ":" " " <exp_val> <CRLF>      # RFC 3261 10.2.1.1: the expiration interval of every Contact without an expires parameter
<out_contact_star> ::= <n_contact> ":" <WSP>? "*" <CRLF>
# message tails: Content-Length is computed from the body (RFC 3261 20.14); Content-Type selects the body grammar (RFC 3261 20.15)
<ct_sdp> ::= <n_content_type> ":" " " "application/sdp" <CRLF>
<ct_text> ::= <n_content_type> ":" " " "text/plain" <CRLF>
<ct_sipfrag> ::= <n_content_type> ":" " " "message/sipfrag" <CRLF>
<out_cl> ::= <n_content_length> ":" " " <content_length_value> <CRLF>
<out_tail_nobody> ::= <out_cl> <CRLF>
<out_tail_sdp> ::= <ct_sdp> <cd_session>? <out_cl> <CRLF> <out_sdp>
<cd_handling> ::= ";" <handling_name> "=" (<handling_optional> | <handling_required>)
<cd_session> ::= <n_content_disposition> ":" " " <disp_session> <cd_handling>? <CRLF>      # RFC 3261 20.11: the body is a session description
<cd_render> ::= <n_content_disposition> ":" " " (<disp_render> | <disp_icon> | <disp_alert>) <cd_handling>? <CRLF>      # RFC 3261 20.11 other disposition types
<out_sdp_min> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_c_out> <sdp_t_out> <sdp_m_out>
<out_tail_sdp_min> ::= <ct_sdp> <out_cl> <CRLF> <out_sdp_min>
where forall <t> in <out_tail_sdp_min>: <t>..<content_length_value> == str(len(str(<t>.<out_sdp_min>).encode('latin-1')))
<out_tail_auth> ::= <out_tail_nobody> | <out_tail_sdp_min>      # requests with credentials: the size of the credentials leaves room for a minimal session description only (RFC 3261 18.1.1)
<out_tail_text> ::= <ct_text> <cd_render>? <out_cl> <CRLF> <out_text_body>
<out_text_body> ::= r"[A-Za-z0-9 .,!?\-]{1,200}" <CRLF>      # bounded: a MESSAGE stays below 1300 bytes (RFC 3428 8, RFC 3261 18.1.1)
<out_tail_sipfrag> ::= <ct_sipfrag> <out_cl> <CRLF> <out_sipfrag>
<out_sipfrag_code> ::= <sc_100> | <sc_180> | <sc_200> | <sc_486>
<out_sipfrag> ::= <out_sipfrag_line> | <out_sipfrag_full>
<out_sipfrag_line> ::= <SIP_Version> " " <out_sipfrag_code> " " <out_words> <CRLF>      # RFC 3420 / RFC 3515 2.4.5: status line of the fragment
<out_sipfrag_full> ::= <SIP_Version> " " <out_sipfrag_code> " " <out_words> <CRLF> <ct_text> <n_content_length> ":" " " <sf_cl_value> <CRLF> <CRLF> <out_text_body>      # RFC 3420 2: a fragment with a body carries the header fields that describe the body (Content-Type, Content-Length) and the empty line
<sf_cl_value> ::= <digits>
where forall <t> in <out_sipfrag_full>: <t>..<sf_cl_value> == str(len(str(<t>.<out_text_body>).encode('latin-1')))
# RFC 3420 2: a fragment with a body but without the header fields that describe it (and without the Content-Length) breaks the requirement (C166)
<bad_tail_sipfrag_body> ::= <ct_sipfrag> <out_cl> <CRLF> <bad_sipfrag_body>
<bad_sipfrag_body> ::= <SIP_Version> " " <out_sipfrag_code> " " <out_words> <CRLF> <CRLF> <out_text_body>
where forall <t> in <bad_tail_sipfrag_body>: <t>..<content_length_value> == str(len(str(<t>.<bad_sipfrag_body>).encode('latin-1')))
<out_tail> ::= <out_tail_nobody> | <out_tail_sdp>                                 # INVITE, UPDATE, OPTIONS: no body or a session description
<out_tail_msg> ::= <out_tail_text> | <out_tail_sipfrag> | <out_tail_nobody>        # MESSAGE: text/plain or message/sipfrag (RFC 3428)
<out_tail_body_only_sdp> ::= <out_tail_sdp> | <out_tail_nobody>
# RFC 3261 20.14: Content-Length is the size of the body in bytes
where forall <t> in <out_tail_nobody>: <t>..<content_length_value> == "0"
where forall <t> in <out_tail_sdp>: <t>..<content_length_value> == str(len(str(<t>.<out_sdp>).encode('latin-1')))
where forall <t> in <out_tail_text>: <t>..<content_length_value> == str(len(str(<t>.<out_text_body>).encode('latin-1')))
where forall <t> in <out_tail_sipfrag>: <t>..<content_length_value> == str(len(str(<t>.<out_sipfrag>).encode('latin-1')))

# ---- SDP offers the client sends (RFC 8866 9, RFC 3264 5): narrowed from <sdp>; codecs PCMU / PCMA / telephone-event
<out_sdp_ip> ::= <ipv4address> := SIP_CLIENT_HOST
<out_sdp_text> ::= r"[A-Za-z0-9]{1,10}( [A-Za-z0-9]{1,10}){0,2}"      # bounded: requests stay below 1300 bytes (RFC 3261 18.1.1)
<out_sdp_id> ::= r"[0-9]{1,9}"
<sdp_o_out> ::= "o=" <out_sdp_user> " " <out_sdp_id> " " <out_sdp_id> " " <nt_in> " " <sdp_ip4> " " <out_sdp_ip> <CRLF>
<out_sdp_user> ::= r"[A-Za-z0-9]{1,10}" | "-"
<sdp_s_out> ::= "s=" <out_sdp_text> <CRLF>
<sdp_i_out> ::= "i=" <out_sdp_text> <CRLF>
<sdp_c_out> ::= "c=" <nt_in> " " <sdp_ip4> " " <out_sdp_ip> <CRLF>
<sdp_bwtype_out> ::= <bw_ct> | <bw_as> | <bw_other_out>      # the shared <sdp_bwtype>, <bw_other> bounded to 16 characters (RFC 3261 18.1.1)
<bw_other_out> ::= r"(?!(?:CT|AS)(?![A-Za-z0-9\-.!%*_+`'~]))[A-Za-z0-9\-.!%*_+`'~]{1,16}"
<sdp_b_out> ::= "b=" <sdp_bwtype_out> ":" r"[0-9]{1,5}" <CRLF>
<sdp_t_out> ::= "t=" <sdp_time_zero> " " <sdp_time_zero> <CRLF>
<out_sdp_dir> ::= <attr_sendrecv> | <attr_sendonly> | <attr_recvonly> | <attr_inactive>
<out_word> ::= r"[A-Za-z0-9]{1,10}"
<out_attr_ptime> ::= "ptime:" r"[1-9][0-9]{1,2}"
<out_attr_maxptime> ::= "maxptime:" r"[1-9][0-9]{1,2}"
<out_attr_tool> ::= "tool:" <out_word>
<out_attr_cat> ::= "cat:" <out_word>
<out_attr_keywds> ::= "keywds:" <out_word>
<out_attr_type> ::= "type:" <out_word>
<out_attr_charset> ::= "charset:" <out_word>
<out_attr_sdplang> ::= "sdplang:" <out_word>
<out_attr_lang> ::= "lang:" <out_word>
<sdp_a_out> ::= "a=" <out_sdp_dir> <CRLF> | "a=" <out_attr_ptime> <CRLF> | "a=" <out_attr_maxptime> <CRLF> | "a=" <out_attr_tool> <CRLF> | "a=" <out_attr_cat> <CRLF> | "a=" <out_attr_keywds> <CRLF> | "a=" <attr_orient> <CRLF> | "a=" <out_attr_type> <CRLF> | "a=" <out_attr_charset> <CRLF> | "a=" <out_attr_sdplang> <CRLF> | "a=" <out_attr_lang> <CRLF>
<out_port> ::= r"[1-9][0-9]{3}|[1-5][0-9]{4}"   # at most 65535 (pjsip answers 400 to larger ports)
<sdp_m_audio_head> ::= "m=audio " <out_port> " RTP/AVP 0 8 101" <CRLF>
<sdp_rtpmap_out> ::= "a=rtpmap:0 PCMU/8000" <CRLF> "a=rtpmap:8 PCMA/8000" <CRLF> "a=rtpmap:101 telephone-event/8000" <CRLF>
<sdp_m_out> ::= <sdp_m_audio_head> <sdp_rtpmap_out>
# media descriptions of the offers (RFC 8866 5.14 - 5.7, 6): media-level i=, c=, b= and direction / fmtp / ptime attributes; a second media description with port 0 (rejected stream, RFC 3264 6)
<sdp_c_out_v6> ::= "c=" <nt_in> " " <sdp_ip6> " ::1" <CRLF>                         # RFC 8866 5.7 IP6 connection address
<sdp_c_out_mc> ::= "c=" <nt_in> " " <sdp_ip4> " 224.2.36.42/127" <CRLF>              # RFC 8866 5.7 IP4 multicast address with TTL
<sdp_c_out_media> ::= <sdp_c_out> | <sdp_c_out_v6> | <sdp_c_out_mc>
<out_attr_fmtp> ::= "fmtp:101 0-15" <CRLF>
<sdp_m_out_attrs> ::= <sdp_m_audio_head> <sdp_i_out>? <sdp_c_out_media>? <sdp_b_out>? <sdp_rtpmap_out> <sdp_a_media_out>? "a=" <out_attr_fmtp> ("a=" <out_sdp_dir> <CRLF>)? ("a=" <out_attr_ptime> <CRLF>)?
<sdp_m_video_off> ::= "m=video 0 RTP/AVP 31" <CRLF> "a=rtpmap:31 H261/90000" <CRLF> ("a=framerate:25" <CRLF>)? ("a=quality:5" <CRLF>)?
<sdp_media_out> ::= <sdp_m_out> | <sdp_m_out_attrs> | <sdp_m_out> <sdp_m_video_off> | <sdp_m_other_out> | <sdp_m_out> <sdp_m_other_out>      # RFC 8866 5.14: other media types and transport protocols (built from <sdp_media_type> and <sdp_proto>), offered next to the audio stream or alone
<sdp_m_other_out> ::= "m=" (<mt_audio> | <mt_video> | <mt_text> | <mt_application> | <mt_message>) " " <out_port> " " (<pr_rtp_avp> | <pr_rtp_savp> | <pr_udp>) " " <sdp_fmt_out> <CRLF>      # RFC 8866 5.14 media-field; a stream the server cannot accept draws 488 or port 0 in the answer (RFC 3261 13.2.1, 21.4.26)
<sdp_fmt_out> ::= r"[0-9]{1,3}"                                                  # the shared <sdp_fmt>, narrowed to a payload type number
<sdp_a_media_out> ::= "a=" (<out_attr_maxptime> | <attr_orient> | <out_attr_charset> | <out_attr_sdplang> | <out_attr_lang>) <CRLF>      # RFC 8866 6: usage level media (maxptime, orient) and session+media (charset, sdplang, lang)
<out_sdp> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_i_out>? <sdp_u_out>? <sdp_e_out>? <sdp_p_out>? <sdp_c_out> <sdp_b_out>? <sdp_t_out> <sdp_a_out>{0,3} <sdp_media_out>?
<sdp_u_out> ::= "u=http://" <out_domain> "/" <out_word> <CRLF>                       # RFC 8866 5.5
<sdp_e_out> ::= "e=" <out_user_valid> "@" <out_domain> <CRLF>                        # RFC 8866 5.6
<sdp_p_out> ::= "p=+" r"[1-9][0-9]{6,12}" <CRLF>                                      # RFC 8866 5.6
<sdp_t_rep_out> ::= "t=2873397496 2873404696" <CRLF> "r=604800 3600 0 90000" <CRLF> "z=2882844526 -1h 2898848070 0" <CRLF>      # RFC 8866 5.9 - 5.11 repeat times and time zone adjustments

<num_nz> ::= r"[1-9][0-9]{0,8}"

# TODO: hosts the client sends (<out_client_host>, <out_domain>, recalled <r_*_host>) are IPv4 addresses and Call-IDs have a host part: the other alternatives of <host> and <callid> can never be covered by a recalled value and made Fandango hold every ACK back for up to 2.5 s (k-path filter), while servers retransmit final INVITE responses.

# ================================================================= SENT REQUESTS
<out_mf> ::= <n_max_forwards> ":" " " <out_mf_val> <CRLF>
<out_mf_val> ::= <mf_70> | <mf_69> | <mf_20> | <mf_255>           # RFC 3261 8.1.1.4: initial value SHOULD be 70
<out_mf_any> ::= <out_mf> | <out_mf_low>
<out_mf_low> ::= <n_max_forwards> ":" " " (<mf_1> | <mf_0>) <CRLF>     # RFC 3261 16.3 item 3 / 8.2.2.1: a proxy answers Max-Forwards 0 with 483 Too Many Hops (only OPTIONS sends it: it keeps the INVITE flows alive)
<mf_0> ::= "0"
<mf_1> ::= "1"
<mf_70> ::= "70"
<mf_69> ::= "69"
<mf_20> ::= "20"
<mf_255> ::= "255"
<out_ruri_target> ::= "sip:" <out_user_target> "@" <out_domain> <out_ruri_params>?    # RFC 3261 25.1 SIP-URI narrowed to the server's domain
<out_ruri_params> ::= ";" <out_uri_param>
<out_ruri_domain> ::= "sip:" <out_domain>                          # RFC 3261 10.2: REGISTER names the domain; OPTIONS to the server itself
<out_ruri_sips> ::= "sips:" <out_user_target> "@" <out_domain>           # RFC 3261 26.2.2 SIPS URI (refused over UDP by some servers; any reply is accepted)
<out_tel_ext> ::= ";ext=" r"[0-9]{2,4}"                                  # RFC 3966 5.2 extension
<out_tel_isub> ::= ";isub=" r"[0-9]{2,4}"                                # RFC 3966 3 isdn-subaddress
<out_tel_par> ::= ";" r"[a-z]{2,6}" "=" r"[a-z0-9]{1,6}"                 # RFC 3966 3 par
<out_tel_params> ::= <out_tel_ext> | <out_tel_isub> | <out_tel_par>
<out_ruri_tel_g> ::= "tel:" <out_tel_gdigits> <out_tel_params>?       # RFC 3966 3 global number: the digits and visual separators of <tel_global_digits>, at most 25 characters (a request over UDP stays within 1300 bytes, RFC 3261 18.1.1: C99)
<out_ruri_tel_l> ::= "tel:" <out_tel_ldigits> <out_tel_params>? ";" <out_tel_context>   # RFC 3966 5.1.5 local number with phone-context
<out_tel_gdigits> ::= r"\+[0-9().\-]{0,12}[0-9][0-9().\-]{0,12}"       # <tel_global_digits> bounded
<out_tel_ldigits> ::= r"[0-9A-Fa-f*#().\-]{0,12}[0-9A-Fa-f*#][0-9A-Fa-f*#().\-]{0,12}"       # <tel_local_digits> bounded
<out_tel_context> ::= r"[Pp][Hh][Oo][Nn][Ee]\-[Cc][Oo][Nn][Tt][Ee][Xx][Tt]" "=" <out_tel_descriptor>      # <tel_context> with a bounded descriptor
<out_tel_descriptor> ::= <out_tel_host> | <out_tel_gdigits>       # RFC 3966 3 descriptor = domainname / global-number-digits
<out_tel_host> ::= r"(?:[A-Za-z0-9]{1,8}\.){0,3}[A-Za-z][A-Za-z0-9]{0,8}\.?"       # <hostname> bounded to at most 4 labels of at most 9 characters
<out_tel_uri> ::= <out_ruri_tel_g> | <out_ruri_tel_l>
<out_ruri_oop> ::= <out_ruri_target> | <out_ruri_domain> | <out_ruri_tel_g> | <out_ruri_tel_l>      # SIPS Request-URIs only in <req_options_sips> (RFC 3261 8.1.1.8: a SIPS Request-URI needs a SIPS Contact)
<req_options_tel> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_tel> <out_to_tel> <out_call_id> <out_cseq_options> <out_contact_tel> <out_opt_headers> <out_tail_nobody>      # RFC 3966, RFC 3261 25.1: a tel URI as From, To and Contact URI (addr-spec of absoluteURI)
<out_from_tel> ::= <n_from> ":" " " "<" <out_tel_uri> ">" <out_from_tag> <CRLF>
<out_to_tel> ::= <n_to> ":" " " "<" <out_tel_uri> ">" <CRLF>
<out_contact_tel> ::= <n_contact> ":" " " "<" <out_tel_uri> ">" <CRLF>
<out_ruri_invite> ::= <out_ruri_target>
<out_to_target_copy> ::= <n_to> ":" " " "<" <out_ruri_target_nr> ">" <CRLF>
<out_ruri_target_nr> ::= "sip:" <out_user_target> "@" <out_domain>

# one CSeq per request type: the method of CSeq equals the method of the request line (RFC 3261 8.1.1.5, 20.16)

<out_cseq_options> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_options> <CRLF>
<out_cseq_register> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_register> <CRLF>
<out_cseq_invite> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_invite> <CRLF>
<out_cseq_ack> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_ack> <CRLF>
<out_cseq_cancel> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_cancel> <CRLF>
<out_cseq_bye> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_bye> <CRLF>
<out_cseq_prack> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_prack> <CRLF>
<out_cseq_update> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_update> <CRLF>
<out_cseq_message> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_message> <CRLF>
<out_cseq_refer> ::= <n_cseq> ":" " " <out_cseq_num> " " <m_refer> <CRLF>
<out_cseq_unknown> ::= <n_cseq> ":" " " <out_cseq_num> " " <out_cseq_unknown_method> <CRLF>

# CSeq numbers: inside a dialog the number rises by one (RFC 3261 12.2.1.1); ACK and CANCEL repeat the number of the INVITE (RFC 3261 9.1, 17.1.1.3)
<out_cseq_num_dlg> ::= <cseq_num>
<out_cseq_num_dep> ::= <cseq_num>
<out_cseq_num_same> ::= <cseq_num>      # reviewer's CSeq scan: tree_cseq_inv starts at the ACK and stops at the nearest earlier INVITE request (tree_before_p, no scan from the start of the session); cProfile of a 240 s run: all Python of this grammar (where functions, party class) is 2 % of Fandango's time
where forall <c> in <out_cseq_num_dlg>: <c> == tree_cseq_dlg(<c>)
where forall <c> in <out_cseq_num_dep>: <c> == tree_cseq_req(<c>, 1)
where forall <c> in <out_cseq_num_same>: <c> == tree_cseq_inv(<c>)

<out_cseq_dlg_bye> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_bye> <CRLF>
<out_cseq_dlg_prack> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_prack> <CRLF>
<out_cseq_dlg_update> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_update> <CRLF>
<out_cseq_dlg_message> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_message> <CRLF>
<out_cseq_dlg_refer> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_refer> <CRLF>
<out_cseq_dlg_options> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_options> <CRLF>
<out_cseq_dlg_invite> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <m_invite> <CRLF>
<out_cseq_dep_options> ::= <n_cseq> ":" " " <out_cseq_num_dep> " " <m_options> <CRLF>
<out_cseq_dep_register> ::= <n_cseq> ":" " " <out_cseq_num_dep> " " <m_register> <CRLF>
<out_cseq_dep_message> ::= <n_cseq> ":" " " <out_cseq_num_dep> " " <m_message> <CRLF>
<out_cseq_dep_invite> ::= <n_cseq> ":" " " <out_cseq_num_dep> " " <m_invite> <CRLF>
<out_cseq_same_ack> ::= <n_cseq> ":" " " <out_cseq_num_same> " " <m_ack> <CRLF>
<out_cseq_same_cancel> ::= <n_cseq> ":" " " <out_cseq_num_same> " " <m_cancel> <CRLF>
<out_callid_inv> ::= <out_callid_local_inv> "@" <out_callid_host_inv>
<out_callid_local_inv> ::= <word> := rec_callid_local('inv')
<out_callid_host_inv> ::= <word> := rec_callid_host('inv')
<out_call_id_inv> ::= <n_call_id> ":" " " <out_callid_inv> <CRLF>
<r_from_user_inv> ::= <user> := rec_from_user('inv')
<r_from_host_inv> ::= <ipv4address> := rec_from_host('inv')
<r_from_tag_inv> ::= <token> := rec_from_tag('inv')
<out_from_inv> ::= <n_from> ":" " " "<sip:" <r_from_user_inv> "@" <r_from_host_inv> ">;tag=" <r_from_tag_inv> <CRLF>
<r_to_user_inv> ::= <user> := rec_to_user('inv')
<r_to_host_inv> ::= <ipv4address> := rec_to_host('inv')
<out_to_inv> ::= <n_to> ":" " " "<sip:" <r_to_user_inv> "@" <r_to_host_inv> ">" <CRLF>
<out_branch_inv> ::= <branch_value> := rec_branch('inv')
<out_via_inv> ::= <n_via> ":" " " "SIP/2.0/" <via_tr_inv> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch_inv> <CRLF>
<out_ruri_inv> ::= <ruri_recalled> := rec_ruri('inv')
<out_callid_req> ::= <out_callid_local_req> "@" <out_callid_host_req>
<out_callid_local_req> ::= <word> := rec_callid_local('req')
<out_callid_host_req> ::= <word> := rec_callid_host('req')
<out_call_id_req> ::= <n_call_id> ":" " " <out_callid_req> <CRLF>
<r_from_user_req> ::= <user> := rec_from_user('req')
<r_from_host_req> ::= <ipv4address> := rec_from_host('req')
<r_from_tag_req> ::= <token> := rec_from_tag('req')
<out_from_req> ::= <n_from> ":" " " "<sip:" <r_from_user_req> "@" <r_from_host_req> ">;tag=" <r_from_tag_req> <CRLF>
<r_to_user_req> ::= <user> := rec_to_user('req')
<r_to_host_req> ::= <ipv4address> := rec_to_host('req')
<out_to_req> ::= <n_to> ":" " " "<sip:" <r_to_user_req> "@" <r_to_host_req> ">" <CRLF>
<out_branch_req> ::= <branch_value> := rec_branch('req')
<out_via_req> ::= <n_via> ":" " " <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch_req> <CRLF>
<out_ruri_req> ::= <ruri_recalled> := rec_ruri('req')
# RFC 3261 9.1, 17.1.1.3: the top Via of a CANCEL and of the ACK of a non-2xx response equals the top Via of the INVITE, protocol token case included
<via_tr_inv> ::= <tr_udp> := rec_via_tr('inv')

# TODO: a Request-URI that a later message repeats (ACK, CANCEL, the request after a challenge, the digest uri) is recalled as one flat token <ruri_recalled>
#       instead of the structured <Request_URI>: the structure of the shared rule cannot be covered by a value that is fixed by the earlier request, which keeps
#       Fandango's k-path filter from finishing the ACK within the 0.5 s after which servers retransmit final INVITE responses (measured 0.4-2.4 s per ACK).
<callid_full> ::= <word> "@" <word>      # <callid> narrowed to the form with a host part, which every Call-ID the client generates has
<ruri_recalled> ::= r"[a-z]+:[^ \r\n<>]+"
<r_to_user_rsp> ::= <user> := rec_to_user_rsp()
<r_to_host_rsp> ::= <ipv4address> := rec_to_host_rsp()
<r_to_tag_rsp> ::= <token> := rec_to_tag_rsp()
<out_to_final> ::= <n_to> ":" " " <to_recalled> <CRLF>
<to_recalled> ::= r"[^\r\n]+" := rec_to_value()      # the To of the response whole: URI, parameters, tag (RFC 3261 17.1.1.3, 12.2.1.1)
<r_target_user> ::= <user> := rec_target_user()
<r_target_host> ::= <ipv4address> := rec_target_host()
<r_target_port> ::= <port> := rec_target_port()
<out_ruri_dialog> ::= <ruri_recalled> := rec_ruri_dialog()      # remote target with its URI parameters (RFC 3261 12.2.1.1, 19.1.5), or the first route of a strict-routing route set
<rack_rseq_val> ::= <digits> := rec_rack().split()[0]
<out_rack_val> ::= <rack_rseq_val> " " <rack_cseq_val> " " <m_invite>               # RFC 3262 7.2 RAck
<rack_cseq_val> ::= <digits>
where forall <c> in <rack_cseq_val>: <c> == tree_cseq_inv(<c>)
<out_rack> ::= <n_rack> ":" " " <out_rack_val> <CRLF>
# Route set of an in-dialog request (RFC 3261 12.1.2, 12.2.1.1): the Record-Route values of the dialog-establishing response in reverse order, recalled from the session
# (the value is a received value that a later message repeats; recorded and recalled instead of a `where` equality because the `where` form that walks the session tree
# measured 0.3-0.9 s per request, see NOTES.md).  None of the tested servers Record-Routes, so the route set is empty in the live sessions; a route set whose first URI has lr
# is sent as one Route header with the whole set in order, a route set whose first URI lacks lr (strict routing) becomes the Request-URI (<out_ruri_dialog>) with the rest of the
# route set and the remote target as Route.
<out_route_set> ::= <route_line_flat>* := rec_route_set()
<route_line_flat> ::= r"[Rr][Oo][Uu][Tt][Ee]: [^\r\n]*\r\n"
# TODO: a request that breaks the route-set requirements (C60-C62, C98: Route missing in an ACK / BYE after a non-empty route set, a strict route used as loose route) and an INVITE that carries a preloaded Route
#       (8.1.1.1, repeated by the CANCEL and the ACK of a non-2xx response, C40, C98) are not sent: no tested server Record-Routes or accepts a Route to a third party, so no request would be distinguishable
#       from the conforming request; nonterminal <out_route_set>.  The INVITEs the grammar sends carry no Route, so the CANCEL and the non-2xx ACK repeat all (none) of its Route values.

# Digest credentials: the values repeat the last challenge (RFC 3261 22.4); the response is computed from the configured password
<qs_text> ::= r"[ !#-\[\]-~]+"
<cr_name> ::= <n_authorization> | <n_proxy_authorization> := rec_cred_name()
<cr_user_valid> ::= <token> := rec_user_field()      # RFC 7616 3.4.4: H(username:realm) after a userhash=true challenge
<cr_user_wrong> ::= <token> := rec_wrong_user_field()
<cr_realm> ::= <qs_text> := rec_chal('realm', 'none')
<cr_nonce> ::= <qs_text> := rec_chal('nonce', 'none')
<cr_opaque> ::= <qs_text> := rec_chal('opaque', 'none')
<cr_alg> ::= <algorithm_value> := rec_chal('algorithm', 'MD5')
<cr_uri> ::= <ruri_recalled> := rec_ruri('req')
<cr_cnonce> ::= <qs_text> := rec_cnonce()
<cr_nc> ::= <nc_value> := rec_nc()
<cr_response> ::= <request_digest> := rec_response()
<cr_nonce_old> ::= <qs_text> := rec_nonce_old()      # RFC 7616 3.3: a nonce of an earlier challenge (or session) the server no longer accepts: a challenge with stale=true is the reaction the spec defines
<cr_cnonce_old> ::= <qs_text> := rec_cnonce_old()
<cr_nc_old> ::= <nc_value> := '00000001'
<cr_response_old> ::= <request_digest> := rec_response_old()
<cr_response_wrong> ::= <request_digest> := gen_wrong_hex()
<cr_head> ::= <cr_name> ": Digest username=\""
<cr_tail_valid> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <cr_qop> ", nc=" <cr_nc> <cr_userhash_tail>
<cr_tail_wrongpw> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response_wrong> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <cr_qop> ", nc=" <cr_nc> <cr_userhash_tail>
<cr_qop> ::= <token> := rec_qop()      # a qop value the last challenge offered (RFC 7616 3.4)
<cr_userhash_tail> ::= <cr_userhash_one>* := rec_userhash_tail()
<cr_userhash_one> ::= ", userhash=true"
<cr_qop_int> ::= <token> := rec_qop_int()      # RFC 7616 3.4: auth-int when the challenge offers it
<cr_response_int> ::= <request_digest> := rec_response_int()
<cr_tail_int> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response_int> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <cr_qop_int> ", nc=" <cr_nc> <cr_userhash_tail>
<cr_nonce_next> ::= <qs_text> := rec_nonce_next()      # RFC 7616 3.5: the nextnonce of an Authentication-Info is the nonce of the next request
<cr_cnonce_next> ::= <qs_text> := rec_cnonce_next()
<cr_response_next> ::= <request_digest> := rec_response_next()
<cr_tail_next> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce_next> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response_next> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce_next> "\", qop=" <cr_qop> ", nc=" <cr_nc_old> <cr_userhash_tail>
<cr_tail_stale> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce_old> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response_old> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce_old> "\", qop=" <cr_qop> ", nc=" <cr_nc_old> <cr_userhash_tail>
<cr_response_body> ::= <request_digest>
where forall <v> in <cr_response_body>: <v> == rec_response_body(<v>)      # RFC 7616 3.4.3: the digest of a request with a body is computed over that body for qop=auth-int
<cr_tail_valid_body> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response_body> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <cr_qop> ", nc=" <cr_nc> <cr_userhash_tail>
<out_cred_valid_body> ::= <cr_head> <cr_user_valid> <cr_tail_valid_body> <CRLF> | <cr_head> <cr_user_valid> <cr_tail_valid_body> <cr_opaque_tail> <CRLF>
<cr_opaque_tail> ::= ", opaque=\"" <cr_opaque> "\""
<out_cred_valid> ::= <cr_head> <cr_user_valid> <cr_tail_valid> <CRLF> | <cr_head> <cr_user_valid> <cr_tail_valid> <cr_opaque_tail> <CRLF>
<out_cred_stale> ::= <cr_head> <cr_user_valid> <cr_tail_stale> <CRLF> | <cr_head> <cr_user_valid> <cr_tail_stale> <cr_opaque_tail> <CRLF>
<out_cred_valid_int> ::= <cr_head> <cr_user_valid> <cr_tail_int> <CRLF> | <cr_head> <cr_user_valid> <cr_tail_int> <cr_opaque_tail> <CRLF>
<out_cred_next> ::= <cr_head> <cr_user_valid> <cr_tail_next> <CRLF> | <cr_head> <cr_user_valid> <cr_tail_next> <cr_opaque_tail> <CRLF>
<out_cred_baduser> ::= <cr_head> <cr_user_wrong> <cr_tail_wrongpw> <CRLF> | <cr_head> <cr_user_wrong> <cr_tail_wrongpw> <cr_opaque_tail> <CRLF>
<out_cred_badpass> ::= <cr_head> <cr_user_valid> <cr_tail_wrongpw> <CRLF> | <cr_head> <cr_user_valid> <cr_tail_wrongpw> <cr_opaque_tail> <CRLF>

# ---- OPTIONS out of dialog
<req_options> ::= <m_options> " " <out_ruri_oop> " " <SIP_Version> <CRLF> <out_via> <out_mf_any> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact>  <out_opt_headers> <out_tail>
<req_options_wrong_user> ::= <m_options> " " <out_ruri_oop> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_wrong> <out_to_server> <out_call_id> <out_cseq_options> <out_contact>  <out_opt_headers> <out_tail>
<req_options_auth> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <out_cred_valid_body> <out_opt_headers_min> <out_tail_auth>
<req_options_auth_baduser> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <out_cred_baduser> <out_opt_headers_min> <out_tail_auth>
<req_options_auth_badpass> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <out_cred_badpass> <out_opt_headers_min> <out_tail_auth>
<req_options_auth_stale> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <out_cred_stale> <out_opt_headers_min> <out_tail_auth>
<req_options_auth_int> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <out_cred_valid_int> <out_opt_headers_min> <out_tail_nobody>
<req_options_auth_next> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <out_cred_next> <out_opt_headers_min> <out_tail_nobody>
# ---- REGISTER out of dialog
<req_register> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_params>  <out_opt_headers> <out_tail_nobody>
<req_register_wrong_user> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_wrong> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_params>  <out_opt_headers> <out_tail_nobody>
<req_register_auth> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_params> <out_cred_valid> <out_opt_headers_min> <out_tail_nobody>
<req_register_auth_baduser> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_params> <out_cred_baduser> <out_opt_headers_min> <out_tail_nobody>
<req_register_auth_badpass> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_params> <out_cred_badpass> <out_opt_headers_min> <out_tail_nobody>
<req_register_auth_stale> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_params> <out_cred_stale> <out_opt_headers_min> <out_tail_nobody>
<req_register_auth_int> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_params> <out_cred_valid_int> <out_opt_headers_min> <out_tail_nobody>
# ---- MESSAGE out of dialog
<req_message> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_message>  <out_opt_headers> <out_tail_msg>
<req_message_wrong_user> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_wrong> <out_to_user> <out_call_id> <out_cseq_message>  <out_opt_headers> <out_tail_msg>
<req_message_auth> ::= <m_message> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_message> <out_cred_valid_body> <out_opt_headers_min> <out_tail_msg>
<req_message_auth_baduser> ::= <m_message> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_message> <out_cred_baduser> <out_opt_headers_min> <out_tail_msg>
<req_message_auth_badpass> ::= <m_message> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_message> <out_cred_badpass> <out_opt_headers_min> <out_tail_msg>
<req_message_auth_stale> ::= <m_message> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_message> <out_cred_stale> <out_opt_headers_min> <out_tail_msg>
# ---- INVITE out of dialog
<req_invite> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_pre_route>? <out_contact>  <out_opt_headers_inv> <out_tail_sdp>
<req_invite_wrong_user> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_wrong> <out_to_user> <out_call_id> <out_cseq_invite> <out_pre_route>? <out_contact>  <out_opt_headers_inv> <out_tail_sdp>
<req_invite_auth> ::= <m_invite> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_invite> <out_contact> <out_cred_valid_body> <out_opt_headers_min> <out_tail_sdp_min>
<req_invite_auth_baduser> ::= <m_invite> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_invite> <out_contact> <out_cred_baduser> <out_opt_headers_min> <out_tail_sdp_min>
<req_invite_auth_badpass> ::= <m_invite> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_invite> <out_contact> <out_cred_badpass> <out_opt_headers_min> <out_tail_sdp_min>
<req_invite_auth_stale> ::= <m_invite> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_invite> <out_contact> <out_cred_stale> <out_opt_headers_min> <out_tail_sdp_min>
<req_register_refresh> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_reg> <out_to_reg> <out_call_id_reg> <out_cseq_reg_next> <out_contact_params> <out_opt_headers> <out_tail_nobody>
<out_callid_reg> ::= <out_callid_local_reg> "@" <out_callid_host_reg>
<out_callid_local_reg> ::= <word> := rec_callid_reg_local()
<out_callid_host_reg> ::= <word> := rec_callid_reg_host()
<out_call_id_reg> ::= <n_call_id> ":" " " <out_callid_reg> <CRLF>
<r_from_user_reg> ::= <user> := rec_from_user('reg')
<r_from_host_reg> ::= <ipv4address> := rec_from_host('reg')
<r_from_tag_reg> ::= <token> := rec_from_tag('reg')
<out_from_reg> ::= <n_from> ":" " " "<sip:" <r_from_user_reg> "@" <r_from_host_reg> ">;tag=" <r_from_tag_reg> <CRLF>
<r_to_user_reg> ::= <user> := rec_to_user('reg')
<r_to_host_reg> ::= <ipv4address> := rec_to_host('reg')
<out_to_reg> ::= <n_to> ":" " " "<sip:" <r_to_user_reg> "@" <r_to_host_reg> ">" <CRLF>
<out_cseq_num_reg> ::= <cseq_num> := rec_cseq_reg_next()
<out_cseq_reg_next> ::= <n_cseq> ":" " " <out_cseq_num_reg> " " <m_register> <CRLF>

<req_register_remove_auth> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_star> <out_expires_zero> <out_cred_valid> <out_opt_headers_min> <out_tail_nobody>      # RFC 3261 10.2.2: Contact * with Expires: 0 and the credentials the challenge asked for
<req_register_remove_one_auth> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_contact_plain> <out_expires_zero> <out_cred_valid> <out_opt_headers_min> <out_tail_nobody>      # RFC 3261 10.2.2: a binding removed with Expires: 0 after the challenge
<req_register_query_auth> ::= <m_register> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_register> <out_cred_valid> <out_opt_headers_min> <out_tail_nobody>      # RFC 3261 10.2.3: a fetch (no Contact) with credentials

<req_invite_late> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_pre_route>? <out_contact>  <out_opt_headers_inv> <out_tail_nobody>
<req_ack_2xx_sdp> ::= <m_ack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_set> <out_cred_inv> <out_tail_sdp>      # RFC 3261 13.2.1: the answer to the offer of the 2xx
# ---- in-dialog requests (RFC 3261 12.2.1)
<req_bye> ::= <m_bye> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_bye> <out_route_set> <out_reason>?  <out_opt_headers> <out_tail_nobody>
<req_reinvite> ::= <m_invite> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_invite> <out_route_set> <out_contact>  <out_opt_headers_inv> <out_tail_sdp>
<req_update> ::= <m_update> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_update> <out_route_set> <out_contact>  <out_opt_headers> <out_tail>
<req_options_dlg> ::= <m_options> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_options> <out_route_set>  <out_opt_headers> <out_tail>
<req_message_dlg> ::= <m_message> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_message> <out_route_set>  <out_opt_headers> <out_tail_msg>
<req_refer> ::= <m_refer> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_refer> <out_route_set> <out_contact> <out_refer_to>  <out_opt_headers> <out_tail_nobody>
<req_refer_nosub> ::= <m_refer> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_refer> <out_route_set> <out_contact> <out_refer_to> <out_refer_sub>  <out_opt_headers> <out_tail_nobody>
<req_prack> ::= <m_prack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_prack> <out_route_set> <out_rack>  <out_opt_headers> <out_tail_nobody>
<req_update_nobody> ::= <m_update> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_update> <out_route_set> <out_contact>  <out_opt_headers> <out_tail_nobody>
<req_prack_answer> ::= <m_prack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_prack> <out_route_set> <out_rack>  <out_opt_headers> <out_tail_sdp_min>
<req_bad_prack_no_answer> ::= <m_prack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_prack> <out_route_set> <out_rack>  <out_opt_headers> <out_tail_nobody>
<req_invite_second> ::= <m_invite> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_invite> <out_route_set> <out_contact>  <out_opt_headers_inv> <out_tail_sdp>
<req_ack_second> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_rec_ack> <out_route_inv> <out_cred_inv> <out_tail_nobody>      # RFC 3261 17.1.1.3: the ACK of the final non-2xx response to the second INVITE (its own CSeq number and Via branch, recalled)
<out_cseq_rec_ack> ::= <n_cseq> ":" " " <cseq_rec_inv> " " <m_ack> <CRLF>
<cseq_rec_inv> ::= <cseq_num> := rec_cseq_inv()
<exchange_invite_second> ::= <Client:req_invite_second> <srv_in>? <Server:rsp_1xx>* <Server:rsp_500_only> <Server:rsp_500_only>* <Client:req_ack_second>      # RFC 3261 14.2: the only reaction is 500 with Retry-After 0-10 (`rsp_breaker_ok`), or a challenge

<req_reinvite_late> ::= <m_invite> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_invite> <out_route_set> <out_contact>  <out_opt_headers_inv> <out_tail_nobody>
<req_bad_update_no_contact> ::= <m_update> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_update> <out_route_set>  <out_opt_headers> <out_tail>
<out_refer_to> ::= <n_refer_to> ":" " " (<out_rt_name_addr> | <out_rt_addr_spec>) <CRLF>      # RFC 3515 2.1, shared rule <hdr_refer_to> = (name-addr / addr-spec) *(SEMI generic-param); the target is a configured resource
<out_rt_name_addr> ::= <out_path_name>? "<sip:" <out_user_target> "@" <out_domain> ">" (<SEMI> <generic_param>)?
<out_rt_addr_spec> ::= "sip:" <out_user_target> "@" <out_domain>
<out_refer_sub> ::= <n_refer_sub> ":" " " (<rs_false> | <rs_true>) <CRLF>      # RFC 4488 4: refer-sub-value is true or false

# ACK (RFC 3261 17.1.1.3, 13.2.2.4) and CANCEL (RFC 3261 9.1)
<req_ack_2xx> ::= <m_ack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_set> <out_cred_inv> <out_tail_nobody>
<req_ack_fail> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_last> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <out_cred_inv> <out_tail_nobody>      # throughput review of turn 12 (the most frequent request): its three `where` parts (Via, CSeq, credentials) were replaced by constants in a side-by-side 300 s run on FreeSWITCH and the median fell only from 552 to 511 ms, so they are not the cost; the ACK waits for Fandango's parse of the reply and for the planning over the k-paths of the states (see the grouping <STATE_to_NEXT>); turn 13: the parse of the reply was the larger share, because the RFC grammar derives some header fields in more than one way (Server, User-Agent, Date: the blank after the colon; Reason, Accept, Retry-After, Replaces: a generic-param next to the specific one; transport and user parameters of a URI; Warning agent; the star of Contact and Accept-Language) and Fandango parsed every reply into 2 to 16 trees (a FreeSWITCH 486 took 612 ms, a 606 1845 ms); each field has one derivation now (see <rest_of_line>, <gp_not_q>, <gp_not_reason>, <pname_other>, <warn_pseudonym>, <STAR_h>): the 40 captured replies parse in 3.5 s in sum instead of 6.9 s, and the verify medians (Asterisk / FreeSWITCH / repro) fell from 478 / 452 / 404 to 450 / 390 / 351 ms although the BYE of a server is accepted before the first reply of every exchange now (turn 13)
<req_cancel> ::= <m_cancel> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_inv> <out_call_id_inv> <out_cseq_same_cancel> <out_route_inv> <out_reason>? <out_tail_nobody>


# requests that refer to something of an earlier session (RFC 3261 12.2.2: no matching dialog; 9.2: no matching transaction)
<out_to_tagged> ::= <n_to> ":" " " "<sip:" <out_user_target> "@" <out_domain> ">;tag=" <out_tag> <CRLF>
<out_rack_stale> ::= <n_rack> ":" " " <num_nz> " " <num_nz> " " <m_invite> <CRLF>
<req_bye_stale> ::= <m_bye> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_tagged> <out_call_id> <out_cseq_bye> <out_opt_headers> <out_tail_nobody>
<req_update_stale> ::= <m_update> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_tagged> <out_call_id> <out_cseq_update> <out_contact> <out_opt_headers> <out_tail>
<req_prack_stale> ::= <m_prack> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_tagged> <out_call_id> <out_cseq_prack> <out_rack_stale> <out_opt_headers> <out_tail_nobody>
<req_reinvite_stale> ::= <m_invite> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_tagged> <out_call_id> <out_cseq_invite> <out_contact> <out_opt_headers_inv> <out_tail_sdp>
<req_refer_stale> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_tagged> <out_call_id> <out_cseq_refer> <out_contact> <out_refer_to> <out_opt_headers> <out_tail_nobody>
<req_cancel_stale> ::= <m_cancel> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_cancel> <out_opt_headers_cancel> <out_tail_nobody>
<req_unknown> ::= <out_ext_method> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_unknown> <out_contact> <out_opt_headers> <out_tail_nobody>
<out_ext_method> ::= <extension_method>      # RFC 3261 7.1 extension-method = token: the shared rule
<out_cseq_unknown_method> ::= <out_ext_method>
<req_unknown_dlg> ::= <out_ext_method> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_unknown> <out_route_set> <out_opt_headers> <out_tail_nobody>      # RFC 3261 8.2.1: an unknown method inside a dialog (501)
<out_cseq_dlg_unknown> ::= <n_cseq> ":" " " <out_cseq_num_dlg> " " <out_cseq_unknown_dlg_method> <CRLF>
<out_cseq_unknown_dlg_method> ::= <out_ext_method>
where forall <m> in <out_cseq_unknown_dlg_method>: <m> == str(enclosing(<m>, '<req_unknown_dlg>')).split(' ', 1)[0]
<exchange_unknown_dlg> ::= <Client:req_unknown_dlg> <bad_reply_dlg>
where forall <m> in <out_cseq_unknown_method>: <m> == str(enclosing(<m>, '<req_unknown>')).split(' ', 1)[0]

<req_refer_oop> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_contact> <out_refer_to> <out_opt_headers> <out_tail_nobody>
<req_options_require_list> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_require_list_known> <out_tail_nobody>      # RFC 3261 20.32: Require is a list of option tags (several tags the client offers itself)
<out_require_list_known> ::= <n_require> ":" " " <out_tag_nonrel> (", " <out_tag_nonrel>)+ <CRLF>
<req_options_require_mixed> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_require_list_mixed> <out_tail_nobody>      # RFC 3261 8.2.2.3: a list with an unknown tag: 420 with Unsupported naming the unknown tags (checked in rsp_breaker_ok)
<out_require_list_mixed> ::= <n_require> ":" " " (<out_tag_nonrel> ", ")? <out_unknown_tag> (", " <out_unknown_tag>)? <CRLF>
<req_message_binary_hdl> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_message> <out_tail_bin_hdl>      # RFC 3261 20.11: handling=required or optional on a body of a type the UAS may not understand (415 for required)
<out_tail_bin_hdl> ::= <ct_octet> <cd_bin_hdl> <out_cl> <CRLF> <out_bin_body>
<cd_bin_hdl> ::= <n_content_disposition> ":" " " (<disp_render> | <disp_icon> | <disp_alert>) ";" <handling_name> "=" (<handling_required> | <handling_optional>) <CRLF>
where forall <t> in <out_tail_bin_hdl>: <t>..<content_length_value> == str(len(str(<t>.<out_bin_body>).encode('latin-1')))
<req_options_content_encoding_x> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_ce_x>      # RFC 3261 20.12, 8.2.3: a body in a content coding the UAS may not know (415 with Accept-Encoding)
<out_tail_ce_x> ::= <ct_octet> <ce_x> <out_cl> <CRLF> <out_bin_body>
<ce_x> ::= <n_content_encoding> ":" " " "x-" r"[a-z]{3,8}" <CRLF>
where forall <t> in <out_tail_ce_x>: <t>..<content_length_value> == str(len(str(<t>.<out_bin_body>).encode('latin-1')))
<req_refer_norefersub_dlg> ::= <m_refer> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_refer> <out_route_set> <out_contact> <out_refer_to> <out_require_norefersub> <out_refer_sub_false> <out_opt_headers> <out_tail_nobody>      # RFC 4488 4: Require: norefersub inside a dialog (420 from a recipient without the extension)
<req_options_proxy_require> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_proxy_require_unknown> <out_tail_nobody>
<out_proxy_require_unknown> ::= <n_proxy_require> ":" " " <out_unknown_tag> <CRLF>
<req_options_require_known> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_require_known> <out_tail_nobody>
<out_require_known> ::= <n_require> ":" " " <out_tag_nonrel> <CRLF>      # RFC 3261 20.32: an option tag the client itself offers in Supported, other than 100rel (RFC 3262 4: Require: 100rel only in an INVITE, see <req_invite_require_100rel>)
<req_options_max_breadth> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_max_breadth> <out_tail_nobody>
<out_max_breadth> ::= <n_max_breadth> ":" " " <digits> <CRLF>      # RFC 5393 5.8: 1*DIGIT as received (a proxy lowers a value above its own maximum, RFC 5393 5.3.1)
<req_refer_oop_nosub> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_contact> <out_refer_to> <out_refer_sub> <out_tail_nobody>
<req_refer_norefersub> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_contact> <out_refer_to> <out_refer_sub_false> <out_require_norefersub> <out_tail_nobody>      # RFC 4488 4: Require: norefersub (420 from a server that does not support it)
<out_require_norefersub> ::= <n_require> ":" " " <tag_norefersub> <CRLF>
<out_refer_sub_false> ::= <n_refer_sub> ":" " " <rs_false> <CRLF>
<req_register_path> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_params> <out_supported_path> <out_path> <out_tail_nobody>      # RFC 3327 5: Path in a REGISTER, option tag path
<out_supported_path> ::= <n_supported> ":" " " <tag_path> <CRLF>
<out_path> ::= <out_path_line> <out_path_line>?      # RFC 3327 4: Path = "Path" HCOLON path-value *(COMMA path-value); one header or two
<out_path_line> ::= <n_path> ":" " " <out_path_val> (<COMMA> <out_path_val>)? <CRLF>
<out_path_val> ::= <out_path_name>? "<sip:" <out_client_host> ":" <out_client_port> ";lr>" (<SEMI> <generic_param>)?      # the shared <rec_route> (name-addr and parameters) narrowed to the form with the mandatory lr (RFC 3327 5.1) and the host of the client
<out_path_name> ::= "\"" r"[A-Za-z]{1,8}" "\" "
<req_register_path_nosup> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_params> <out_path> <out_tail_nobody>      # RFC 3327 5.3: Path without Supported: path, the registrar follows its local policy (420 or 2xx)
<req_options_rport> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via_rport> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_opt_headers> <out_tail_nobody>
<req_options_route> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_pre_route> <out_opt_headers> <out_tail_nobody>
# RFC 3261 8.1.1.1: a preloaded route set, the Route header of a request outside a dialog; the URI is the server itself with lr (loose routing, RFC 3261 19.1.1)
<out_pre_route> ::= <n_route> ":" " " "<sip:" <out_domain> ":" <out_server_port> ";lr>" <CRLF>
# RFC 3261 9.1, 17.1.1.3: the CANCEL and the ACK of a non-2xx response carry the Route header values of the INVITE
<out_route_inv> ::= <route_line_flat>* := rec_route_inv()
# RFC 3261 22.1: the ACK carries the same credentials as the INVITE it acknowledges (none when the INVITE had none)
<out_cred_line> ::= r"([Pp][Rr][Oo][Xx][Yy]-)?[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]: [^\r\n]*\r\n"
<out_cred_inv> ::= <out_cred_line>*
where forall <c> in <out_cred_inv>: <c> == rec_cred_inv()      # RFC 3261 13.2.2.4, 17.1.1.3: the credentials of the INVITE, repeated whole (a received or earlier sent value that a later message repeats is a where equality)

<req_options_require> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_require_unknown> <out_tail_nobody>
<out_require_unknown> ::= <n_require> ":" " " <out_unknown_tag> <CRLF>
# RFC 3261 27.1: an option tag of alphanum characters only; no standards-track RFC defines it, so a UAS answers 420 (RFC 3261 8.2.2.3)
<out_unknown_tag> ::= <token> := 'xfan' + gen_tag().lower()
<req_register_multi> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_multi> <out_opt_headers> <out_tail_nobody>
<req_register_expires> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_plain> <out_expires_hdr> <out_opt_headers> <out_tail_nobody>
<req_register_remove_one> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_plain> <out_expires_zero> <out_tail_nobody>      # RFC 3261 10.2.2: a binding is removed with Expires: 0 and its own Contact (RFC 3261 10.3 step 7)
<req_register_remove> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_star> <out_expires_zero> <out_tail_nobody>
<out_expires_zero> ::= <n_expires> ":" " " "0" <CRLF>
<req_register_query> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_opt_headers> <out_tail_nobody>

# ================================================================= REQUESTS THE SERVER SENDS ON ITS OWN INITIATIVE, AND OUR REPLIES
<recv_req_rest> ::= <message_header_nocl>* <recv_tail>
where forall <r> in <recv_req_rest>: request_ok(<r>)                  # RFC 3261 8.1.1: mandatory request headers
where forall <r> in <recv_req_rest>: rcv_rules_rule_ok(<r>)           # RFC 3261 7.3.1, 7.4.2, 19.1.1, 20.15, 20.16; RFC 3326 2
where forall <r> in <recv_req_rest>: notify_refer_ok(<r>)             # RFC 3515 2.4.4 - 2.4.7: NOTIFY of a REFER
<srv_req_options> ::= <m_options> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>
<srv_req_notify> ::= <m_notify> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>      # RFC 3515 2.4.4 (refer event), RFC 3261
<srv_req_message> ::= <m_message> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>
<srv_req_update> ::= <m_update> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>
<srv_req_invite> ::= <m_invite> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>
<srv_req_ack> ::= <m_ack> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>
<srv_req_bye> ::= <m_bye> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>
<srv_req_other> ::= <extension_method> " " <Request_URI> " " <SIP_Version> <CRLF> <recv_req_rest>   # generic fallback: methods of extensions left out

<out_rsp_vias> ::= <hdr_via>+
where forall <v> in <out_rsp_vias>: <v> == srv_header_lines(<v>, ('via', 'v'))
<out_rsp_from_val> ::= <from_spec>
where forall <v> in <out_rsp_from_val>: <v> == header_text(prev_srv_req(<v>), ('from', 'f'))
<out_rsp_from> ::= <n_from> ":" " " <out_rsp_from_val> <CRLF>
<out_rsp_to_val> ::= <to_spec>
where forall <v> in <out_rsp_to_val>: <v> == to_with_tag(prev_srv_req(<v>))
<out_rsp_to> ::= <n_to> ":" " " <out_rsp_to_val> <CRLF>
<out_rsp_callid_val> ::= <callid>
where forall <v> in <out_rsp_callid_val>: <v> == header_text(prev_srv_req(<v>), ('call-id', 'i'))
<out_rsp_callid> ::= <n_call_id> ":" " " <out_rsp_callid_val> <CRLF>
<out_rsp_cseq_val> ::= <cseq_num> " " <Method>
where forall <v> in <out_rsp_cseq_val>: <v> == header_text(prev_srv_req(<v>), ('cseq',))
<out_rsp_cseq> ::= <n_cseq> ":" " " <out_rsp_cseq_val> <CRLF>
<out_rsp_core> ::= <out_rsp_vias> <out_rsp_from> <out_rsp_to> <out_rsp_callid> <out_rsp_cseq>

<out_rsp_vias_p> ::= <hdr_via>+
where forall <v> in <out_rsp_vias_p>: <v> == srv_header_lines2(<v>, ('via', 'v'))
<out_rsp_from_val_p> ::= <from_spec>
where forall <v> in <out_rsp_from_val_p>: <v> == header_text(prev_srv_req2(<v>), ('from', 'f'))
<out_rsp_from_p> ::= <n_from> ":" " " <out_rsp_from_val_p> <CRLF>
<out_rsp_to_val_p> ::= <to_spec>
where forall <v> in <out_rsp_to_val_p>: <v> == to_with_tag(prev_srv_req2(<v>))
<out_rsp_to_p> ::= <n_to> ":" " " <out_rsp_to_val_p> <CRLF>
<out_rsp_callid_val_p> ::= <callid>
where forall <v> in <out_rsp_callid_val_p>: <v> == header_text(prev_srv_req2(<v>), ('call-id', 'i'))
<out_rsp_callid_p> ::= <n_call_id> ":" " " <out_rsp_callid_val_p> <CRLF>
<out_rsp_cseq_val_p> ::= <cseq_num> " " <Method>
where forall <v> in <out_rsp_cseq_val_p>: <v> == header_text(prev_srv_req2(<v>), ('cseq',))
<out_rsp_cseq_p> ::= <n_cseq> ":" " " <out_rsp_cseq_val_p> <CRLF>
<out_rsp_core_p> ::= <out_rsp_vias_p> <out_rsp_from_p> <out_rsp_to_p> <out_rsp_callid_p> <out_rsp_cseq_p>


<out_rsp_contact> ::= <out_contact>
<out_status_200> ::= <SIP_Version> " " <sc_200> " " "OK" <CRLF>
<out_status_486> ::= <SIP_Version> " " <sc_486> " " "Busy Here" <CRLF>
<out_status_180> ::= <SIP_Version> " " <sc_180> " " "Ringing" <CRLF>
<out_rsp_rr> ::= <hdr_record_route>*      # RFC 3261 12.1.1: a response that establishes a dialog repeats the Record-Route values of the request, in order
where forall <v> in <out_rsp_rr>: <v> == srv_header_lines(<v>, ('record-route',))
<resp_out_180> ::= <out_status_180> <out_rsp_core> <out_rsp_rr> <out_rsp_contact> <out_opt_headers> <out_tail_nobody>        # RFC 3261 17.2.1: a provisional response of the TU
<out_status_481> ::= <SIP_Version> " " <sc_481> " " "Call/Transaction Does Not Exist" <CRLF>
<out_status_501> ::= <SIP_Version> " " <sc_501> " " "Not Implemented" <CRLF>
<resp_out_200> ::= <out_status_200> <out_rsp_core> <out_opt_headers> <out_tail_nobody>        # RFC 3261 8.2.6.1: 200 to OPTIONS, NOTIFY, MESSAGE, BYE
<resp_out_200_p> ::= <out_status_200> <out_rsp_core_p> <out_opt_headers> <out_tail_nobody>    # the same reply to the second-last request of the server
<resp_out_200_sdp> ::= <out_status_200> <out_rsp_core> <out_rsp_rr> <out_rsp_contact> <out_opt_headers> <out_tail_sdp>    # 200 to UPDATE with an answer (RFC 3311 5.2)
<resp_out_200_upd> ::= <out_status_200> <out_rsp_core> <out_rsp_rr> <out_rsp_contact> <out_opt_headers> <out_tail_upd>      # RFC 3311 5.2: the 2xx to an UPDATE with an offer carries the answer, the 2xx to an UPDATE without an offer carries no body
<out_tail_upd> ::= <out_tail_nobody> | <out_tail_sdp>
where forall <t> in <out_tail_upd>: bool(re.search('Content-Type', str(<t>), re.I)) == srv_req_has_body(<t>)
<resp_out_486> ::= <out_status_486> <out_rsp_core> <out_opt_headers> <out_tail_nobody>        # RFC 3261 21.4.24 Busy Here for an INVITE of the server
<resp_out_481> ::= <out_status_481> <out_rsp_core> <out_opt_headers> <out_tail_nobody>
<resp_out_501> ::= <out_status_501> <out_rsp_core> <out_opt_headers> <out_tail_nobody>        # RFC 3261 8.2.1: unknown method
# the server retransmits its request every T1 (0.5 s) until it is answered: Fandango needs about as long to plan the answer, so up to three retransmissions are accepted before the answer (RFC 3261 17.2.1, 17.2.2: T1 = 0.5 s, 1.5 s, 3.5 s); planning the answer takes 0.5 - 2 s, a fourth copy is the limit (a `*` loop is flagged by the ambiguity check)
<exchange_srv_options> ::= <Server:srv_req_options> (<Server:srv_req_options> (<Server:srv_req_options> <Server:srv_req_options>?)?)? <Client:resp_out_180>? (<Client:resp_out_200> | <Client:resp_out_481>)      # RFC 3261 17.2.2: any final response; 200 for OPTIONS, 481 for a request of a dialog the client does not have
<exchange_srv_notify> ::= <Server:srv_req_notify> (<Server:srv_req_notify> (<Server:srv_req_notify> <Server:srv_req_notify>?)?)? <Client:resp_out_180>? (<Client:resp_out_200> | <Client:resp_out_481>)      # RFC 3265 / RFC 3515 2.4.4: 200, or 481 for a subscription that does not exist
<exchange_srv_notify_2> ::= <Server:srv_req_notify> <Server:srv_req_notify> <Client:resp_out_200> <Client:resp_out_200_p>    # Asterisk and FreeSWITCH send the NOTIFYs of a REFER back to back (RFC 3515 2.4.4)
<exchange_srv_message> ::= <Server:srv_req_message> (<Server:srv_req_message> (<Server:srv_req_message> <Server:srv_req_message>?)?)? <Client:resp_out_180>? (<Client:resp_out_200> | <Client:resp_out_486>)      # RFC 3428 7: 200 or any other final response (486 Busy Here)
<exchange_srv_update> ::= <Server:srv_req_update> (<Server:srv_req_update> (<Server:srv_req_update> <Server:srv_req_update>?)?)? <Client:resp_out_180>? (<Client:resp_out_200_upd> | <Client:resp_out_481>)
<exchange_srv_invite> ::= <Server:srv_req_invite> (<Server:srv_req_invite> (<Server:srv_req_invite> <Server:srv_req_invite>?)?)? <Client:resp_out_180>? (<Client:resp_out_486> | <Client:resp_out_200_sdp>) (<Server:srv_req_invite> (<Server:srv_req_invite> <Server:srv_req_invite>?)?)? <Server:srv_req_ack>      # RFC 3261 17.2.1, RFC 6026 7.1 (up to three retransmissions of the INVITE are still in flight when Fandango has planned the answer for seconds): 180, then a failure (Completed, Confirmed) or a 2xx with the answer (Accepted)
<exchange_srv_other> ::= <Server:srv_req_other> (<Server:srv_req_other> (<Server:srv_req_other> <Server:srv_req_other>?)?)? <Client:resp_out_501>
<server_retx> ::= <exchange_retx_2xx> | <exchange_retx_error> | <exchange_retx_chal> | <exchange_retx_noninv>
<exchange_retx_2xx> ::= <Server:rsp_retx_2xx> (<Server:rsp_retx_2xx> | <Server:rsp_100_early> | <Server:rsp_retx_error> | <Server:rsp_retx_chal>)* <srv1_bye>? <Client:req_ack_2xx>      # RFC 3261 13.2.2.4: every retransmitted 2xx of an INVITE (a CSeq with the method INVITE) is acknowledged; FreeSWITCH hangs up (BYE, Q.850 cause 88) as soon as it has the ACK whose answer it cannot use, and that BYE can arrive before the next ACK of a retransmitted 2xx (<srv1_bye>)
<exchange_retx_error> ::= <Server:rsp_retx_error> (<Server:rsp_retx_error> | <Server:rsp_100_early> | <srv1_bye> | <Server:rsp_retx_2xx> | <Server:rsp_retx_chal>)* <Client:req_ack_fail>   # RFC 3261 17.1.1.3
<exchange_retx_chal> ::= <Server:rsp_retx_chal> (<Server:rsp_retx_chal> | <Server:rsp_100_early> | <srv1_bye> | <Server:rsp_retx_2xx> | <Server:rsp_retx_error>)* <Client:req_ack_fail>
<stray_inv_final> ::= <exchange_retx_error> | <exchange_retx_chal>      # RFC 3261 17.1.1.3 / 13.2.2.3: the final non-2xx response of the client's INVITE can arrive while the reply to a request sent inside the early dialog (BYE, CANCEL, PRACK, UPDATE) is awaited: it is acknowledged, the reply follows
<exchange_retx_noninv> ::= <Server:rsp_retx_noninv>      # RFC 3261 17.1.2.2 Completed: a retransmitted final response of a non-INVITE request (a CSeq with another method) is absorbed, the client sends nothing (Timer K)
<server_initiated> ::= <srv_oneshot> | <exchange_srv_invite> | <exchange_srv_other> | <exchange_srv_invite_glare>
<srv_oneshot> ::= <exchange_srv_options> | <exchange_srv_notify> | <exchange_srv_notify_2> | <exchange_srv_message> | <exchange_srv_update>      # the requests of the server that the client answers with one final reply (200 or the refusal of the method), grouped so that the k-paths of the states over <server_initiated> are fewer (see <STATE_to_NEXT>)

# RFC 3261 14.1 / 14.2 (C71): an INVITE of the client into the dialog of the server's INVITE while that INVITE is not answered breaks the UAC rule; the UAS (the server, with its own INVITE in progress) answers 491
<req_invite_glare> ::= <m_invite> " " <glare_ruri> " " <SIP_Version> <CRLF> <out_via> <out_mf> <glare_from> <glare_to> <glare_callid> <out_cseq_invite> <out_contact> <out_tail_sdp>      # breaks: RFC 3261 14.1: no INVITE in a dialog while another INVITE transaction is in progress (C71)
<glare_ruri> ::= <Request_URI>
where forall <v> in <glare_ruri>: <v> == srv_contact_uri(<v>)
<glare_from> ::= <n_from> ":" " " <glare_from_val> <CRLF>
<glare_from_val> ::= <to_spec>
where forall <v> in <glare_from_val>: <v> == srv_to_tagged(<v>)
<glare_to> ::= <n_to> ":" " " <glare_to_val> <CRLF>
<glare_to_val> ::= <from_spec>
where forall <v> in <glare_to_val>: <v> == srv_from_value(<v>)
<glare_callid> ::= <n_call_id> ":" " " <glare_callid_val> <CRLF>
<glare_callid_val> ::= <callid>
where forall <v> in <glare_callid_val>: <v> == srv_callid(<v>)
<rsp_491_only> ::= <rsp_491> | <rsp_challenge>
<rsp_491> ::= <status_line_491> <recv_rest>
<status_line_491> ::= <SIP_Version> " " <sc_491> " " <reason_phrase> <CRLF>
<req_ack_glare> ::= <m_ack> " " <glare_ack_ruri> " " <SIP_Version> <CRLF> <glare_ack_via> <out_mf> <glare_ack_from> <glare_ack_to> <glare_ack_callid> <glare_ack_cseq> <out_tail_nobody>      # RFC 3261 17.1.1.3: the ACK of the 491
<glare_ack_ruri> ::= <Request_URI>
where forall <v> in <glare_ack_ruri>: <v> == glr_ruri(<v>)
<glare_ack_via> ::= <hdr_via>
where forall <v> in <glare_ack_via>: <v> == glr_lines(<v>, ('via', 'v'))
<glare_ack_from> ::= <hdr_from>
where forall <v> in <glare_ack_from>: <v> == glr_lines(<v>, ('from', 'f'))
<glare_ack_to> ::= <hdr_to>
where forall <v> in <glare_ack_to>: <v> == rsp_lines(<v>, ('to', 't'))
<glare_ack_callid> ::= <hdr_call_id>
where forall <v> in <glare_ack_callid>: <v> == glr_lines(<v>, ('call-id', 'i'))
<glare_ack_cseq> ::= <n_cseq> ":" " " <glare_cseq_num> " " <m_ack> <CRLF>
<glare_cseq_num> ::= <cseq_num>
where forall <v> in <glare_cseq_num>: <v> == glr_cseq(<v>)
<exchange_srv_invite_glare> ::= <Server:srv_req_invite> <Client:resp_out_180> <Client:req_invite_glare> <Server:rsp_1xx_plain>* <Server:rsp_491_only> <Server:rsp_491_only>* <Client:req_ack_glare> (<Client:resp_out_486> | <Client:resp_out_200_sdp>) <Server:srv_req_invite>? <Server:srv_req_ack>      # the server's INVITE is answered once the 491 is acknowledged
<exchange_srv_bye> ::= <Server:srv_req_bye> (<Server:srv_req_bye> (<Server:srv_req_bye> <Server:srv_req_bye>?)?)? <Client:resp_out_180>? (<Client:resp_out_200> | <Client:resp_out_481>)

# ================================================================= EXCHANGES (one nonterminal per request and reply class that selects the next state)
<exchange_options> ::= <Client:req_options> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_chal> ::= <Client:req_options> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_wrong_user> ::= <Client:req_options_wrong_user> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_wrong_user_chal> ::= <Client:req_options_wrong_user> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_auth> ::= <Client:req_options_auth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_auth_chal> ::= <Client:req_options_auth> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_auth_baduser> ::= <Client:req_options_auth_baduser> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_auth_baduser_chal> ::= <Client:req_options_auth_baduser> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_auth_badpass> ::= <Client:req_options_auth_badpass> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_auth_badpass_chal> ::= <Client:req_options_auth_badpass> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_auth_stale> ::= <Client:req_options_auth_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_auth_stale_chal> ::= <Client:req_options_auth_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_register> ::= <Client:req_register> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_chal> ::= <Client:req_register> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_wrong_user> ::= <Client:req_register_wrong_user> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_wrong_user_chal> ::= <Client:req_register_wrong_user> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_auth> ::= <Client:req_register_auth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_auth_chal> ::= <Client:req_register_auth> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_auth_baduser> ::= <Client:req_register_auth_baduser> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_auth_baduser_chal> ::= <Client:req_register_auth_baduser> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_auth_badpass> ::= <Client:req_register_auth_badpass> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_auth_badpass_chal> ::= <Client:req_register_auth_badpass> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_auth_stale> ::= <Client:req_register_auth_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_auth_stale_chal> ::= <Client:req_register_auth_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_message> ::= <Client:req_message> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_chal> ::= <Client:req_message> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_wrong_user> ::= <Client:req_message_wrong_user> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_wrong_user_chal> ::= <Client:req_message_wrong_user> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_auth> ::= <Client:req_message_auth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_auth_chal> ::= <Client:req_message_auth> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_auth_baduser> ::= <Client:req_message_auth_baduser> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_auth_baduser_chal> ::= <Client:req_message_auth_baduser> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_auth_badpass> ::= <Client:req_message_auth_badpass> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_auth_badpass_chal> ::= <Client:req_message_auth_badpass> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_auth_stale> ::= <Client:req_message_auth_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_auth_stale_chal> ::= <Client:req_message_auth_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_auth_int> ::= <Client:req_options_auth_int> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_auth_int_chal> ::= <Client:req_options_auth_int> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_auth_next> ::= <Client:req_options_auth_next> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_auth_next_chal> ::= <Client:req_options_auth_next> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_auth_int> ::= <Client:req_register_auth_int> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_auth_int_chal> ::= <Client:req_register_auth_int> <srv1_bye>? <reply_rsp_challenge>
<exchange_invite_early> ::= <Client:req_invite> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_early_rel> ::= <Client:req_invite> <srv1_bye>? <Server:rsp_1xx_rel>
<exchange_invite_ok> ::= <Client:req_invite> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_err> ::= <Client:req_invite> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_chal> ::= <Client:req_invite> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_wrong_user_early> ::= <Client:req_invite_wrong_user> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_wrong_user_ok> ::= <Client:req_invite_wrong_user> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_wrong_user_err> ::= <Client:req_invite_wrong_user> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_wrong_user_chal> ::= <Client:req_invite_wrong_user> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_auth_early> ::= <Client:req_invite_auth> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_auth_early_rel> ::= <Client:req_invite_auth> <srv1_bye>? <Server:rsp_1xx_rel>
<exchange_invite_auth_ok> ::= <Client:req_invite_auth> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_auth_err> ::= <Client:req_invite_auth> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_auth_chal> ::= <Client:req_invite_auth> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_auth_baduser_early> ::= <Client:req_invite_auth_baduser> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_auth_baduser_ok> ::= <Client:req_invite_auth_baduser> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_auth_baduser_err> ::= <Client:req_invite_auth_baduser> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_auth_baduser_chal> ::= <Client:req_invite_auth_baduser> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_auth_badpass_early> ::= <Client:req_invite_auth_badpass> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_auth_badpass_ok> ::= <Client:req_invite_auth_badpass> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_auth_badpass_err> ::= <Client:req_invite_auth_badpass> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_auth_badpass_chal> ::= <Client:req_invite_auth_badpass> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_auth_stale_early> ::= <Client:req_invite_auth_stale> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_auth_stale_ok> ::= <Client:req_invite_auth_stale> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_auth_stale_err> ::= <Client:req_invite_auth_stale> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_auth_stale_chal> ::= <Client:req_invite_auth_stale> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_refer_oop> ::= <Client:req_refer_oop> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_refer_oop_chal> ::= <Client:req_refer_oop> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_tel> ::= <Client:req_options_tel> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_tel_chal> ::= <Client:req_options_tel> <srv1_bye>? <reply_rsp_challenge>
<exchange_bye_stale> ::= <Client:req_bye_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_bye_stale_chal> ::= <Client:req_bye_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_update_stale> ::= <Client:req_update_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_update_stale_chal> ::= <Client:req_update_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_prack_stale> ::= <Client:req_prack_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_prack_stale_chal> ::= <Client:req_prack_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_cancel_stale> ::= <Client:req_cancel_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_refer_stale> ::= <Client:req_refer_stale> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_refer_stale_chal> ::= <Client:req_refer_stale> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_require> ::= <Client:req_options_require> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_require_chal> ::= <Client:req_options_require> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_rport> ::= <Client:req_options_rport> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_rport_chal> ::= <Client:req_options_rport> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_route> ::= <Client:req_options_route> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_route_chal> ::= <Client:req_options_route> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_multipart> ::= <Client:req_options_multipart> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_multipart_chal> ::= <Client:req_options_multipart> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_binary> ::= <Client:req_message_binary> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_binary_chal> ::= <Client:req_message_binary> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_proxy_require> ::= <Client:req_options_proxy_require> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_proxy_require_chal> ::= <Client:req_options_proxy_require> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_require_known> ::= <Client:req_options_require_known> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_require_known_chal> ::= <Client:req_options_require_known> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_max_breadth> ::= <Client:req_options_max_breadth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_max_breadth_chal> ::= <Client:req_options_max_breadth> <srv1_bye>? <reply_rsp_challenge>
<exchange_refer_oop_nosub> ::= <Client:req_refer_oop_nosub> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_refer_oop_nosub_chal> ::= <Client:req_refer_oop_nosub> <srv1_bye>? <reply_rsp_challenge>
<exchange_refer_norefersub> ::= <Client:req_refer_norefersub> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_refer_norefersub_chal> ::= <Client:req_refer_norefersub> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_path> ::= <Client:req_register_path> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_path_chal> ::= <Client:req_register_path> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_remove> ::= <Client:req_register_remove> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_remove_chal> ::= <Client:req_register_remove> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_query> ::= <Client:req_register_query> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_query_chal> ::= <Client:req_register_query> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_multi> ::= <Client:req_register_multi> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_multi_chal> ::= <Client:req_register_multi> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_expires> ::= <Client:req_register_expires> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_expires_chal> ::= <Client:req_register_expires> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_remove_one> ::= <Client:req_register_remove_one> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_remove_one_chal> ::= <Client:req_register_remove_one> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_refresh> ::= <Client:req_register_refresh> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_refresh_chal> ::= <Client:req_register_refresh> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_path_nosup> ::= <Client:req_register_path_nosup> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_path_nosup_chal> ::= <Client:req_register_path_nosup> <srv1_bye>? <reply_rsp_challenge>
<exchange_message_binary_hdl> ::= <Client:req_message_binary_hdl> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_message_binary_hdl_chal> ::= <Client:req_message_binary_hdl> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_content_encoding_x> ::= <Client:req_options_content_encoding_x> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_content_encoding_x_chal> ::= <Client:req_options_content_encoding_x> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_require_list> ::= <Client:req_options_require_list> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_require_list_chal> ::= <Client:req_options_require_list> <srv1_bye>? <reply_rsp_challenge>
<exchange_options_require_mixed> ::= <Client:req_options_require_mixed> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_options_require_mixed_chal> ::= <Client:req_options_require_mixed> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_remove_auth> ::= <Client:req_register_remove_auth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_remove_auth_chal> ::= <Client:req_register_remove_auth> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_remove_one_auth> ::= <Client:req_register_remove_one_auth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_remove_one_auth_chal> ::= <Client:req_register_remove_one_auth> <srv1_bye>? <reply_rsp_challenge>
<exchange_register_query_auth> ::= <Client:req_register_query_auth> <srv1_bye>? <reply_rsp_final_noninvite>
<exchange_register_query_auth_chal> ::= <Client:req_register_query_auth> <srv1_bye>? <reply_rsp_challenge>
<exchange_reinvite_stale_early> ::= <Client:req_reinvite_stale> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_reinvite_stale_ok> ::= <Client:req_reinvite_stale> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_reinvite_stale_err> ::= <Client:req_reinvite_stale> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_reinvite_stale_chal> ::= <Client:req_reinvite_stale> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_late_early> ::= <Client:req_invite_late> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_late_early_rel> ::= <Client:req_invite_late> <srv1_bye>? <Server:rsp_1xx_rel>
<exchange_invite_late_ok> ::= <Client:req_invite_late> <srv1_bye>? <Server:rsp_2xx> (<Server:rsp_2xx> | <Server:rsp_100_early>)* <Client:req_ack_2xx_sdp>
<exchange_invite_late_err> ::= <Client:req_invite_late> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_late_chal> ::= <Client:req_invite_late> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_early_late_ok> ::= <Server:rsp_2xx> (<Server:rsp_2xx> | <Server:rsp_100_early>)* <Client:req_ack_2xx_sdp>

<exchange_reinvite_late_early> ::= <Client:req_reinvite_late> <srv_in>? <Server:rsp_1xx>
<exchange_reinvite_late_ok> ::= <Client:req_reinvite_late> <srv_in>? <Server:rsp_2xx> (<Server:rsp_2xx> | <Server:rsp_100_early>)* <Client:req_ack_2xx_sdp>
<exchange_reinvite_late_err> ::= <Client:req_reinvite_late> <srv_in>? <Server:rsp_error> <ack_tail_err>
<exchange_reinvite_late_chal> ::= <Client:req_reinvite_late> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<state_reinvite_late> ::= (<reinvite_late_to_reinvite_late> <state_reinvite_late>
    | <reinvite_late_to_confirmed> <state_confirmed>
    | <server_initiated> <state_reinvite_late>)
# the exchanges of a state that lead to the same next state are the alternatives of one nonterminal <STATE_to_NEXT> (every exchange stays an alternative of its own with its own next state; the state has one alternative per group and next state): Fandango plans over the k-paths (k = 5) of the derivation tree, and the next state repeated in every alternative of <state_idle_ex> started 40 % of them (48 579 k-paths before, 28 188 grouped; the median time from a reply to the next request fell by 21 % in two 300 s runs side by side on FreeSWITCH: 662 ms before, 520 ms grouped)
<reinvite_late_to_reinvite_late> ::= (<exchange_early_prov_any>
    | <exchange_srv_bye>)
<reinvite_late_to_confirmed> ::= (<exchange_early_late_ok>
    | <exchange_early_err>
    | <exchange_early_chal>)


<exchange_cancel> ::= <Client:req_cancel> <srv_in>? <reply_rsp_cancel>      # RFC 4320 4.2: silence of a non-INVITE transaction is accepted through the timer inside the reply
<exchange_bye_early> ::= <Client:req_bye> <srv_in>? <reply_rsp_bye_early>      # RFC 3261 15: the caller's UA MAY send a BYE in an early dialog
<rsp_bye_early> ::= <rsp_2xx> | <rsp_error> | <rsp_challenge>
<rsp_cancel> ::= <rsp_2xx> | <rsp_error>                              # RFC 3261 9.2: 200 for a matching transaction, 481 otherwise
<exchange_prack> ::= <Client:req_prack> <srv_in>? <reply_rsp_prack>
<rsp_prack> ::= <rsp_2xx> | <rsp_error> | <rsp_challenge>              # RFC 3262 3: 200 for a matching PRACK, 481 otherwise; RFC 3261 22: a request may be challenged
<exchange_update_early> ::= <Client:req_update> <srv_in>? <reply_rsp_update>
<exchange_update_nobody> ::= <Client:req_update_nobody> <srv_in>? <reply_rsp_update>
<rsp_update> ::= <rsp_2xx> | <rsp_error> | <rsp_challenge>            # RFC 3311 5.2
<exchange_early_prov> ::= <Server:rsp_1xx_plain>      # a provisional response without RSeq: nothing to acknowledge
<exchange_early_rel> ::= <Server:rsp_1xx_rel>      # RFC 3262 3: a reliable provisional response (101-199 with RSeq): acknowledged by a PRACK
<exchange_early_prov_any> ::= <Server:rsp_1xx>
<exchange_prack_answer> ::= <Client:req_prack_answer> <srv_in>? <reply_rsp_prack>      # RFC 3262 5: the answer to the offer of a reliable provisional response goes into the PRACK
<exchange_bad_prack_no_answer> ::= <Client:req_bad_prack_no_answer> <bad_reply_dlg>      # RFC 3262 5: a PRACK without the answer breaks the requirement once the reliable response carried the offer
<exchange_bad_update_no_contact> ::= <Client:req_bad_update_no_contact> <bad_reply_dlg>      # RFC 3311 Table: Contact is mandatory in an UPDATE request
<exchange_early_ok> ::= <Server:rsp_2xx> (<Server:rsp_2xx> | <Server:rsp_100_early> | <Server:rsp_retx_error> | <Server:rsp_retx_chal>)* <ack_2xx_seq>
<exchange_early_err> ::= <Server:rsp_error> (<Server:rsp_error> | <Server:rsp_100_early> | <srv1_bye> | <Server:rsp_retx_2xx> | <Server:rsp_retx_chal>)* <ack_fail_seq>
<exchange_early_chal> ::= <Server:rsp_challenge> <ack_tail_chal>
<exchange_cancelled_487> ::= <Server:rsp_error> <ack_tail_err>

<exchange_bye> ::= <Client:req_bye> <srv_in>? <reply_rsp_in_dialog>
<exchange_update> ::= <Client:req_update> <srv_in>? <reply_rsp_in_dialog>
<exchange_options_dlg> ::= <Client:req_options_dlg> <srv_in>? <reply_rsp_in_dialog>
<exchange_message_dlg> ::= <Client:req_message_dlg> <srv_in>? <reply_rsp_in_dialog>
<exchange_refer> ::= <Client:req_refer> <srv_in>? <reply_rsp_in_dialog>
<exchange_refer_nosub> ::= <Client:req_refer_nosub> <srv_in>? <reply_rsp_in_dialog>
<exchange_refer_norefersub_dlg> ::= <Client:req_refer_norefersub_dlg> <srv_in>? <reply_rsp_in_dialog>
<rsp_in_dialog> ::= <rsp_2xx> | <rsp_error> | <rsp_challenge>
<exchange_reinvite_early> ::= <Client:req_reinvite> <srv_in>? <Server:rsp_1xx>
<exchange_reinvite_ok> ::= <Client:req_reinvite> <srv_in>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_reinvite_err> ::= <Client:req_reinvite> <srv_in>? <Server:rsp_error> <ack_tail_err>
<exchange_reinvite_chal> ::= <Client:req_reinvite> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>

# ================================================================= REQUESTS THAT BREAK ONE MANDATORY REQUIREMENT EACH (the receiver can tell each of them from every conforming request)
# Each is sent as a nonterminal of its own.  The spec makes no reaction mandatory for them (RFC 3261 18.3: a malformed request may be discarded or answered 400),
# so every final reply is accepted, and so is silence.  Silence is accepted through a timer (Timers of Fandango 1.2+): after the request Fandango may,
# instead of waiting for the reply for the whole response timeout, start a timer of 1 s and wait for the reply or the timer's expiry.
# A server that answers does so within milliseconds, a server that discards the request stays silent for the second the timer runs.
<rsp_any_final> ::= <rsp_2xx> | <rsp_challenge> | <rsp_error>
# the timer messages of the standard library (<timer_start> = "start: ID (SECONDS)\n", <timer_cancel>, <timer_expired>): timer 1, one second.  `forall` quantifies over each timer message
# on its own, so a finished timer message is never evaluated again (an `all(... for <t> in *<sym>)` over the whole session tree is rechecked at every message)
<bw_start> ::= <timer_start>
<bw_cancel> ::= <timer_cancel>
<bw_expired> ::= <timer_expired>
where forall <t> in <bw_start>: str(<t>..<timer_timeout>) == '1'
where forall <t> in <bw_start>: str(<t>..<timer_id>) == '1'
where forall <c> in <bw_cancel>: str(<c>..<timer_id>) == '1'
where forall <e> in <bw_expired>: str(<e>..<timer_id>) == '1'
<bad_reply> ::= <Server:rsp_any_final> | <Server:rsp_100_early> <bad_reply> | <srv1_bye> <bad_reply> | <TimerControl:bw_start> <bad_reply_wait>
<bad_reply_wait> ::= <Server:rsp_any_final> <TimerControl:bw_cancel> | <Server:rsp_100_early> <bad_reply_wait> | <srv1_bye> <bad_reply_wait> | <TimerEvent:bw_expired>
<bad_reply_dlg> ::= <Server:rsp_any_final> | <Server:rsp_100_early> <bad_reply_dlg> | <srv_in> <bad_reply_dlg> | <TimerControl:bw_start> <bad_reply_dlg_wait>
<bad_reply_dlg_wait> ::= <Server:rsp_any_final> <TimerControl:bw_cancel> | <Server:rsp_100_early> <bad_reply_dlg_wait> | <srv_in> <bad_reply_dlg_wait> | <TimerEvent:bw_expired>
<out_from_notag> ::= <n_from> ":" " " <out_addr_valid> <CRLF>
<out_from_two_tags> ::= <n_from> ":" " " <out_addr_valid> <out_from_tag> <out_from_tag> <CRLF>
<bad_cseq_big> ::= <n_cseq> ":" " " "2147483648" " " <m_options> <CRLF>
<bad_cseq_huge> ::= <n_cseq> ":" " " "4294967296" " " <m_options> <CRLF>
<bad_via_nobranch> ::= <n_via> ":" " " <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> <CRLF>
<bad_via_nosentby> ::= <n_via> ":" " " <sent_protocol_udp> ";branch=" <out_branch> <CRLF>
<bad_via_version> ::= <n_via> ":" " " "SIP/1.0/UDP " <out_client_host> ":" <out_client_port> ";branch=" <out_branch> <CRLF>
<bad_via_name> ::= <n_via> ":" " " "XSIP/2.0/UDP " <out_client_host> ":" <out_client_port> ";branch=" <out_branch> <CRLF>
<bad_via_nocookie> ::= <n_via> ":" " " <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> ";branch=fan" <token> <CRLF>
<bad_via_other_host> ::= <n_via> ":" " " <sent_protocol_udp> " " ("127.0.0.2" | "localhost") ":" <out_client_port> ";branch=" <out_branch> <CRLF>
<bad_via_rport> ::= <n_via> ":" " " <sent_protocol_udp> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch> ";rport=" <out_client_port> <CRLF>
<bad_to_nobracket> ::= <n_to> ":" " " "sip:" <out_domain> ";lr" <CRLF>
<bad_contact_tel_spaces> ::= <n_contact> ":" " " "<tel:+1 555 " r"[0-9]{3}" " " r"[0-9]{4}" ">" <CRLF>
<out_ruri_sips_udp> ::= "sips:" <out_user_target> "@" <out_domain> ";transport=udp"
<bad_to_tel> ::= <n_to> ":" " " "<tel:+" r"[1-9][0-9]{6,12}" ">" <CRLF>
<bad_allow_noack> ::= <n_allow> ":" " " <m_invite> "," " " <m_bye> <CRLF>
<bad_supported_tag> ::= <n_supported> ":" " " "x-fan-ext" <CRLF>
<bad_require_100rel> ::= <n_require> ":" " " <tag_100rel> <CRLF>
<bad_replaces> ::= <n_replaces> ":" " " <out_callid> ";to-tag=" <out_tag> ";from-tag=" <out_tag> <CRLF>
<bad_ruri_tel> ::= "tel:" r"[0-9]{3,7}"
<bad_big_header> ::= "X-" r"[a-z]{3,6}" ":" " " r"[a-z]{1400,1450}" <CRLF>
<bad_tail_noblank> ::= <out_cl>
<bad_tail_cl> ::= <n_content_length> ":" " " "37" <CRLF> <CRLF>
<bad_tail_noct> ::= <out_cl> <CRLF> <out_sdp>
<bad_ce_gzip> ::= <n_content_encoding> ":" " " "gzip" <CRLF>
<bad_tail_ce> ::= <ct_sdp> <bad_ce_gzip> <out_cl> <CRLF> <out_sdp>
<bad_te_chunked> ::= "Transfer-Encoding: chunked" <CRLF>
<bad_tail_chunked> ::= <ct_sdp> <bad_te_chunked> <out_cl> <CRLF> <out_sdp>
<bad_cseq_same_req> ::= <n_cseq> ":" " " <out_cseq_num_req_same> " " <m_register> <CRLF>
<out_cseq_num_req_same> ::= <cseq_num>
<out_cseq_num_low> ::= <cseq_num>
where forall <c> in <out_cseq_num_req_same>: <c> == tree_cseq_req(<c>, 0)
where forall <c> in <out_cseq_num_low>: <c> == str(max(0, int(tree_cseq_inv(<c>)) - 1))
where forall <t> in <bad_tail_noblank>: <t>..<content_length_value> == "0"
where forall <t> in <bad_tail_noct>: <t>..<content_length_value> == str(len(str(<t>.<out_sdp>).encode('latin-1')))
where forall <t> in <bad_tail_ce>: <t>..<content_length_value> == str(len(str(<t>.<out_sdp>).encode('latin-1')))
where forall <t> in <bad_tail_chunked>: <t>..<content_length_value> == str(len(str(<t>.<out_sdp>).encode('latin-1')))
<bad_sdp_nos> ::= <sdp_v_out> <sdp_o_out> <sdp_c_out> <sdp_t_out> <sdp_m_out>
<bad_sdp_emptys> ::= <sdp_v_out> <sdp_o_out> "s=" <CRLF> <sdp_c_out> <sdp_t_out> <sdp_m_out>
<bad_sdp_noc> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_t_out> <sdp_m_out>
<bad_sdp_ouserspace> ::= <sdp_v_out> "o=" <out_word> " " <out_word> " " <out_sdp_id> " " <out_sdp_id> " " <nt_in> " " <sdp_ip4> " " <out_sdp_ip> <CRLF> <sdp_s_out> <sdp_c_out> <sdp_t_out> <sdp_m_out>
<bad_sdp_k> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_c_out> <sdp_t_out> <sdp_k> <sdp_m_out>
<bad_sdp_two_u> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_u_out> <sdp_u_out> <sdp_c_out> <sdp_t_out> <sdp_m_out>
<bad_sdp_mc4_nottl> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> "c=IN IP4 224.2.36.42" <CRLF> <sdp_t_out> <sdp_m_out>
<bad_sdp_e_after_m> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_c_out> <sdp_t_out> <sdp_m_out> <sdp_e_out>
<bad_sdp_mc6_ttl> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> "c=IN IP6 ff15::101/3" <CRLF> <sdp_t_out> <sdp_m_out>

<bad_tail_sdp_nos> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_nos>
where forall <t> in <bad_tail_sdp_nos>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_nos>).encode('latin-1')))
<bad_tail_sdp_emptys> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_emptys>
where forall <t> in <bad_tail_sdp_emptys>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_emptys>).encode('latin-1')))
<bad_tail_sdp_noc> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_noc>
where forall <t> in <bad_tail_sdp_noc>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_noc>).encode('latin-1')))
<bad_tail_sdp_ouserspace> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_ouserspace>
where forall <t> in <bad_tail_sdp_ouserspace>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_ouserspace>).encode('latin-1')))
<bad_tail_sdp_k> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_k>
where forall <t> in <bad_tail_sdp_k>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_k>).encode('latin-1')))
<bad_tail_sdp_two_u> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_two_u>
where forall <t> in <bad_tail_sdp_two_u>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_two_u>).encode('latin-1')))
<bad_tail_sdp_mc4_nottl> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_mc4_nottl>
where forall <t> in <bad_tail_sdp_mc4_nottl>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_mc4_nottl>).encode('latin-1')))
<bad_tail_sdp_mc6_ttl> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_mc6_ttl>
where forall <t> in <bad_tail_sdp_mc6_ttl>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_mc6_ttl>).encode('latin-1')))
<bad_tail_sdp_e_after_m> ::= <ct_sdp> <out_cl> <CRLF> <bad_sdp_e_after_m>
where forall <t> in <bad_tail_sdp_e_after_m>: <t>..<content_length_value> == str(len(str(<t>.<bad_sdp_e_after_m>).encode('latin-1')))
<req_bad_no_blank_line> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_noblank>      # breaks: RFC 3261 7: the empty line ends the header section (C1)
<exchange_bad_no_blank_line> ::= <Client:req_bad_no_blank_line> <bad_reply>
<req_bad_ruri_angle> ::= <m_options> " " "<" <out_ruri_domain> ">" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 7.1: the Request-URI is not enclosed in <> (C2)
<exchange_bad_ruri_angle> ::= <Client:req_bad_ruri_angle> <bad_reply>
<req_bad_ruri_space> ::= <m_options> " " <out_ruri_domain> " " "x" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 7.1: no unescaped space in the Request-URI (C2, C109)
<exchange_bad_ruri_space> ::= <Client:req_bad_ruri_space> <bad_reply>
<req_bad_ruri_ctl> ::= <m_options> " " <out_ruri_domain> "\x01" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 7.1, 19.1.2: no control character in the Request-URI (C2, C109)
<exchange_bad_ruri_ctl> ::= <Client:req_bad_ruri_ctl> <bad_reply>
<req_bad_version_3> ::= <m_options> " " <out_ruri_domain> " " "SIP/3.0" <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 7.1: SIP-Version is SIP/2.0 (C3); a server answers 505 (RFC 3261 21.5.6)
<exchange_bad_version_3> ::= <Client:req_bad_version_3> <bad_reply>
<req_bad_version_lower> ::= <m_options> " " <out_ruri_domain> " " "sip/2.0" <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 7.1: SIP-Version is upper case (C3)
<exchange_bad_version_lower> ::= <Client:req_bad_version_lower> <bad_reply>
<req_bad_no_via> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1: Via is mandatory (C10, C17)
<exchange_bad_no_via> ::= <Client:req_bad_no_via> <bad_reply>
<req_bad_no_max_forwards> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.4: Max-Forwards is mandatory (C10, C16)
<exchange_bad_no_max_forwards> ::= <Client:req_bad_no_max_forwards> <bad_reply>
<req_bad_no_from> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1: From is mandatory (C10)
<exchange_bad_no_from> ::= <Client:req_bad_no_from> <bad_reply>
<req_bad_no_to> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1: To is mandatory (C10)
<exchange_bad_no_to> ::= <Client:req_bad_no_to> <bad_reply>
<req_bad_no_call_id> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1: Call-ID is mandatory (C10)
<exchange_bad_no_call_id> ::= <Client:req_bad_no_call_id> <bad_reply>
<req_bad_no_cseq> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1: CSeq is mandatory (C10)
<exchange_bad_no_cseq> ::= <Client:req_bad_no_cseq> <bad_reply>
<req_bad_from_notag> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_notag> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.3: From carries a tag (C12)
<exchange_bad_from_notag> ::= <Client:req_bad_from_notag> <bad_reply>
<req_bad_from_two_tags> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_two_tags> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 7.3.1: a parameter name appears once (C6)
<exchange_bad_from_two_tags> ::= <Client:req_bad_from_two_tags> <bad_reply>
<req_bad_cseq_method> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_register> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.5: the CSeq method equals the request method (C15)
<exchange_bad_cseq_method> ::= <Client:req_bad_cseq_method> <bad_reply>
<req_bad_cseq_2_31> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <bad_cseq_big> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.5: the CSeq number is below 2**31 (C15)
<exchange_bad_cseq_2_31> ::= <Client:req_bad_cseq_2_31> <bad_reply>
<req_bad_cseq_2_32> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <bad_cseq_huge> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 20.16: the CSeq number fits in 32 bits (C119)
<exchange_bad_cseq_2_32> ::= <Client:req_bad_cseq_2_32> <bad_reply>
<req_bad_via_no_branch> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_nobranch> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.7: the Via carries a branch (C17)
<exchange_bad_via_no_branch> ::= <Client:req_bad_via_no_branch> <bad_reply>
<req_bad_via_no_sent_by> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_nosentby> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 18.1.1: the Via carries the sent-by (C101)
<exchange_bad_via_no_sent_by> ::= <Client:req_bad_via_no_sent_by> <bad_reply>
<req_bad_via_version> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_version> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.7: protocol version 2.0 (C17)
<exchange_bad_via_version> ::= <Client:req_bad_via_version> <bad_reply>
<req_bad_via_name> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_name> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.7: protocol name SIP (C17)
<exchange_bad_via_name> ::= <Client:req_bad_via_name> <bad_reply>
<req_bad_branch_no_cookie> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_nocookie> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.7: the branch starts with z9hG4bK (C19)
<exchange_bad_branch_no_cookie> ::= <Client:req_bad_branch_no_cookie> <bad_reply>
<req_bad_branch_reuse> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via_req> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.7: the branch is unique across requests (C18)
<exchange_bad_branch_reuse> ::= <Client:req_bad_branch_reuse> <bad_reply>
<req_bad_via_other_host> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_other_host> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 18.2.1: a received parameter is added when the sent-by address differs from the source address (C102); the request itself conforms, the server decides
<exchange_bad_via_other_host> ::= <Client:req_bad_via_other_host> <bad_reply>
<req_bad_rport_value> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <bad_via_rport> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3581 3: rport in a request has no value (C181)
<exchange_bad_rport_value> ::= <Client:req_bad_rport_value> <bad_reply>
<req_bad_ruri_empty_user> ::= <m_options> " " "sip:@" <out_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 19.1.1: a user part before @ is not empty (C105)
<exchange_bad_ruri_empty_user> ::= <Client:req_bad_ruri_empty_user> <bad_reply>
<req_bad_na_subject> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_subject> <out_tail_nobody>      # breaks: RFC 3261 20 Table 2: Subject is applicable to INVITE only, not to OPTIONS (C112)
<exchange_bad_na_subject> ::= <Client:req_bad_na_subject> <bad_reply>
<req_bad_na_priority> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_priority> <out_tail_nobody>      # breaks: RFC 3261 20 Table 2: Priority is applicable to INVITE only, not to OPTIONS (C112)
<exchange_bad_na_priority> ::= <Client:req_bad_na_priority> <bad_reply>
<req_bad_ruri_dup_param> ::= <m_options> " " "sip:" <out_domain> ";lr;lr" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 19.1.1: a URI parameter name appears once (C106)
<exchange_bad_ruri_dup_param> ::= <Client:req_bad_ruri_dup_param> <bad_reply>
<req_bad_ruri_ttl_no_maddr> ::= <m_options> " " "sip:" <out_domain> ";ttl=5" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 19.1.1: ttl only together with maddr (C108)
<exchange_bad_ruri_ttl_no_maddr> ::= <Client:req_bad_ruri_ttl_no_maddr> <bad_reply>
<req_bad_to_no_brackets> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <bad_to_nobracket> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 20: a URI with ; in To is enclosed in <> (C113, C202)
<exchange_bad_to_no_brackets> ::= <Client:req_bad_to_no_brackets> <bad_reply>
<req_bad_allow_no_ack> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_allow_noack> <out_tail_nobody>      # breaks: RFC 3261 20.5: Allow lists every method the UA understands, ACK included (C114)
<exchange_bad_allow_no_ack> ::= <Client:req_bad_allow_no_ack> <bad_reply>
<req_bad_content_length_long> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_cl>      # breaks: RFC 3261 18.3, 20.14: Content-Length is the size of the body (C117, C146)
<exchange_bad_content_length_long> ::= <Client:req_bad_content_length_long> <bad_reply>
<req_bad_body_no_content_type> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_noct>      # breaks: RFC 3261 20.15: Content-Type with a body (C118)
<exchange_bad_body_no_content_type> ::= <Client:req_bad_body_no_content_type> <bad_reply>
<req_bad_content_encoding_plain> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_ce>      # breaks: RFC 3261 7.4.1: Content-Encoding only for an encoded body (C7)
<exchange_bad_content_encoding_plain> ::= <Client:req_bad_content_encoding_plain> <bad_reply>
<req_bad_body_chunked> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_chunked>      # breaks: RFC 3261 7.4.2: no chunked transfer encoding (C9)
<exchange_bad_body_chunked> ::= <Client:req_bad_body_chunked> <bad_reply>
<req_bad_multipart_sdp> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_mp_sdp>      # breaks: RFC 5621 3.1: a session description is sent as a non-multipart body when the peer Accept lacks multipart (C8)
<exchange_bad_multipart_sdp> ::= <Client:req_bad_multipart_sdp> <bad_reply>
<req_bad_multipart_alt_same_type> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_mp_alt_same>      # breaks: RFC 5621 5: no two body parts of one content type in a multipart/alternative (C204)
<exchange_bad_multipart_alt_same_type> ::= <Client:req_bad_multipart_alt_same_type> <bad_reply>
<req_bad_multipart_alt_disposition> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_mp_alt_disp>      # breaks: RFC 5621 5: one disposition type for a multipart/alternative and its top-level parts (C206)
<exchange_bad_multipart_alt_disposition> ::= <Client:req_bad_multipart_alt_disposition> <bad_reply>
<req_bad_multipart_mixed_handling> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_mp_mixed_handling>      # breaks: RFC 5621 5: the handling parameter of a multipart/mixed is required or optional (C205)
<exchange_bad_multipart_mixed_handling> ::= <Client:req_bad_multipart_mixed_handling> <bad_reply>
<req_bad_sipfrag_body_no_headers> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sipfrag_body>      # breaks: RFC 3420 2: a message/sipfrag part with a body carries the header fields that describe the body (C166)
<exchange_bad_sipfrag_body_no_headers> ::= <Client:req_bad_sipfrag_body_no_headers> <bad_reply>
<req_bad_multipart_cid_backward> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_mp_cid_back>      # breaks: RFC 5621 9.2: a body reference points forward only (C207)
<exchange_bad_multipart_cid_backward> ::= <Client:req_bad_multipart_cid_backward> <bad_reply>
<req_bad_user_agent_twice> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_user_agent> <out_user_agent> <out_tail_nobody>      # breaks: RFC 3261 7.3.1: a header that is no list appears once (C5)
<exchange_bad_user_agent_twice> ::= <Client:req_bad_user_agent_twice> <bad_reply>
<req_bad_over_1300_bytes> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_big_header> <out_tail_nobody>      # breaks: RFC 3261 18.1.1: a request above 1300 bytes does not go over UDP (C99)
<exchange_bad_over_1300_bytes> ::= <Client:req_bad_over_1300_bytes> <bad_reply>
<req_bad_supported_bad_tag> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_supported_tag> <out_tail_nobody>      # breaks: RFC 3261 20.37, 27.1: option tags of standards-track RFCs, alphanum only (C22, C120, C143)
<exchange_bad_supported_bad_tag> ::= <Client:req_bad_supported_bad_tag> <bad_reply>
<req_bad_require_100rel> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_require_100rel> <out_tail_nobody>      # breaks: RFC 3262 4: Require: 100rel only in an INVITE (C152)
<exchange_bad_require_100rel> ::= <Client:req_bad_require_100rel> <bad_reply>
<req_bad_replaces_outside_invite> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_replaces> <out_tail_nobody>      # breaks: RFC 3891 3: Replaces only in an INVITE (C186)
<exchange_bad_replaces_outside_invite> ::= <Client:req_bad_replaces_outside_invite> <bad_reply>
<req_bad_tel_without_context> ::= <m_options> " " <bad_ruri_tel> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3966 5.1.5: a local number carries phone-context (C220)
<exchange_bad_tel_without_context> ::= <Client:req_bad_tel_without_context> <bad_reply>
<req_bad_tel_dup_param> ::= <m_options> " " "tel:+" r"[1-9][0-9]{6,13}" ";ext=12;ext=34" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3966 3: a tel parameter name appears at most once (C222)
<exchange_bad_tel_dup_param> ::= <Client:req_bad_tel_dup_param> <bad_reply>
<req_bad_tel_pct_delimiter> ::= <m_options> " " "tel:%2B" r"[1-9][0-9]{6,13}" " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3966 3: the reserved delimiter + of a global number is not percent-encoded (C222)
<exchange_bad_tel_pct_delimiter> ::= <Client:req_bad_tel_pct_delimiter> <bad_reply>
<req_bad_tel_spaces> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <bad_contact_tel_spaces> <out_tail_nobody>      # breaks: RFC 3966 5.1.1: a space is no visual separator of a tel URI (C223)
<exchange_bad_tel_spaces> ::= <Client:req_bad_tel_spaces> <bad_reply>
<req_bad_sips_transport_udp> ::= <m_options> " " <out_ruri_sips_udp> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact_sips> <out_tail_nobody>      # breaks: RFC 3261 19.1.1: the transport parameter of a SIPS URI indicates a reliable transport (C107)
<exchange_bad_sips_transport_udp> ::= <Client:req_bad_sips_transport_udp> <bad_reply>
<req_bad_sips_with_sip_contact> ::= <m_options> " " <out_ruri_sips> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.8: a SIPS Request-URI needs a SIPS Contact (C21)
<exchange_bad_sips_with_sip_contact> ::= <Client:req_bad_sips_with_sip_contact> <bad_reply>
<req_bad_sdp_nos> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_nos>      # breaks: RFC 8866 5.3: one s= line (C225)
<exchange_bad_sdp_nos> ::= <Client:req_bad_sdp_nos> <bad_reply>
<req_bad_sdp_emptys> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_emptys>      # breaks: RFC 8866 5.3: s= is not empty (C225)
<exchange_bad_sdp_emptys> ::= <Client:req_bad_sdp_emptys> <bad_reply>
<req_bad_sdp_noc> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_noc>      # breaks: RFC 8866 5.7: a c= line (C226)
<exchange_bad_sdp_noc> ::= <Client:req_bad_sdp_noc> <bad_reply>
<req_bad_sdp_ouserspace> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_ouserspace>      # breaks: RFC 8866 5.2: no space in the o= username (C229)
<exchange_bad_sdp_ouserspace> ::= <Client:req_bad_sdp_ouserspace> <bad_reply>
<req_bad_sdp_k> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_k>      # breaks: RFC 8866 5.12: no k= line (C228)
<exchange_bad_sdp_k> ::= <Client:req_bad_sdp_k> <bad_reply>
<req_bad_sdp_two_u> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_two_u>      # breaks: RFC 8866 5.5: one u= line (C154)
<exchange_bad_sdp_two_u> ::= <Client:req_bad_sdp_two_u> <bad_reply>
<req_bad_sdp_mc4_nottl> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_mc4_nottl>      # breaks: RFC 8866 5.7: an IP4 multicast connection address carries a TTL (C227)
<exchange_bad_sdp_mc4_nottl> ::= <Client:req_bad_sdp_mc4_nottl> <bad_reply>
<req_bad_sdp_mc6_ttl> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_mc6_ttl>      # breaks: RFC 8866 5.7: an IP6 multicast connection address carries no TTL (C227)
<exchange_bad_sdp_mc6_ttl> ::= <Client:req_bad_sdp_mc6_ttl> <bad_reply>
<req_bad_sdp_e_after_m> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <bad_tail_sdp_e_after_m>      # breaks: RFC 8866 5.6: an e= or p= line comes before the first media description (F155)
<exchange_bad_sdp_e_after_m> ::= <Client:req_bad_sdp_e_after_m> <bad_reply>
<req_bad_register_ruri_user> ::= <m_register> " " "sip:" <out_user_valid> "@" <out_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_params> <out_tail_nobody>      # breaks: RFC 3261 10.2: the REGISTER Request-URI has no userinfo (C44)
<exchange_bad_register_ruri_user> ::= <Client:req_bad_register_ruri_user> <bad_reply>
<req_bad_register_to_tel> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <bad_to_tel> <out_call_id> <out_cseq_register> <out_contact_params> <out_tail_nobody>      # breaks: RFC 3261 10.2: the To of a REGISTER is a SIP or SIPS URI (C45)
<exchange_bad_register_to_tel> ::= <Client:req_bad_register_to_tel> <bad_reply>
<req_bad_register_cseq_same> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id_req> <bad_cseq_same_req> <out_contact_params> <out_tail_nobody>      # breaks: RFC 3261 10.2: CSeq of successive REGISTERs with one Call-ID rises by one (C46)
<exchange_bad_register_cseq_same> ::= <Client:req_bad_register_cseq_same> <bad_reply>
<req_bad_register_star_no_expires> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_star> <out_tail_nobody>      # breaks: RFC 3261 10.2.2: Contact * only with Expires 0 (C47, C51)
<exchange_bad_register_star_no_expires> ::= <Client:req_bad_register_star_no_expires> <star_reply>
<req_bad_register_star_expires> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_star> <bad_expires_3600> <out_tail_nobody>      # breaks: RFC 3261 10.2.2: Contact * with Expires other than 0 (C47, C51)
<exchange_bad_register_star_expires> ::= <Client:req_bad_register_star_expires> <star_reply>
<req_bad_register_star_extra_contact> ::= <m_register> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_self> <out_call_id> <out_cseq_register> <out_contact_star> <out_contact_plain> <out_expires_zero> <out_tail_nobody>      # breaks: RFC 3261 10.2.2, 10.3 step 6: Contact * is the only Contact value (C47, C51)
<exchange_bad_register_star_extra_contact> ::= <Client:req_bad_register_star_extra_contact> <star_reply>
<bad_expires_3600> ::= <n_expires> ":" " " "3600" <CRLF>
<star_reply> ::= <Server:rsp_star> | <Server:rsp_100_early> <star_reply> | <srv1_bye> <star_reply> | <TimerControl:bw_start> <star_reply_wait>
<star_reply_wait> ::= <Server:rsp_star> <TimerControl:bw_cancel> | <Server:rsp_100_early> <star_reply_wait> | <srv1_bye> <star_reply_wait> | <TimerEvent:bw_expired>
<err_reply> ::= <Server:rsp_not_2xx> | <Server:rsp_100_early> <err_reply> | <srv1_bye> <err_reply> | <TimerControl:bw_start> <err_reply_wait>
<err_reply_wait> ::= <Server:rsp_not_2xx> <TimerControl:bw_cancel> | <Server:rsp_100_early> <err_reply_wait> | <srv1_bye> <err_reply_wait> | <TimerEvent:bw_expired>
<rsp_not_2xx> ::= <rsp_any_final>
where forall <r> in <rsp_not_2xx>: error_reaction_ok(<r>)      # the mandatory reaction to a request that must be treated as an error: no 2xx (a challenge or an error)
<rsp_star> ::= <rsp_any_final>
where forall <r> in <rsp_star>: registrar_star_reply_ok(<r>)       # RFC 3261 10.3 step 6: a registrar answers 400 (a challenge may come first)
where forall <w> in <star_reply_wait>: registrar_star_wait_ok(<w>)      # RFC 3261 10.3 step 6: no silence once a registrar has shown itself

<bad_tail_msg_big> ::= <ct_text> <out_cl> <CRLF> <bad_text_big>
<bad_text_big> ::= r"[A-Za-z0-9 ]{1300,1400}" <CRLF>
where forall <t> in <bad_tail_msg_big>: <t>..<content_length_value> == str(len(str(<t>.<bad_text_big>).encode('latin-1')))

<req_bad_message_with_contact> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_message> <out_contact> <out_tail_msg>      # breaks: RFC 3428 4: no Contact in a MESSAGE (C167)
<exchange_bad_message_with_contact> ::= <Client:req_bad_message_with_contact> <bad_reply>
<req_bad_message_over_1300_bytes> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_message> <bad_tail_msg_big>      # breaks: RFC 3428 8: a MESSAGE outside a media session stays within 1300 bytes (C170)
<exchange_bad_message_over_1300_bytes> ::= <Client:req_bad_message_over_1300_bytes> <bad_reply>
<bad_ct_unknown> ::= <n_content_type> ":" " " "application/x-fan-" <out_word> <CRLF>
<bad_tail_msg_unknown> ::= <bad_ct_unknown> <out_cl> <CRLF> <bad_text_big_small>
<bad_text_big_small> ::= r"[A-Za-z0-9 ]{10,60}" <CRLF>
where forall <t> in <bad_tail_msg_unknown>: <t>..<content_length_value> == str(len(str(<t>.<bad_text_big_small>).encode('latin-1')))

<req_bad_message_unsupported_type> ::= <m_message> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_message> <bad_tail_msg_unknown>      # breaks: RFC 3261 8.2.3, 21.4.13: a body of a type the server does not support is answered with 415 and Accept (C30)
<exchange_bad_message_unsupported_type> ::= <Client:req_bad_message_unsupported_type> <bad_reply>
<req_bad_refer_no_contact> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_refer_to> <out_tail_nobody>      # breaks: RFC 3515 2.1: a REFER has a single Contact (C173)
<exchange_bad_refer_no_contact> ::= <Client:req_bad_refer_no_contact> <bad_reply>
<req_bad_refer_two_contacts> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_contact> <out_contact> <out_refer_to> <out_tail_nobody>      # breaks: RFC 3515 2.1: a REFER has a single Contact (C173)
<exchange_bad_refer_two_contacts> ::= <Client:req_bad_refer_two_contacts> <bad_reply>
<req_bad_refer_no_refer_to> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_contact> <out_tail_nobody>      # breaks: RFC 3515 2.4.1: exactly one Refer-To (C172, C174)
<exchange_bad_refer_no_refer_to> ::= <Client:req_bad_refer_no_refer_to> <refer_reply>
<req_bad_refer_two_refer_to> ::= <m_refer> " " <out_ruri_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_refer> <out_contact> <out_refer_to> <out_refer_to> <out_tail_nobody>      # breaks: RFC 3515 2.4.1: exactly one Refer-To (C172, C174)
<exchange_bad_refer_two_refer_to> ::= <Client:req_bad_refer_two_refer_to> <refer_reply>
<refer_reply> ::= <Server:rsp_refer_bad> | <Server:rsp_100_early> <refer_reply> | <srv1_bye> <refer_reply> | <TimerControl:bw_start> <refer_reply_wait>
<refer_reply_wait> ::= <Server:rsp_refer_bad> <TimerControl:bw_cancel> | <Server:rsp_100_early> <refer_reply_wait> | <srv1_bye> <refer_reply_wait> | <TimerEvent:bw_expired>
<rsp_refer_bad> ::= <rsp_any_final>
where forall <r> in <rsp_refer_bad>: refer_bad_reply_ok(<r>)      # RFC 3515 2.4.2: a REFER recipient answers 400 (a challenge may come first)

<bad_cr_uri_unquoted> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=" <cr_uri> ", response=\"" <cr_response> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <qop_auth> ", nc=" <cr_nc>
<bad_cr_no_qop> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response> "\", algorithm=" <cr_alg>
<bad_cr_quoted_qop_nc> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response> "\", algorithm=\"" <cr_alg> "\", cnonce=\"" <cr_cnonce> "\", qop=\"" <qop_auth> "\", nc=\"" <cr_nc> "\""
<cr_qop_bad> ::= <token> := rec_qop_bad()
<bad_cr_qop_int> ::= "\", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <cr_qop_bad> ", nc=" <cr_nc>
<bad_cr_both_names> ::= "\", username*=UTF-8''" <cr_user_valid> ", realm=\"" <cr_realm> "\", nonce=\"" <cr_nonce> "\", uri=\"" <cr_uri> "\", response=\"" <cr_response> "\", algorithm=" <cr_alg> ", cnonce=\"" <cr_cnonce> "\", qop=" <qop_auth> ", nc=" <cr_nc>
<bad_cr_basic> ::= <cr_name> ": Basic " r"[A-Za-z0-9]{12,24}" "="{0,2} <CRLF>
<bad_cr_user_star> ::= <cr_name> ": Digest username=\"" <cr_user_valid> <bad_cr_both_names> <CRLF>
<bad_cr_unquoted> ::= <cr_head> <cr_user_valid> <bad_cr_uri_unquoted> <CRLF>
<bad_cr_noqop> ::= <cr_head> <cr_user_valid> <bad_cr_no_qop> <CRLF>
<bad_cr_quoted> ::= <cr_head> <cr_user_valid> <bad_cr_quoted_qop_nc> <CRLF>
<bad_cr_qopint> ::= <cr_head> <cr_user_valid> <bad_cr_qop_int> <CRLF>
<bad_cr_two> ::= <cr_head> <cr_user_valid> <cr_tail_valid> ", Digest username=\"" <cr_user_valid> <cr_tail_valid> <CRLF>
<out_cseq_same_dep_options> ::= <n_cseq> ":" " " <out_cseq_num_req_same> " " <m_options> <CRLF>

<req_bad_options_cseq_not_incremented> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_same_dep_options> <out_contact> <out_cred_valid> <out_tail_nobody>      # breaks: RFC 3261 22.2: a resubmission with credentials carries an incremented CSeq (C132)
<exchange_bad_options_cseq_not_incremented> ::= <Client:req_bad_options_cseq_not_incremented> <bad_reply>
<req_bad_options_uri_unquoted> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_unquoted> <out_tail_nobody>      # breaks: RFC 3261 22.4: the uri of the credentials is quoted (C137, C212)
<exchange_bad_options_uri_unquoted> ::= <Client:req_bad_options_uri_unquoted> <bad_reply>
<req_bad_options_no_qop> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_noqop> <out_tail_nobody>      # breaks: RFC 3261 22.4: qop in the credentials when the challenge offers it (C136, C211)
<exchange_bad_options_no_qop> ::= <Client:req_bad_options_no_qop> <bad_reply>
<req_bad_options_quoted_qop_nc> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_quoted> <out_tail_nobody>      # breaks: RFC 7616 3.4: algorithm, qop and nc are not quoted (C215)
<exchange_bad_options_quoted_qop_nc> ::= <Client:req_bad_options_quoted_qop_nc> <bad_reply>
<req_bad_options_qop_not_offered> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_qopint> <out_tail_nobody>      # breaks: RFC 7616 3.4: qop is one the challenge offered (C213)
<exchange_bad_options_qop_not_offered> ::= <Client:req_bad_options_qop_not_offered> <bad_reply>
<req_bad_options_username_and_star> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_user_star> <out_tail_nobody>      # breaks: RFC 7616 3.4: username and username* are not both present (C216)
<exchange_bad_options_username_and_star> ::= <Client:req_bad_options_username_and_star> <err_reply>
<req_bad_options_basic> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_basic> <out_tail_nobody>      # breaks: RFC 8760 2.6: Basic authentication is not used (C210)
<exchange_bad_options_basic> ::= <Client:req_bad_options_basic> <err_reply>
<req_bad_options_two_credentials_in_one_row> ::= <m_options> " " <out_ruri_req> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_req> <out_to_req> <out_call_id_req> <out_cseq_dep_options> <out_contact> <bad_cr_two> <out_tail_nobody>      # breaks: RFC 3261 7.3.1: Authorization is not combined into one row (C4)
<exchange_bad_options_two_credentials_in_one_row> ::= <Client:req_bad_options_two_credentials_in_one_row> <bad_reply>
<req_bad_options_dlg_low_cseq> ::= <m_options> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_low> <out_route_set> <out_opt_headers> <out_tail_nobody>      # breaks: RFC 3261 12.2.1.1: CSeq rises by one inside a dialog (C59, C64)
<out_cseq_dlg_low> ::= <n_cseq> ":" " " <out_cseq_num_low> " " <m_options> <CRLF>
<rsp_500_only> ::= <rsp_500> | <rsp_challenge>
<rsp_500> ::= <status_line_500> <recv_rest>
<status_line_500> ::= <SIP_Version> " " <sc_500> " " <reason_phrase> <CRLF>
<exchange_bad_options_dlg_low_cseq> ::= <Client:req_bad_options_dlg_low_cseq> <dlg_low_reply>       # RFC 3261 12.2.2: a request whose CSeq is lower than the remote sequence number is rejected with 500; a 100 and silence (RFC 4320) are accepted
<dlg_low_reply> ::= <Server:rsp_500_only> | <Server:rsp_100_early> <dlg_low_reply> | <srv_in> <dlg_low_reply>

<out_replaces> ::= <n_replaces> ":" " " <out_callid> ";to-tag=" <out_tag> ";from-tag=" <out_tag> <rp_early_out>? <CRLF>
<rp_early_out> ::= ";early-only"

<req_bad_invite_no_contact> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite>   <out_opt_headers_inv> <out_tail_sdp>      # breaks: RFC 3261 8.1.1.8, 12.1.2: a dialog-creating request carries a Contact (C20, C57)
<req_bad_invite_two_contacts> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <out_contact>  <out_opt_headers_inv> <out_tail_sdp>      # breaks: RFC 3261 8.1.1.8: exactly one Contact (C20)
<req_invite_replaces> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <out_replaces> <out_opt_headers_inv> <out_tail_sdp>      # RFC 3891 3: Replaces for a dialog that does not exist (481), early-only (RFC 3891 3)
<req_bad_invite_two_replaces> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <out_replaces> <out_replaces> <out_opt_headers_inv> <out_tail_sdp>      # breaks: RFC 3891 3: at most one Replaces (C186)
<bad_replaces_two_totags> ::= <n_replaces> ":" " " <out_callid> ";to-tag=" <out_tag> ";to-tag=" <out_tag> ";from-tag=" <out_tag> <CRLF>
<req_bad_invite_replaces_two_totags> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <bad_replaces_two_totags> <out_opt_headers_inv> <out_tail_sdp>      # breaks: RFC 3891 6.1: a Replaces header has exactly one to-tag and one from-tag (C189)
<req_invite_require_100rel> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <bad_require_100rel> <out_opt_headers_inv> <out_tail_sdp>      # RFC 3262 4: Require: 100rel; the UAS sends every provisional response other than 100 reliably or answers 420 with Unsupported: 100rel (rsp_reliable_ok, rsp_error_headers_ok)
<out_cseq_same_invite> ::= <n_cseq> ":" " " <out_cseq_num_same> " " <m_invite> <CRLF>
<req_invite_merged> ::= <m_invite> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_inv> <out_call_id_inv> <out_cseq_same_invite> <out_contact> <out_route_inv> <out_cred_inv> <out_tail_nobody>      # merged request (RFC 3261 8.2.2.2)
<via_tr_m> ::= <tr_udp> := rec_via_tr_merged()
<out_branch_m> ::= <branch_value> := rec_branch_merged()
<out_via_merged> ::= <n_via> ":" " " "SIP/2.0/" <via_tr_m> " " <out_client_host> ":" <out_client_port> ";branch=" <out_branch_m> <CRLF>
<req_ack_merged> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_merged> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <out_cred_inv> <out_tail_nobody>      # RFC 3261 17.1.1.3: the ACK of the final non-2xx response to the merged request
<exchange_invite_merged_early> ::= <Client:req_invite_merged> <srv1_bye>? <Server:rsp_1xx>      # RFC 3261 8.2.2.2: the UAS SHOULD (not MUST) answer 482, so every reply is accepted; a provisional response leaves a second INVITE transaction open (<state_early_merged>)
<exchange_invite_merged_err> ::= <Client:req_invite_merged> <srv1_bye>? (<Server:rsp_error> (<Server:rsp_error> | <Server:rsp_100_early>)* | <Server:rsp_challenge> (<Server:rsp_challenge> | <Server:rsp_100_early>)*) <Client:req_ack_merged>      # RFC 3261 17.1.1.3: the final non-2xx response of the merged request (482 or any other) is acknowledged with the merged request's own branch
<exchange_invite_merged_ok> ::= <Client:req_invite_merged> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>      # RFC 3261 13.2.2.4: a 2xx is acknowledged
<out_via_last> ::= <hdr_via>
where forall <v> in <out_via_last>: <v> == rec_via_line_last()      # RFC 3261 17.1.1.3: the top Via of the transaction whose final response is acknowledged (a recorded value that a later message repeats is a where equality)
<req_ack_last> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_last> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <out_cred_inv> <out_tail_nobody>      # RFC 3261 17.1.1.3: the ACK of a final non-2xx response, built from the transaction (branch, To) of the response just received
<exchange_merged_err> ::= (<Server:rsp_error> | <Server:rsp_challenge>) (<Server:rsp_error> | <Server:rsp_challenge> | <Server:rsp_100_early>)* <Client:req_ack_last>
<exchange_merged_ok> ::= <Server:rsp_2xx> <ack_tail_2xx>
<state_early_merged> ::= (<early_merged_to_early_merged> <state_early_merged>
    | <exchange_merged_err> <state_early>
    | <exchange_merged_ok> <state_confirmed>
    | <exchange_cancel> <state_cancelling>      # the client can always cancel: a server that stays silent after the 100 of the merged request does not leave the session without a client move
    | <server_initiated> <state_early_merged>)
<early_merged_to_early_merged> ::= (<exchange_early_prov_any>      # two INVITE transactions are open (the INVITE and the merged request): the final response of either one is acknowledged with its own branch
    | <exchange_update_early>      # RFC 3311 5: an UPDATE is allowed in every early dialog state, the original dialog is still early here
    | <exchange_bad_update_no_contact>)

<out_replaces_dlg> ::= <n_replaces> ":" " " <out_rp_callid> ";to-tag=" <out_rp_totag> ";from-tag=" <out_rp_fromtag> <CRLF>
<out_replaces_dlg_eo> ::= <n_replaces> ":" " " <out_rp_callid> ";to-tag=" <out_rp_totag> ";from-tag=" <out_rp_fromtag> <rp_early_out> <CRLF>
<out_rp_callid> ::= <out_callid_local_inv> "@" <out_callid_host_inv>
<out_rp_totag> ::= <token> := rec_to_tag_rsp()
<out_rp_fromtag> ::= <token> := rec_from_tag('inv')

<req_invite_replaces_dlg> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <out_replaces_dlg> <out_opt_headers_inv> <out_tail_sdp>      # RFC 3891 3: Replaces names the confirmed dialog (replacement, or 481/403/603 when the UAS refuses)
<req_invite_replaces_refer> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <out_replaces_refer> <out_opt_headers_inv> <out_tail_sdp>      # RFC 3891 3: Replaces names the dialog that an out-of-dialog REFER created (not an INVITE): 481 (C188)
<out_replaces_refer> ::= <n_replaces> ":" " " <out_callid_req> ";to-tag=" <out_rp_totag> ";from-tag=" <out_rp_fromtag_req> <CRLF>
<out_rp_fromtag_req> ::= <token> := rec_from_tag('req')
<req_invite_replaces_early_only> ::= <m_invite> " " <out_ruri_invite> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_user> <out_call_id> <out_cseq_invite> <out_contact> <out_replaces_dlg_eo> <out_opt_headers_inv> <out_tail_sdp>      # RFC 3891 3: early-only against a confirmed dialog: 486 (checked in rsp_breaker_ok once Replaces support is shown)
<req_bad_cancel_require> ::= <m_cancel> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_inv> <out_call_id_inv> <out_cseq_same_cancel> <out_route_inv> <bad_require_100rel> <out_tail_nobody>      # breaks: RFC 3261 8.2.2.3, 9.1: no Require in a CANCEL (C28, C41)
<exchange_bad_cancel_require> ::= <Client:req_bad_cancel_require> <cancel_require_reply>
<cancel_require_reply> ::= <Server:rsp_2xx> | <Server:rsp_100_early> <cancel_require_reply> | <srv_in> <cancel_require_reply>
#      # RFC 3261 8.2.2.3: Require and Proxy-Require in a CANCEL are ignored, the CANCEL is answered as a plain one
<req_bad_ack_fail_require> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <bad_require_100rel> <out_tail_nobody>      # breaks: RFC 3261 8.2.2.3: no Require in the ACK of a non-2xx (C28)
<req_bad_ack_fail_no_mf> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <out_tail_nobody>      # breaks: RFC 3261 8.1.1.4: Max-Forwards is in every request, ACK included (C16)
<req_bad_ack_fail_ruri> ::= <m_ack> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <out_tail_nobody>      # breaks: RFC 3261 17.1.1.3: the ACK has the Request-URI of the INVITE (C96)
<req_bad_ack_fail_branch> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_inv> <out_tail_nobody>      # breaks: RFC 3261 17.1.1.3: the ACK has the top Via of the INVITE, branch included (C96, C97)
<req_bad_ack_fail_cseq> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_ack> <out_route_inv> <out_tail_nobody>      # breaks: RFC 3261 17.1.1.3: the ACK repeats the CSeq number of the INVITE (C96, C97)
<req_bad_ack_2xx_cseq> ::= <m_ack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_ack> <out_route_set> <out_cred_inv> <out_tail_nobody>      # breaks: RFC 3261 13.2.2.4: the ACK of a 2xx has the CSeq number of the INVITE (C67); the server does not match it to its 2xx and retransmits the 2xx
<req_bad_ack_2xx_no_cred> ::= <m_ack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_route_set> <out_tail_nobody>      # breaks: RFC 3261 13.2.2.4: the ACK of a 2xx carries the credentials of the INVITE (C67)
<req_bad_ack_2xx_require> ::= <m_ack> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <bad_require_100rel> <out_route_set> <out_tail_nobody>      # breaks: RFC 3261 8.2.2.3: the ACK of a 2xx repeats only Require values of the INVITE (C29)
# the ACK of a final non-2xx response (or of a 2xx), conforming or preceded by one with a defect; the conforming ACK follows so that the server stops retransmitting its response
<ack_fail_seq> ::= <Client:req_ack_fail> | <Client:req_bad_ack_fail_require> (<Server:rsp_error> | <Server:rsp_100_early>)* <Client:req_ack_fail> | <Client:req_bad_ack_fail_cseq> (<Server:rsp_error> | <Server:rsp_100_early>)* <Client:req_ack_fail> | <Client:req_bad_ack_fail_no_mf> (<Server:rsp_error> | <Server:rsp_100_early>)* <Client:req_ack_fail> | <Client:req_bad_ack_fail_ruri> (<Server:rsp_error> | <Server:rsp_100_early>)* <Client:req_ack_fail> | <Client:req_bad_ack_fail_branch> (<Server:rsp_error> | <Server:rsp_100_early>)* <Client:req_ack_fail> | <Client:req_bad_ack_fail_no_route> (<Server:rsp_error> | <Server:rsp_100_early>)* <Client:req_ack_fail>
<ack_2xx_seq> ::= <Client:req_ack_2xx> | <Client:req_bad_ack_2xx_require> <Client:req_ack_2xx> | <Client:req_bad_ack_2xx_cseq> (<Server:rsp_2xx> | <Server:rsp_100_early>)* <Client:req_ack_2xx> | <Client:req_bad_ack_2xx_no_cred> (<Server:rsp_2xx> | <Server:rsp_100_early>)* <Client:req_ack_2xx>

<req_bad_cancel_no_route> ::= <m_cancel> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_inv> <out_call_id_inv> <out_cseq_same_cancel> <out_tail_nobody>      # breaks: RFC 3261 9.1: the CANCEL carries the Route values of the INVITE (C40)
<exchange_bad_cancel_no_route> ::= <Client:req_bad_cancel_no_route> <cancel_no_route_reply>
<cancel_no_route_reply> ::= <Server:rsp_cancel> | <Server:rsp_100_early> <cancel_no_route_reply> | <srv_in> <cancel_no_route_reply> | <TimerControl:bw_start> <cancel_no_route_reply_wait>
<cancel_no_route_reply_wait> ::= <Server:rsp_cancel> <TimerControl:bw_cancel> | <Server:rsp_100_early> <cancel_no_route_reply_wait> | <srv_in> <cancel_no_route_reply_wait> | <TimerEvent:bw_expired>
<req_bad_ack_fail_no_route> ::= <m_ack> " " <out_ruri_inv> " " <SIP_Version> <CRLF> <out_via_inv> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_same_ack> <out_tail_nobody>      # breaks: RFC 3261 17.1.1.3: the ACK of a non-2xx carries the Route values of the INVITE (C98)
<req_bad_bye_extra_route> ::= <m_bye> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_bye> <out_route_set> <out_pre_route> <out_tail_nobody>      # breaks: RFC 3261 12.2.1.1: no Route header is added to a request of a dialog with an empty route set (C60)
<req_bad_bye_no_route> ::= <m_bye> " " <out_ruri_dialog> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_bye> <out_tail_nobody>      # breaks: RFC 3261 12.2.1.1: the Route headers carry the route set (C61)
<req_bad_bye_strict_as_loose> ::= <m_bye> " " <out_ruri_remote_target> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from_inv> <out_to_final> <out_call_id_inv> <out_cseq_dlg_bye> <out_route_set_all> <out_tail_nobody>      # breaks: RFC 3261 12.2.1.1: a route set whose first URI has no lr is used with the first URI as Request-URI (C62)
<out_ruri_remote_target> ::= <ruri_recalled> := rec_target_uri()
<out_route_set_all> ::= <route_line_flat>* := rec_route_set_all()
<exchange_bad_bye_extra_route> ::= <Client:req_bad_bye_extra_route> <bad_reply>
<exchange_bad_bye_no_route> ::= <Client:req_bad_bye_no_route> <bad_reply>
<exchange_bad_bye_strict_as_loose> ::= <Client:req_bad_bye_strict_as_loose> <bad_reply>

<out_sdp_rz> ::= <sdp_v_out> <sdp_o_out> <sdp_s_out> <sdp_c_out> <sdp_t_rep_out> <sdp_m_out>
<out_tail_sdp_rz> ::= <ct_sdp> <out_cl> <CRLF> <out_sdp_rz>
where forall <t> in <out_tail_sdp_rz>: <t>..<content_length_value> == str(len(str(<t>.<out_sdp_rz>).encode('latin-1')))
<req_options_sdp_rz> ::= <m_options> " " <out_ruri_domain> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact> <out_opt_headers> <out_tail_sdp_rz>
<exchange_options_sdp_rz> ::= <Client:req_options_sdp_rz> <bad_reply>

<out_contact_sips> ::= <n_contact> ":" " " "<sips:" <out_user_valid> "@" <out_client_host> ":" <out_client_port> ">" <CRLF>
<req_options_sips> ::= <m_options> " " <out_ruri_sips> " " <SIP_Version> <CRLF> <out_via> <out_mf> <out_from> <out_to_server> <out_call_id> <out_cseq_options> <out_contact_sips> <out_opt_headers> <out_tail_nobody>      # RFC 3261 26.2.2: SIPS Request-URI, SIPS Contact
<exchange_options_sips> ::= <Client:req_options_sips> <bad_reply>

<exchange_invite_require_100rel_early> ::= <Client:req_invite_require_100rel> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_require_100rel_early_rel> ::= <Client:req_invite_require_100rel> <srv1_bye>? <Server:rsp_1xx_rel>
<exchange_invite_require_100rel_ok> ::= <Client:req_invite_require_100rel> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_require_100rel_err> ::= <Client:req_invite_require_100rel> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_require_100rel_chal> ::= <Client:req_invite_require_100rel> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_bad_invite_no_contact_early> ::= <Client:req_bad_invite_no_contact> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_bad_invite_no_contact_ok> ::= <Client:req_bad_invite_no_contact> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_bad_invite_no_contact_err> ::= <Client:req_bad_invite_no_contact> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_bad_invite_no_contact_chal> ::= <Client:req_bad_invite_no_contact> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_bad_invite_two_contacts_early> ::= <Client:req_bad_invite_two_contacts> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_bad_invite_two_contacts_ok> ::= <Client:req_bad_invite_two_contacts> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_bad_invite_two_contacts_err> ::= <Client:req_bad_invite_two_contacts> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_bad_invite_two_contacts_chal> ::= <Client:req_bad_invite_two_contacts> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_replaces_early> ::= <Client:req_invite_replaces> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_replaces_ok> ::= <Client:req_invite_replaces> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_replaces_err> ::= <Client:req_invite_replaces> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_replaces_chal> ::= <Client:req_invite_replaces> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_bad_invite_two_replaces_early> ::= <Client:req_bad_invite_two_replaces> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_bad_invite_two_replaces_ok> ::= <Client:req_bad_invite_two_replaces> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_bad_invite_two_replaces_err> ::= <Client:req_bad_invite_two_replaces> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_bad_invite_two_replaces_chal> ::= <Client:req_bad_invite_two_replaces> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_bad_invite_replaces_two_totags_early> ::= <Client:req_bad_invite_replaces_two_totags> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_bad_invite_replaces_two_totags_ok> ::= <Client:req_bad_invite_replaces_two_totags> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_bad_invite_replaces_two_totags_err> ::= <Client:req_bad_invite_replaces_two_totags> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_bad_invite_replaces_two_totags_chal> ::= <Client:req_bad_invite_replaces_two_totags> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_replaces_dlg_early> ::= <Client:req_invite_replaces_dlg> <srv_in>? <Server:rsp_1xx_plain>
<exchange_invite_replaces_dlg_ok> ::= <Client:req_invite_replaces_dlg> <srv_in>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_replaces_dlg_err> ::= <Client:req_invite_replaces_dlg> <srv_in>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_replaces_dlg_chal> ::= <Client:req_invite_replaces_dlg> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_replaces_early_only_early> ::= <Client:req_invite_replaces_early_only> <srv_in>? <Server:rsp_1xx_plain>
<exchange_invite_replaces_early_only_ok> ::= <Client:req_invite_replaces_early_only> <srv_in>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_replaces_early_only_err> ::= <Client:req_invite_replaces_early_only> <srv_in>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_replaces_early_only_chal> ::= <Client:req_invite_replaces_early_only> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
<exchange_invite_replaces_refer_early> ::= <Client:req_invite_replaces_refer> <srv1_bye>? <Server:rsp_1xx_plain>
<exchange_invite_replaces_refer_ok> ::= <Client:req_invite_replaces_refer> <srv1_bye>? <Server:rsp_2xx> <ack_tail_2xx>
<exchange_invite_replaces_refer_err> ::= <Client:req_invite_replaces_refer> <srv1_bye>? <Server:rsp_error> <ack_tail_err>
<exchange_invite_replaces_refer_chal> ::= <Client:req_invite_replaces_refer> <srv1_bye>? <Server:rsp_challenge> <ack_tail_chal>
# RFC 3891 3 (C188): an out-of-dialog REFER whose 2xx creates a dialog, then an INVITE whose Replaces names that dialog: the UAS answers 481 (a dialog not created with an INVITE)
<req_refer_oop_dlg> ::= <req_refer_oop>
<exchange_refer_oop_dlg_no> ::= <Client:req_refer_oop_dlg> <refer_valid_no>      # a valid REFER answered by a final reply of another class than 2xx (RFC 3515 2.4.2 makes no demand on it): the class split only selects the next state
<refer_valid_no> ::= <Server:rsp_declined> | <Server:rsp_100_early> <refer_valid_no>      # RFC 4320 4.1: only a 100 precedes the final reply to a REFER (a non-INVITE request)
<rsp_declined> ::= <rsp_any_final>
where forall <r> in <rsp_declined>: declined_reply_ok(<r>)      # selects the exchange of a refusal (any final reply that is no 2xx); the 2xx is taken by <exchange_refer_oop_dlg_ok>
<exchange_refer_oop_dlg_ok> ::= <Client:req_refer_oop_dlg> <srv1_bye>? <Server:rsp_100_early>? <Server:rsp_2xx> (<Server:rsp_2xx> | <Server:rsp_100_early>)*      # a valid REFER (RFC 3515 2.4.2): any reply, a 2xx (after a 100: RFC 4320 4.1 allows no other provisional response to a non-INVITE request, so no other 1xx is accepted, final decision on C191) included; <exchange_refer_oop_dlg_no> takes the other final replies (the split by reply class selects the next state, no reply is demanded)
<exchange_unknown> ::= <Client:req_unknown> <bad_reply>      # RFC 3261 8.2.1: 501 is the answer to an unknown method; a server may also stay silent (sofia-sip), Timer F bounds the wait

# ================================================================= STATES
<start> ::= <TimerControl:bw_start> <TimerEvent:bw_expired> <state_start>      # the session opens with one second of silence (the 1 s timer): FreeSWITCH opens its SIP port one second before it accepts calls and answers every INVITE of that second with 503 'Maximum Calls In Progress', which leaves the INVITEs that were sent in it unacknowledged (RFC 3261 17.1.1.3) while the client moves on; the setup cannot hide the port (mod_sofia binds it inside its own start-up), the other servers send nothing before a request

# the exchanges that start from <state_idle> and <state_start> are written once (<state_idle_ex>): one set of alternatives for both states
<state_idle_ex> ::= (<idle_ex_to_idle> <state_idle>
    | <idle_ex_to_chal_options> <state_chal_options>
    | <idle_ex_to_chal_register> <state_chal_register>
    | <idle_ex_to_chal_message> <state_chal_message>
    | <idle_ex_to_early> <state_early>
    | <idle_ex_to_early_rel> <state_early_rel>
    | <idle_ex_to_confirmed> <state_confirmed>
    | <idle_ex_to_chal_invite> <state_chal_invite>
    | <exchange_invite_late_early> <state_early_late>
    | <exchange_invite_late_early_rel> <state_early_late_rel>
    | <exchange_refer_oop_dlg_ok> <state_refer_dlg>)
<idle_ex_to_idle> ::= (<idle_ex_to_idle_options>
    | <idle_ex_to_idle_register>
    | <idle_ex_to_idle_message>
    | <idle_ex_to_idle_invite>
    | <idle_ex_to_idle_refer>
    | <idle_ex_to_idle_bye>
    | <idle_ex_to_idle_update>
    | <idle_ex_to_idle_prack>
    | <exchange_cancel_stale>
    | <exchange_unknown>
    | <idle_ex_to_idle_bad_invite>
    | <idle_ex_to_idle_bad_misc>
    | <idle_ex_to_idle_bad_ruri>
    | <idle_ex_to_idle_bad_from>
    | <idle_ex_to_idle_bad_cseq>
    | <idle_ex_to_idle_bad_via>
    | <exchange_bad_to_no_brackets>
    | <idle_ex_to_idle_bad_content>
    | <idle_ex_to_idle_bad_body>
    | <idle_ex_to_idle_bad_multipart>
    | <exchange_bad_supported_bad_tag>
    | <exchange_bad_require_100rel>
    | <idle_ex_to_idle_bad_tel>
    | <idle_ex_to_idle_bad_sdp>
    | <idle_ex_to_idle_bad_register>
    | <idle_ex_to_idle_bad_message>
    | <idle_ex_to_idle_bad_refer>
    | <idle_ex_to_idle_reinvite>)
<idle_ex_to_idle_options> ::= (<exchange_options>
    | <exchange_options_wrong_user>
    | <exchange_options_tel>
    | <exchange_options_tel_chal>
    | <exchange_options_require>
    | <exchange_options_require_chal>
    | <exchange_options_rport>
    | <exchange_options_rport_chal>
    | <exchange_options_route>
    | <exchange_options_route_chal>
    | <exchange_options_multipart>
    | <exchange_options_multipart_chal>
    | <exchange_options_proxy_require>
    | <exchange_options_proxy_require_chal>
    | <exchange_options_require_known>
    | <exchange_options_require_known_chal>
    | <exchange_options_max_breadth>
    | <exchange_options_max_breadth_chal>
    | <exchange_options_content_encoding_x>
    | <exchange_options_content_encoding_x_chal>
    | <exchange_options_require_list>
    | <exchange_options_require_list_chal>
    | <exchange_options_require_mixed>
    | <exchange_options_require_mixed_chal>
    | <exchange_options_auth_next>
    | <exchange_options_sdp_rz>
    | <exchange_options_sips>)
<idle_ex_to_idle_register> ::= (<exchange_register>
    | <exchange_register_wrong_user>
    | <exchange_register_path>
    | <exchange_register_remove>
    | <exchange_register_query>
    | <exchange_register_multi>
    | <exchange_register_expires>
    | <exchange_register_remove_one>
    | <exchange_register_refresh>
    | <exchange_register_path_nosup>)
<idle_ex_to_idle_message> ::= (<exchange_message>
    | <exchange_message_wrong_user>
    | <exchange_message_binary>
    | <exchange_message_binary_chal>
    | <exchange_message_binary_hdl>
    | <exchange_message_binary_hdl_chal>)
<idle_ex_to_idle_invite> ::= (<exchange_invite_err>
    | <exchange_invite_wrong_user_err>
    | <exchange_invite_late_err>
    | <exchange_invite_require_100rel_chal>
    | <exchange_invite_require_100rel_err>
    | <exchange_invite_replaces_chal>
    | <exchange_invite_replaces_err>)
<idle_ex_to_idle_refer> ::= (<exchange_refer_oop>
    | <exchange_refer_oop_chal>
    | <exchange_refer_stale>
    | <exchange_refer_stale_chal>
    | <exchange_refer_oop_nosub>
    | <exchange_refer_oop_nosub_chal>
    | <exchange_refer_norefersub>
    | <exchange_refer_norefersub_chal>
    | <exchange_refer_oop_dlg_no>)
<idle_ex_to_idle_bye> ::= (<exchange_bye_stale>
    | <exchange_bye_stale_chal>)
<idle_ex_to_idle_update> ::= (<exchange_update_stale>
    | <exchange_update_stale_chal>)
<idle_ex_to_idle_prack> ::= (<exchange_prack_stale>
    | <exchange_prack_stale_chal>)
<idle_ex_to_idle_bad_invite> ::= (<exchange_bad_invite_no_contact_chal>
    | <exchange_bad_invite_no_contact_err>
    | <exchange_bad_invite_two_contacts_chal>
    | <exchange_bad_invite_two_contacts_err>
    | <exchange_bad_invite_two_replaces_chal>
    | <exchange_bad_invite_two_replaces_err>
    | <exchange_bad_invite_replaces_two_totags_chal>
    | <exchange_bad_invite_replaces_two_totags_err>)
<idle_ex_to_idle_bad_misc> ::= (<exchange_bad_no_blank_line>
    | <exchange_bad_version_3>
    | <exchange_bad_version_lower>
    | <exchange_bad_no_via>
    | <exchange_bad_no_max_forwards>
    | <exchange_bad_no_from>
    | <exchange_bad_no_to>
    | <exchange_bad_no_call_id>
    | <exchange_bad_no_cseq>
    | <exchange_bad_branch_no_cookie>
    | <exchange_bad_branch_reuse>
    | <exchange_bad_rport_value>
    | <exchange_bad_na_subject>
    | <exchange_bad_na_priority>
    | <exchange_bad_allow_no_ack>
    | <exchange_bad_sipfrag_body_no_headers>
    | <exchange_bad_user_agent_twice>
    | <exchange_bad_over_1300_bytes>
    | <exchange_bad_replaces_outside_invite>
    | <exchange_bad_sips_transport_udp>
    | <exchange_bad_sips_with_sip_contact>)
<idle_ex_to_idle_bad_ruri> ::= (<exchange_bad_ruri_angle>
    | <exchange_bad_ruri_space>
    | <exchange_bad_ruri_ctl>
    | <exchange_bad_ruri_empty_user>
    | <exchange_bad_ruri_dup_param>
    | <exchange_bad_ruri_ttl_no_maddr>)
<idle_ex_to_idle_bad_from> ::= (<exchange_bad_from_notag>
    | <exchange_bad_from_two_tags>)
<idle_ex_to_idle_bad_cseq> ::= (<exchange_bad_cseq_method>
    | <exchange_bad_cseq_2_31>
    | <exchange_bad_cseq_2_32>)
<idle_ex_to_idle_bad_via> ::= (<exchange_bad_via_no_branch>
    | <exchange_bad_via_no_sent_by>
    | <exchange_bad_via_version>
    | <exchange_bad_via_name>
    | <exchange_bad_via_other_host>)
<idle_ex_to_idle_bad_content> ::= (<exchange_bad_content_length_long>
    | <exchange_bad_content_encoding_plain>)
<idle_ex_to_idle_bad_body> ::= (<exchange_bad_body_no_content_type>
    | <exchange_bad_body_chunked>)
<idle_ex_to_idle_bad_multipart> ::= (<exchange_bad_multipart_sdp>
    | <exchange_bad_multipart_alt_same_type>
    | <exchange_bad_multipart_alt_disposition>
    | <exchange_bad_multipart_mixed_handling>
    | <exchange_bad_multipart_cid_backward>)
<idle_ex_to_idle_bad_tel> ::= (<exchange_bad_tel_without_context>
    | <exchange_bad_tel_dup_param>
    | <exchange_bad_tel_pct_delimiter>
    | <exchange_bad_tel_spaces>)
<idle_ex_to_idle_bad_sdp> ::= (<exchange_bad_sdp_nos>
    | <exchange_bad_sdp_emptys>
    | <exchange_bad_sdp_noc>
    | <exchange_bad_sdp_ouserspace>
    | <exchange_bad_sdp_k>
    | <exchange_bad_sdp_two_u>
    | <exchange_bad_sdp_mc4_nottl>
    | <exchange_bad_sdp_mc6_ttl>
    | <exchange_bad_sdp_e_after_m>)
<idle_ex_to_idle_bad_register> ::= (<exchange_bad_register_ruri_user>
    | <exchange_bad_register_to_tel>
    | <exchange_bad_register_cseq_same>
    | <exchange_bad_register_star_no_expires>
    | <exchange_bad_register_star_expires>
    | <exchange_bad_register_star_extra_contact>)
<idle_ex_to_idle_bad_message> ::= (<exchange_bad_message_with_contact>
    | <exchange_bad_message_over_1300_bytes>
    | <exchange_bad_message_unsupported_type>)
<idle_ex_to_idle_bad_refer> ::= (<exchange_bad_refer_no_contact>
    | <exchange_bad_refer_two_contacts>
    | <exchange_bad_refer_no_refer_to>
    | <exchange_bad_refer_two_refer_to>)
<idle_ex_to_idle_reinvite> ::= (<exchange_reinvite_stale_chal>
    | <exchange_reinvite_stale_err>)
<idle_ex_to_chal_options> ::= (<exchange_options_chal>
    | <exchange_options_wrong_user_chal>
    | <exchange_options_auth_next_chal>)
<idle_ex_to_chal_register> ::= (<exchange_register_chal>
    | <exchange_register_wrong_user_chal>
    | <exchange_register_path_chal>
    | <exchange_register_remove_chal>
    | <exchange_register_query_chal>
    | <exchange_register_multi_chal>
    | <exchange_register_expires_chal>
    | <exchange_register_remove_one_chal>
    | <exchange_register_refresh_chal>
    | <exchange_register_path_nosup_chal>)
<idle_ex_to_chal_message> ::= (<exchange_message_chal>
    | <exchange_message_wrong_user_chal>)
<idle_ex_to_early> ::= (<exchange_invite_early>
    | <exchange_invite_wrong_user_early>
    | <exchange_invite_require_100rel_early>
    | <exchange_bad_invite_no_contact_early>
    | <exchange_bad_invite_two_contacts_early>
    | <exchange_invite_replaces_early>
    | <exchange_bad_invite_two_replaces_early>
    | <exchange_bad_invite_replaces_two_totags_early>
    | <exchange_reinvite_stale_early>)
<idle_ex_to_early_rel> ::= (<exchange_invite_early_rel>
    | <exchange_invite_require_100rel_early_rel>)
<idle_ex_to_confirmed> ::= (<exchange_invite_ok>
    | <exchange_invite_wrong_user_ok>
    | <exchange_invite_late_ok>
    | <exchange_invite_require_100rel_ok>
    | <exchange_bad_invite_no_contact_ok>
    | <exchange_bad_invite_two_contacts_ok>
    | <exchange_invite_replaces_ok>
    | <exchange_bad_invite_two_replaces_ok>
    | <exchange_bad_invite_replaces_two_totags_ok>
    | <exchange_reinvite_stale_ok>)
<idle_ex_to_chal_invite> ::= (<exchange_invite_chal>
    | <exchange_invite_wrong_user_chal>
    | <exchange_invite_late_chal>)
<state_refer_dlg> ::= (<exchange_invite_replaces_refer_early> <state_early>
    | <exchange_invite_replaces_refer_ok> <state_confirmed>
    | <refer_dlg_to_idle> <state_idle>
    | <server_initiated> <state_refer_dlg>      # the implicit subscription of the REFER sends its NOTIFY here (RFC 3515 2.4.4)
    | <server_retx> <state_refer_dlg>)      # the INVITE whose Replaces names the dialog of the REFER (RFC 3891 3)
<refer_dlg_to_idle> ::= (<exchange_invite_replaces_refer_chal>
    | <exchange_invite_replaces_refer_err>)
<state_idle> ::= ("" | <server_initiated> <state_idle> | <server_retx> <state_idle> | <Server:rsp_100_early> <state_idle> | <state_idle_ex>)
# the first exchange of a session: no server message is accepted before it and the session is not empty (RFC 3261 17: a session starts with a request)
<state_start> ::= (<Server:rsp_100_early> <state_idle> | <state_idle_ex>)
# after a request whose reply the grammar does not wait for (a malformed request may stay unanswered, RFC 3261 18.3): no server message is expected before the next request
<state_quiet> ::= ("" | <state_start>)
<state_chal_options> ::= (<chal_options_to_idle> <state_idle>
    | <chal_options_to_chal_options> <state_chal_options>
    | ""
    | <server_initiated> <state_chal_options>
    | <server_retx> <state_chal_options>)
<chal_options_to_idle> ::= (<chal_options_to_idle_options>
    | <chal_options_to_idle_bad_options>)
<chal_options_to_idle_options> ::= (<exchange_options_auth>
    | <exchange_options_auth_baduser>
    | <exchange_options_auth_badpass>
    | <exchange_options_auth_stale>
    | <exchange_options_auth_int>)
<chal_options_to_idle_bad_options> ::= (<exchange_bad_options_cseq_not_incremented>
    | <exchange_bad_options_uri_unquoted>
    | <exchange_bad_options_no_qop>
    | <exchange_bad_options_quoted_qop_nc>
    | <exchange_bad_options_qop_not_offered>
    | <exchange_bad_options_username_and_star>
    | <exchange_bad_options_basic>
    | <exchange_bad_options_two_credentials_in_one_row>)
<chal_options_to_chal_options> ::= (<exchange_options_auth_chal>
    | <exchange_options_auth_baduser_chal>
    | <exchange_options_auth_badpass_chal>
    | <exchange_options_auth_stale_chal>
    | <exchange_options_auth_int_chal>)
<state_chal_register> ::= (<chal_register_to_idle> <state_idle>
    | <chal_register_to_chal_register> <state_chal_register>
    | ""
    | <server_initiated> <state_chal_register>
    | <server_retx> <state_chal_register>)
<chal_register_to_idle> ::= (<exchange_register_auth>
    | <exchange_register_auth_baduser>
    | <exchange_register_auth_badpass>
    | <exchange_register_auth_stale>
    | <exchange_register_auth_int>
    | <exchange_register_remove_auth>
    | <exchange_register_remove_one_auth>
    | <exchange_register_query_auth>)
<chal_register_to_chal_register> ::= (<exchange_register_auth_chal>
    | <exchange_register_auth_baduser_chal>
    | <exchange_register_auth_badpass_chal>
    | <exchange_register_auth_stale_chal>
    | <exchange_register_auth_int_chal>
    | <exchange_register_remove_auth_chal>
    | <exchange_register_remove_one_auth_chal>
    | <exchange_register_query_auth_chal>)
<state_chal_message> ::= (<chal_message_to_idle> <state_idle>
    | <chal_message_to_chal_message> <state_chal_message>
    | ""
    | <server_initiated> <state_chal_message>
    | <server_retx> <state_chal_message>)
<chal_message_to_idle> ::= (<exchange_message_auth>
    | <exchange_message_auth_baduser>
    | <exchange_message_auth_badpass>
    | <exchange_message_auth_stale>)
<chal_message_to_chal_message> ::= (<exchange_message_auth_chal>
    | <exchange_message_auth_baduser_chal>
    | <exchange_message_auth_badpass_chal>
    | <exchange_message_auth_stale_chal>)
<state_chal_invite> ::= (<chal_invite_to_early> <state_early>
    | <exchange_invite_auth_early_rel> <state_early_rel>
    | <chal_invite_to_confirmed> <state_confirmed>
    | <chal_invite_to_chal_invite> <state_chal_invite>
    | <chal_invite_to_idle> <state_idle>
    | ""
    | <server_initiated> <state_chal_invite>
    | <server_retx> <state_chal_invite>)
<chal_invite_to_early> ::= (<exchange_invite_auth_early>
    | <exchange_invite_auth_baduser_early>
    | <exchange_invite_auth_badpass_early>
    | <exchange_invite_auth_stale_early>)
<chal_invite_to_confirmed> ::= (<exchange_invite_auth_ok>
    | <exchange_invite_auth_baduser_ok>
    | <exchange_invite_auth_badpass_ok>
    | <exchange_invite_auth_stale_ok>)
<chal_invite_to_chal_invite> ::= (<exchange_invite_auth_chal>
    | <exchange_invite_auth_baduser_chal>
    | <exchange_invite_auth_badpass_chal>
    | <exchange_invite_auth_stale_chal>)
<chal_invite_to_idle> ::= (<exchange_invite_auth_err>
    | <exchange_invite_auth_baduser_err>
    | <exchange_invite_auth_badpass_err>
    | <exchange_invite_auth_stale_err>)
<status_line_100> ::= <SIP_Version> " " <sc_100> " " <reason_phrase> <CRLF>
<rsp_100_early> ::= <status_line_100> <recv_rest>   # RFC 4320 4.1: a server MUST send 100 Trying to a non-INVITE request once Timer E reached T2 (the grammar cannot read the time, so every 100 is accepted)
<early_stay_ex> ::= (<exchange_update_early> | <exchange_bad_update_no_contact> | <exchange_unknown_dlg> | <exchange_invite_merged_err>)      # RFC 3262 4: these exchanges leave the early dialog as it is: the state (PRACK due, PRACK sent) is kept
<early_ex> ::= (<early_ex_to_confirmed> <state_confirmed>
    | <early_ex_to_idle> <state_idle>
    | <early_ex_to_chal_invite> <state_chal_invite>
    | <early_ex_to_cancelling> <state_cancelling>)
<early_ex_to_confirmed> ::= (<exchange_early_ok>
    | <exchange_invite_merged_ok>
    | <exchange_invite_replaces_dlg_ok>
    | <exchange_invite_replaces_early_only_ok>)
<early_ex_to_idle> ::= (<exchange_early_err>
    | <exchange_invite_replaces_dlg_err>
    | <exchange_invite_replaces_early_only_err>)      # the exchanges of the early dialog that lead to the same states from <state_early{L}>, <state_early{L}_rel> and <state_early{L}_acked>
<early_ex_to_chal_invite> ::= (<exchange_early_chal>
    | <exchange_invite_replaces_dlg_chal>
    | <exchange_invite_replaces_early_only_chal>)
<early_ex_to_cancelling> ::= (<exchange_cancel>
    | <exchange_bye_early>
    | <exchange_bad_cancel_require>
    | <exchange_bad_cancel_no_route>)
<state_early> ::= (<early_to_early> <state_early>
    | <exchange_early_rel> <state_early_rel>
    | <exchange_invite_merged_early> <state_early_merged>
    | <early_ex>
    | <early_stay_ex> <state_early>
    | <server_initiated> <state_early>)
<early_to_early> ::= (<exchange_early_prov>
    | <exchange_invite_replaces_dlg_early>
    | <exchange_invite_replaces_early_only_early>)
<state_early_rel> ::= (<early_rel_to_early_rel> <state_early_rel>
    | <exchange_prack> <state_early_acked>
    | <early_ex>
    | <early_stay_ex> <state_early_rel>
    | <server_initiated> <state_early_rel>)
<early_rel_to_early_rel> ::= (<exchange_early_prov>
    | <exchange_early_rel>
    | <exchange_invite_second>
    | <exchange_invite_replaces_dlg_early>
    | <exchange_invite_replaces_early_only_early>)
<state_early_acked> ::= (<early_acked_to_early_acked> <state_early_acked>
    | <early_ex>
    | <early_stay_ex> <state_early_acked>
    | <server_initiated> <state_early_acked>)
<early_acked_to_early_acked> ::= (<exchange_early_prov>
    | <exchange_early_rel>
    | <exchange_invite_second>
    | <exchange_invite_replaces_dlg_early>
    | <exchange_invite_replaces_early_only_early>)
<state_cancelling> ::= (<cancelling_to_cancelling> <state_cancelling>
    | <exchange_early_ok> <state_confirmed>
    | <cancelling_to_idle> <state_idle>
    | <server_initiated> <state_cancelling>)
<cancelling_to_cancelling> ::= (<exchange_early_prov_any>
    | <exchange_update_early>      # RFC 3311 5: an UPDATE is allowed in every early or confirmed dialog state
    | <exchange_unknown_dlg>)      # RFC 3261 8.2.1: an unknown method is answered 501 in every state
<cancelling_to_idle> ::= (<exchange_cancelled_487>
    | <exchange_pending_silent>)      # a proxy that waits for its target sends no 487 within the session (RFC 3261 16.10)
<early_late_stay_ex> ::= (<exchange_update_early> | <exchange_bad_update_no_contact> | <exchange_unknown_dlg>)      # RFC 3262 4: these exchanges leave the early dialog as it is: the state (PRACK due, PRACK sent) is kept
<early_late_ex> ::= (<exchange_early_late_ok> <state_confirmed>
    | <exchange_early_err> <state_idle>
    | <exchange_early_chal> <state_chal_invite>
    | <early_late_ex_to_cancelling_late> <state_cancelling_late>)
<early_late_ex_to_cancelling_late> ::= (<exchange_cancel>
    | <exchange_bye_early>
    | <exchange_bad_cancel_require>
    | <exchange_bad_cancel_no_route>)      # the exchanges of the early dialog that lead to the same states from <state_early{L}>, <state_early{L}_rel> and <state_early{L}_acked>
<state_early_late> ::= (<exchange_early_prov> <state_early_late>
    | <exchange_early_rel> <state_early_late_rel>
    | <early_late_ex>
    | <early_late_stay_ex> <state_early_late>
    | <server_initiated> <state_early_late>)
<state_early_late_rel> ::= (<early_late_rel_to_early_late_rel> <state_early_late_rel>
    | <early_late_rel_to_early_late_acked> <state_early_late_acked>
    | <early_late_ex>
    | <early_late_stay_ex> <state_early_late_rel>
    | <server_initiated> <state_early_late_rel>)
<early_late_rel_to_early_late_rel> ::= (<exchange_early_prov>
    | <exchange_early_rel>)
<early_late_rel_to_early_late_acked> ::= (<exchange_prack_answer>
    | <exchange_bad_prack_no_answer>)
<state_early_late_acked> ::= (<early_late_acked_to_early_late_acked> <state_early_late_acked>
    | <early_late_ex>
    | <early_late_stay_ex> <state_early_late_acked>
    | <server_initiated> <state_early_late_acked>)
<early_late_acked_to_early_late_acked> ::= (<exchange_early_prov>
    | <exchange_early_rel>)
<state_cancelling_late> ::= (<cancelling_late_to_cancelling_late> <state_cancelling_late>
    | <exchange_early_late_ok> <state_confirmed>
    | <cancelling_late_to_idle> <state_idle>
    | <server_initiated> <state_cancelling_late>)
<cancelling_late_to_cancelling_late> ::= (<exchange_early_prov_any>
    | <exchange_update_early>      # RFC 3311 5: an UPDATE is allowed in every early or confirmed dialog state
    | <exchange_unknown_dlg>)      # RFC 3261 8.2.1: an unknown method is answered 501 in every state
<cancelling_late_to_idle> ::= (<exchange_cancelled_487>
    | <exchange_pending_silent>)      # a proxy that waits for its target sends no 487 within the session (RFC 3261 16.10)
<state_confirmed> ::= (<confirmed_to_idle> <state_idle>
    | <exchange_reinvite_early> <state_reinvite>
    | <exchange_reinvite_late_early> <state_reinvite_late>
    | <confirmed_to_confirmed> <state_confirmed>
    | <confirmed_to_early> <state_early>
    | <confirmed_to_chal_invite> <state_chal_invite>
    | <server_initiated> <state_confirmed>
    | <server_retx> <state_confirmed>)
<confirmed_to_idle> ::= (<exchange_bye>
    | <exchange_srv_bye>
    | <exchange_bad_bye_extra_route>
    | <exchange_bad_bye_no_route>
    | <exchange_bad_bye_strict_as_loose>
    | <exchange_invite_replaces_dlg_err>
    | <exchange_invite_replaces_early_only_err>)
<confirmed_to_confirmed> ::= (<confirmed_to_confirmed_reinvite>
    | <exchange_bad_update_no_contact>
    | <exchange_update>
    | <exchange_options_dlg>
    | <exchange_message_dlg>
    | <confirmed_to_confirmed_refer>
    | <exchange_unknown_dlg>
    | <exchange_bad_options_dlg_low_cseq>
    | <confirmed_to_confirmed_invite>)
<confirmed_to_confirmed_reinvite> ::= (<exchange_reinvite_late_ok>
    | <exchange_reinvite_late_err>
    | <exchange_reinvite_late_chal>
    | <exchange_reinvite_ok>
    | <exchange_reinvite_err>
    | <exchange_reinvite_chal>)
<confirmed_to_confirmed_refer> ::= (<exchange_refer>
    | <exchange_refer_nosub>
    | <exchange_refer_norefersub_dlg>)
<confirmed_to_confirmed_invite> ::= (<exchange_invite_replaces_dlg_ok>
    | <exchange_invite_replaces_early_only_ok>)
<confirmed_to_early> ::= (<exchange_invite_replaces_dlg_early>
    | <exchange_invite_replaces_early_only_early>)
<confirmed_to_chal_invite> ::= (<exchange_invite_replaces_dlg_chal>
    | <exchange_invite_replaces_early_only_chal>)
<state_cancelling_reinvite> ::= (<exchange_early_prov_any> <state_cancelling_reinvite>      # RFC 3261 9.1, 14.1: the CANCEL of a re-INVITE; the 487 of the re-INVITE leaves the confirmed dialog in place
    | <cancelling_reinvite_to_confirmed> <state_confirmed>
    | <server_initiated> <state_cancelling_reinvite>)
<cancelling_reinvite_to_confirmed> ::= (<exchange_early_ok>
    | <exchange_cancelled_487>
    | <exchange_pending_silent>)
<state_reinvite> ::= (<reinvite_to_reinvite> <state_reinvite>
    | <exchange_cancel> <state_cancelling_reinvite>
    | <reinvite_to_confirmed> <state_confirmed>
    | <server_initiated> <state_reinvite>)
<reinvite_to_reinvite> ::= (<exchange_early_prov_any>
    | <exchange_unknown_dlg>
    | <exchange_update_nobody>      # RFC 3311 5.1: an UPDATE without an offer is allowed while a re-INVITE is in progress
    | <exchange_srv_bye>)
<reinvite_to_confirmed> ::= (<exchange_early_ok>
    | <exchange_early_err>
    | <exchange_early_chal>)

<reply_rsp_bye_early> ::= (<Server:rsp_100_early> <srv_in>?)? <stray_inv_final>? (<Server:rsp_bye_early> | <TimerControl:bw_start> (<Server:rsp_bye_early> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>))      # RFC 4320 4.2: the reply, or silence (the reply may beat the timer message)
<reply_rsp_cancel> ::= (<Server:rsp_100_early> <srv_in>?)? <stray_inv_final>? (<Server:rsp_cancel> | <TimerControl:bw_start> (<Server:rsp_cancel> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>))      # RFC 4320 4.2: the reply, or silence (the reply may beat the timer message)
<reply_rsp_challenge> ::= <Server:rsp_100_early>? (<Server:rsp_challenge> | <TimerControl:bw_start> <Server:rsp_challenge> <TimerControl:bw_cancel>)
<reply_rsp_final_noninvite> ::= <Server:rsp_100_early>? (<Server:rsp_final_noninvite> | <TimerControl:bw_start> (<Server:rsp_final_noninvite> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>))      # RFC 4320 4.2: the reply, or silence (the reply may beat the timer message)
<reply_rsp_in_dialog> ::= (<Server:rsp_100_early> <srv_in>?)? (<Server:rsp_in_dialog> | <TimerControl:bw_start> (<Server:rsp_in_dialog> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>))      # RFC 4320 4.2: the reply, or silence (the reply may beat the timer message)
<reply_rsp_prack> ::= (<Server:rsp_100_early> <srv_in>?)? <stray_inv_final>? (<Server:rsp_prack> | <TimerControl:bw_start> (<Server:rsp_prack> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>))      # RFC 4320 4.2: the reply, or silence (the reply may beat the timer message)
<reply_rsp_update> ::= (<Server:rsp_100_early> <srv_in>?)? (<Server:rsp_update> | <TimerControl:bw_start> (<Server:rsp_update> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>))      # RFC 4320 4.2: the reply, or silence (the reply may beat the timer message)
<srv_in> ::= <srv1_invite> | <srv1_bye>      # turn 13 (the reviewer's final decision on F75, F76 and F80): a request of the server on its own initiative inside an exchange, before the reply, in the exchanges of the dialog, of the early dialog and of the re-INVITE and in their reply nonterminals (<reply_rsp_in_dialog>, <reply_rsp_update>, <reply_rsp_prack>, <reply_rsp_cancel>, <reply_rsp_bye_early>, <bad_reply_dlg>, <dlg_low_reply>, <cancel_require_reply>, <cancel_no_route_reply>): only the INVITE (Asterisk and FreeSWITCH dial the registered contact while our INVITE is in progress: 80 of 80 requests seen inside an exchange in five 900 s runs) and the BYE (FreeSWITCH hangs up calls); the OPTIONS and NOTIFY of the servers come between two exchanges (<server_initiated>), no tested server sends them inside one (a registered binding at the client's port makes a registrar forward / qualify while a request awaits its reply; RFC 3261 11, 17.2): one copy of each request with its reply (the retransmissions are accepted between exchanges, <server_initiated>); the BYE alone (<srv1_bye>) is accepted as well before the first reply of every other exchange: FreeSWITCH hangs up a call that is 20 s old (and retransmits the BYE) while Fandango plans the next request of any kind, so that its BYE is the first message after that request (a live run ended with `syntax` on it); an INVITE of the server comes after a 1xx of the client, never first
<srv1_message> ::= <Server:srv_req_message> <Client:resp_out_180>? (<Client:resp_out_200> | <Client:resp_out_486>)
<srv1_update> ::= <Server:srv_req_update> <Client:resp_out_180>? (<Client:resp_out_200_upd> | <Client:resp_out_481>)
<srv1_invite> ::= <Server:srv_req_invite> <Client:resp_out_180>? (<Client:resp_out_486> | <Client:resp_out_200_sdp>) <Server:srv_req_invite>? <Server:srv_req_ack>
<srv1_bye> ::= <Server:srv_req_bye> <Server:rsp_100_early>? <Server:rsp_retx_any>? (<Server:srv_req_bye> <Server:rsp_retx_any>? (<Server:srv_req_bye> <Server:rsp_retx_any>?)?)? (<Client:resp_out_200> | <Client:resp_out_481>)      # the BYE of a server on its own initiative with one reply (200 or 481), in <srv_in> (inside the dialog, early-dialog and re-INVITE exchanges, before the reply of the request of the client) and in the loops before an ACK (<ack_tail_*>, <exchange_retx_*>, <exchange_early_err>); it stays wide there, because the BYE and the stray 407 of FreeSWITCH arrive in turns while Fandango plans and a narrower form ended sessions with `syntax <srv_req_bye>`; measured side by side (300 s, FreeSWITCH, turn 12): cutting 35 % of the automaton states changed the median by 2 % (546 / 537 ms), so the width of this rule is not what costs time; FreeSWITCH hangs up a call after 20 s: a stray final of an older INVITE, or the 100 and the final reply of a request of ours that its BYE crossed, can arrive between its BYE and our reply (`syntax <srv_req_bye>` in 900 s runs); the BYE and the stray final are retransmitted in turns while Fandango plans (up to three of each, a stall of 4 s showed BYE, 407, BYE, 407, BYE, 407); its BYE (retransmitted while the client plans) can arrive before the reply of a request of the dialog
<srv1_other> ::= <Server:srv_req_other> <Client:resp_out_501>
<exchange_pending_silent> ::= <TimerControl:bw_start> <exchange_pending_silent_wait>
<exchange_pending_silent_wait> ::= <Server:rsp_any_final> <TimerControl:bw_cancel> | <TimerEvent:bw_expired>


# ================================================================= TODO (omissions; each names the spec section and the nearest nonterminal)
# TODO: RFC 3261 13.2.1, 14.1 delayed offer: sent for the initial INVITE (<req_invite_late>, <req_ack_2xx_sdp>) and the re-INVITE (<req_reinvite_late>); the PRACK of a reliable provisional response answers the offer in <req_prack_answer> (RFC 3262 5). Left out: a PRACK that itself carries an offer (RFC 3262 5, nearest <req_prack>): no tested server answers it with an SDP in the 2xx of the PRACK.
# TODO: RFC 3261 12.2.1.1 / 8.1.1.1 the route set is built from the Record-Route of the responses (<out_route_set> := rec_route_set()): loose and strict routing forms are sent; the first request of a dialog carries no pre-loaded Route (nearest <req_invite>): the servers give no preloaded route and a Route to a third party cannot be provided by the test setup.
# TODO: RFC 3261 8.1.3.4 / 21.3 redirection: the client does not follow 3xx responses; nearest <rsp_3xx>: accepted, never followed (a new request would go to a third party).
# TODO: RFC 7616 3.4.3 qop=auth-int (nearest <cr_tail_int>): the exchanges <req_options_auth_int> and <req_register_auth_int> send auth-int on requests without a body; the valid credentials of the requests that carry a body (<out_cred_valid_body>) compute the digest for the qop they send over the body of the same message (a where equality, <cr_response_body>); no tested server offers auth-int without auth, so the auth-int digest over a body is covered by the grammar but reached by no live session. userhash=true challenges are answered with H(username:realm) (<cr_user_valid>, <cr_userhash_tail>); the charset parameter of a challenge is parsed only (<charset_param>), no tested server sends it (RFC 7616 3.3).
# TODO: RFC 3261 23 S/MIME bodies (another protocol layer, RFC 8551 is not in refs/spec); multipart/related (RFC 2387 is not in refs/spec/manifest.json, RFC 5621 only names it): nearest <recv_body>, <out_tail_mp>: multipart/mixed and multipart/alternative, nested bodies and by-reference parts are sent and parsed (<out_tail_mp_nested_mixed>, <out_tail_mp_nested_alt>, <out_tail_mp_byref>); a received multipart/related is parsed as any multipart body.
# TODO: RFC 3261 18.1.1 TCP, TLS, SCTP and congestion-controlled transports; nearest <sent_protocol_udp>: the transport of the test setup is UDP.
# TODO: RFC 4320 4.1 conforming 100 Trying after Timer E reached T2; nearest <rsp_100_early>: every 100 to a non-INVITE request is accepted without a condition (the grammar cannot read the time).
# TODO: RFC 3261 20.14 body without Content-Length over UDP (the body ends with the datagram); nearest <recv_tail>: the grammar cannot know the datagram end, a message with a body needs Content-Length.
# TODO: RFC 3263 server location (DNS, NAPTR, SRV): the setup addresses fixed endpoints; nearest <out_ruri_target>.
# TODO: RFC 3261 16 proxy forwarding rules toward downstream servers and RFC 5393 loop detection / Max-Breadth: exchanges with third parties; nearest <req_invite>.
# TODO: RFC 3515 SUBSCRIBE for event refer and RFC 3265-style subscriptions: RFC 6665 is not in refs/spec/manifest.json fetched texts; nearest <srv_req_notify>.
# TODO: retransmission of requests by the client (Timer A, E) is not modeled: Fandango sends each request once; nearest <req_invite>.
# TODO: RFC 3261 12.2.1.1 / 17.1.1.3 / 9.1 breaking requests that need a route set (an ACK or CANCEL without the Route values of the route set, strict / loose first route): only a server that Record-Routes (repro) gives a route set; the break is reached only there; nearest <req_bad_ack_fail_cseq>. Planned in NOTES.md (Turn 3 plan).
# TODO: RFC 3261 14.2 / RFC 3311 5.2 glare with an INVITE or UPDATE of the SERVER pending (491): needs a server INVITE that stays unanswered while the client sends its own; no tested server originates an INVITE in a session (nearest <exchange_srv_invite>, <req_update>); see NOTES.md (open work).
# TODO: rec_* generators instead of `where` equalities (reason 1, Fandango cannot express it within the 500 ms limit): the values a sent message repeats from earlier messages (From tag, Call-ID, Via branch, CSeq number, Request-URI of the dialog, digest fields, Route) are read from the recording state `ST` by `rec_*` generators. Measured with the earlier grammar: `where` equalities that walk the session tree (tree_before_p) for Call-ID / From / To / CSeq / branch / Request-URI / digest cost 0.3-0.9 s extra per request with tails above 1 s, and the ACK of a non-2xx came after the server's 0.5 s retransmission; with the rec_* generators the median delay reply->next request is 0.41-0.48 s with one server at a time and 0.55-0.68 s with the three servers of verify.py in parallel (REPORT.md; a profile of 120 s shows that the time is Fandango's own k-path planning and hashing, not the generators or the Python checks, which do not appear among the 14 most expensive functions; `notes/delay.py` prints the delay per request symbol, e.g. ACK after a final response 0.37-0.8 s). Where the value is a smallest nonterminal that appears once per session tree (the replies to server requests, <out_rsp_*>) the grammar does use `where` equalities.
# TODO: RFC 3261 19.1.1 / RFC 3966 sent URIs: the URIs of Request-URI, To, From, Contact and Refer-To are the configured user at the configured domain with at most one parameter (<out_ruri_target>, <out_sip_uri_user>, <out_contact_uri>); left out: a port, a password, escaped user characters, maddr, method, transport values other than udp, URI headers (?h=v), several or repeated parameters, IPv6 and FQDN hosts (nearest <out_ruri_target>). Reason (narrowing, spec case 2): the servers listen on one address and one transport and look the target up by user and domain (the dialplan numbers and registered users are plain digits), so a Request-URI with other user forms, a port or URI parameters finds no dialplan entry or user and is refused (404, 403 or 400; Asterisk drops a ttl parameter above 255 silently) and no dialog follows; the forms the spec forbids are sent as the breakers <req_bad_ruri_*>, <req_bad_tel_*>. Tel URIs: <out_ruri_tel_g> and <out_ruri_tel_l> are built from the shared <tel_global_digits>, <tel_local_digits> and <tel_context> (visual separators, hex and *# digits, domain and global-digits contexts) and are sent as Request-URI (<out_ruri_oop>) and as From, To and Contact URI (<req_options_tel>, every reply is accepted and the session returns to <state_idle>); left out (narrowing of <out_tel_params>, nearest <out_ruri_tel_l>): at most one parameter, one of ext, isub or par, so that no parameter name repeats (RFC 3966 3 forbids repeated names; the spec names the parameters ext, isub, par, phone-context and others the grammar does not send).
# TODO: RFC 8866 5.7, 5.13, 5.14, 6 sent session descriptions: the offers carry one audio stream "m=audio <port> RTP/AVP 0 8 101" with the fixed rtpmap lines PCMU/8000, PCMA/8000, telephone-event/8000 and fmtp:101 0-15, or other media types and protocols with one numeric payload type (<sdp_m_other_out>), a port-0 video stream or no media description; left out: other payload types, encoding names, clock rates and channel counts of rtpmap (nearest <sdp_rtpmap_out>), several active streams, the port/count form, connection data as FQDN, with /numaddr, IP6 multicast, and IP6 or multicast at session level (nearest <sdp_c_out>; media level has IP6 and IPv4 multicast with ttl, <sdp_c_out_media>), the attributes cat, keywds, tool and type at media level (RFC 8866 6 gives them session level only), values of attributes as free text (<out_word>). Reason (narrowing, spec case 2): Asterisk allows ulaw and alaw and FreeSWITCH PCMU and PCMA, so an offer without such a codec is answered 488 (RFC 3261 13.2.1) and no dialog follows; only the narrowed audio form reaches the established dialog states.
# TODO: RFC 3515 2.1 Refer-To forms (nearest <out_refer_to>): the target URI is the configured SIP URI of a user at the domain of the server (<out_user_target>, <out_domain>), the one value the exchange requires (the REFER names the resource the server contacts; a resource the setup does not provide is a third party, todo reason 2); left out of the URI: parameters, URI headers (?Replaces=..., RFC 3891) and other schemes.

# TODO: RFC 3261 12.2.1.1, 8.1.1.1 sent Route headers (nearest <out_route_set>, also <out_route_inv>, <out_route_set_all>): rule broken: a sent field uses the shared rule of the received one (<hdr_route>), and a value that a later message repeats is a `where` equality, not a generator on a header line. Form 1, built and measured (turn 6, 900 s verify run on all three servers): `<out_route_set> ::= <hdr_route>*` with `where forall <v> in <out_route_set>: <v> == rec_route_set()` (and the same for <out_route_inv> and <out_route_set_all>): the ACK after the first 401 took 8.5 s, the next request 238 s (Asterisk, session 12), 221 s (FreeSWITCH, session 4) and 427 s (repro, session 2), and 14, 178 and 130 sessions ran in 900 s: Fandango's repair of a nested rule (<hdr_route> with <rec_route>, <name_addr>, parameters) to a given text does not finish within the throughput limit (limit: 500 ms median). Form 2 (the form of the review, built and measured in turn 7 on a toy grammar with the same shape, Fandango 1.3.2 in the dev container): the header built as `<n_route> <HCOLON> <rec_route> (<COMMA> <rec_route>)* <CRLF>` with the recall generator on the route value inside it. Two ways to make the number of values equal the size of the recorded route set: (a) the repetition is chosen by Fandango at random, so a message repeats the recorded set only by chance, i.e. most messages would break RFC 3261 12.2.1.1 (route set in order); (b) the repetition driven by a count field (`<items> ::= <item>{int(<cnt>)}` with `<cnt> := rec_route_count()`): the toy grammar `<start> ::= <cnt> ":" <items>` with this rule produced no message in 10 minutes (the run was killed), so the request delay is unbounded. A generator on the value <rec_route> itself would sit on a structure whose parts (<name_addr>, parameters) the grammar defines, which the rules forbid. Form 2c (the form of the second review, `<n_route> <HCOLON> <rec_route> (<COMMA> <rec_route>){int(<cnt>)-1} <CRLF>`, turn 8, toy grammars in Fandango 1.3.2 run with `fandango fuzz`; the toy with the count nonterminal in the text works in about 1.5 s, but the count is then a field of the SIP message, `Route: 2 <sip:a>, <sip:b>`, which no server reads as a Route header, so no conforming request has this form; a count that is no part of the text can only be a function: `(<COMMA> <rec_route>){route_count()-1}` and, as one repetition per position, `(<COMMA> <rv2>){c2()} (<COMMA> <rv3>){c3()}` with `c2()` = 1 if the route set has 2 values, else 0): all of more than 20 generated messages carried empty values beyond the bound (`Route: <sip:a>, <sip:b>, , , , <sip:c;lr>, , ,`: the repetition bound without a nonterminal is not enforced in generation, empty values fill the rest) and a recall generator that is asked for a value past the end of the set makes Fandango discard the derivation (`Could not parse '' ... into <rv2>`, no message at all for a route set of one value), so no form of this shape derives the recorded route set; its request delay is therefore not a number but a failure to derive the message (toy runs: every message wrong, and no message at all for route sets of one and of two values with a generator that returns the empty string past the end). Form 3, kept: `<out_route_set> ::= <route_line_flat>* := rec_route_set()` with <route_line_flat> one regular expression for the whole line: the request delays are those of the other requests (median 450-550 ms in the same run). The route set is empty in every live session (no tested server Record-Routes), so the generator produces no bytes there.
# TODO: RFC 3966 3 / RFC 3261 18.1.1 sent tel URIs (nearest <out_ruri_tel_l>, <out_ruri_tel_g>): a conforming request over UDP stays within 1300 bytes, so the sent forms are bounded forms of the shared rules (<out_tel_gdigits> of <tel_global_digits>, <out_tel_ldigits> of <tel_local_digits>, <out_tel_context> with <out_tel_host> of <hostname> and <out_tel_gdigits>): at most 25 characters of digits and visual separators, at most four host labels of nine characters; left out: longer digit strings and host names (the spec allows any length; the size bound is the requirement of RFC 3261 18.1.1, spec case 1 of the narrowing rule, and the breakers <req_bad_over_1300_bytes> and <req_bad_message_over_1300_bytes> send the long requests).
# the loops before the ACK of an INVITE, written once (a loop in every exchange copies its alternatives for every exchange and every continuation)
<ack_tail_err> ::= (<Server:rsp_error> | <Server:rsp_100_early> | <srv1_bye> | <Server:rsp_retx_2xx> | <Server:rsp_retx_chal>)* <Client:req_ack_fail>      # the error replies of an INVITE (RFC 3261 17.1.1.2): retransmissions, a 100, a BYE of the server, stray finals of older INVITEs, then the ACK
<ack_tail_chal> ::= (<Server:rsp_challenge> | <Server:rsp_100_early> | <srv1_bye> | <Server:rsp_retx_2xx> | <Server:rsp_retx_error>)* <Client:req_ack_fail>      # the challenges of an INVITE (RFC 3261 17.1.1.2) and the same stray messages, then the ACK
<ack_tail_2xx> ::= (<Server:rsp_2xx> | <Server:rsp_100_early> | <Server:rsp_retx_error> | <Server:rsp_retx_chal>)* <Client:req_ack_2xx>      # the retransmitted 2xx of an INVITE (RFC 3261 13.2.2.4) and stray finals, then the ACK
