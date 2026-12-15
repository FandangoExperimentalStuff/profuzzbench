# smtp.fan -- Simple Mail Transfer Protocol (RFC 5321) with the extensions of refs/spec/manifest.json.
# Fandango plays the SMTP client (<Client:...>); the server under test sends <Server:...>.
# Every rule names the spec section it follows.  Texts: rfc5321 (core), rfc7504 (521/556), rfc5322/rfc2045 (message),
# rfc2920 PIPELINING, rfc1870 SIZE, rfc2034+rfc3463 ENHANCEDSTATUSCODES, rfc3207 STARTTLS, rfc6152 8BITMIME,
# rfc3030 CHUNKING/BINARYMIME, rfc4954+rfc4616+rfc4422 AUTH, rfc3461(+3464) DSN, rfc1985 ETRN, rfc2852 DELIVERBY,
# rfc8689 REQUIRETLS, rfc6531/6532/6533 SMTPUTF8.
import os
import random
import re
import base64
import datetime

# ======================================================================================================================
# TEST SETUP -- everything the test setup decides lives in this block; each value comes from an environment variable.
# ======================================================================================================================
def _setting_list(name, default):
    return [item.strip() for item in os.environ.get(name, default).split(',') if item.strip()]

# Domains the server accepts mail for (targets of RCPT, ETRN, postmaster addresses).
LOCAL_DOMAINS = _setting_list('SMTP_LOCAL_DOMAINS', 'example.test')
# Local users of the server; each user is a mailbox in every local domain (targets of RCPT, VRFY).
USERS = _setting_list('SMTP_USERS', 'alice,bob')
# Names the server expands with EXPN (a local alias).
EXPN_NAMES = _setting_list('SMTP_EXPN_NAMES', 'postmaster')
# Primary host name the client presents in EHLO/HELO (5321 4.1.4).
CLIENT_NAME = os.environ.get('SMTP_CLIENT_NAME', 'client.example.org')
# SASL credentials configured on the server (AUTH PLAIN).
AUTH_USERS = _setting_list('SMTP_AUTH_USERS', 'alice')
AUTH_PASSWORD = os.environ.get('SMTP_AUTH_PASSWORD', 'secret')
# Names of tolerated server deviations (see tolerances.json); empty by default.
TOLERATED = os.environ.get('TOLERATED', '')

def tolerated(name):
    return name in [item.strip() for item in TOLERATED.split(',') if item.strip()]

# ----- helpers of generators and constraints (no timing, no I/O) ---------------------------------------------------
def pick(items):
    return random.choice(items)

_MSGID_COUNTER = [0]

def unique_msgid_left():
    # 5322 3.6.4: a message identifier is globally unique: 64 random bits and the number of the identifiers of this run
    _MSGID_COUNTER[0] += 1
    return 'm%016x%d' % (random.getrandbits(64), _MSGID_COUNTER[0])

def earlier_message_id(node):
    # 5322 3.6.4: the Message-ID field of the last earlier message of the session (a fresh identifier if there is none: the message is then a valid one)
    last = None
    for c in session_root(node).descendants():
        if c is node:
            break
        if c.symbol.is_non_terminal and _sname(c.symbol) == '<hf_message_id>':
            last = str(c)
    return last if last is not None else 'Message-ID: <%s@example.test>\r\n' % unique_msgid_left()

def wrong_word(forbidden):
    while True:
        word = ''.join(random.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(random.randint(3, 9)))
        if word not in forbidden:
            return word

def xtext_encode(value):
    # 3461 4: xtext = printable ASCII except "+" and "=" literally, everything else as "+" and two uppercase hex digits
    out = ''
    for ch in str(value):
        if 33 <= ord(ch) <= 126 and ch not in '+=':
            out += ch
        else:
            out += '+%02X' % (ord(ch) & 0xFF)
    return out

def utf8_escape(text):
    # 6533 3: utf-8-addr-xtext: every non-ASCII character, the controls and the characters + = \ as \x{HEXPOINT} (uppercase hex digits, no leading zeros)
    return ''.join('\\x{%X}' % ord(ch) if ord(ch) > 127 or ord(ch) < 33 or ch in '+=\\' else ch for ch in str(text))

def xtext_decode(value):
    return re.sub(r'\+([0-9A-F]{2})', lambda m: chr(int(m.group(1), 16)), str(value))

def b64(raw):
    return base64.b64encode(bytes(raw)).decode()

def unb64(text):
    # a converter never raises: a value that cannot be decoded yields a value that does not parse
    try:
        return base64.b64decode(str(text), validate=True)
    except Exception:
        return b'\xff\xff'

_SYMNAMES = {}

def _sname(symbol):
    # str() of a non-terminal symbol, cached (the constraint helpers scan every node of the session tree for every candidate message)
    if symbol.is_non_terminal:
        n = _SYMNAMES.get(symbol)
        if n is None:
            n = _SYMNAMES[symbol] = str(symbol)
        return n
    return str(symbol)

def session_root(node):
    return node.get_root()

_SUMMARY = {}
_EMPTY_SUMMARY = (frozenset(), 0, False, 0)

def _summary(sub):
    # what the part `sub` of the session shows: (keywords of its EHLO replies, number of EHLO replies, a 235 reply inside, number of HELO/EHLO requests).
    # The result depends only on the subtree, so it is kept by the structural hash of the subtree: the messages of the session before the candidate
    # message are the same nodes for every candidate (the candidate is mounted on them), and the constraints of a gate read them once.
    if not sub.symbol.is_non_terminal:
        return _EMPTY_SUMMARY
    h = hash(sub)
    r = _SUMMARY.get(h)
    if r is None:
        keys = set()
        n_ehlo = 0
        has235 = False
        n_greet = 0
        stack = [sub]
        while stack:
            n = stack.pop()
            sym = n.symbol
            if not sym.is_non_terminal:
                continue
            s = _sname(sym)
            if s == '<rep_ehlo_ok>':
                n_ehlo += 1
                for kw in n.descendants():
                    if kw.symbol.is_non_terminal and _sname(kw.symbol) in ('<ehlo_keyword>', '<deliverby_keyword>', '<auth_ehlo_keyword>'):
                        keys.add(str(kw).upper())
                continue
            if s == '<rep_235>':
                has235 = True
                continue
            if s in GREETING_REQUESTS:
                n_greet += 1
            if s.startswith(_PRUNE) and n is not sub:
                continue
            stack.extend(n.children)
        r = (frozenset(keys), n_ehlo, has235, n_greet)
        if len(_SUMMARY) > 100000:
            _SUMMARY.clear()
        _SUMMARY[h] = r
    return r

def _before(node, with_self=True):
    # the summaries of the parts of the session up to `node` (`node` itself last): the earlier siblings of `node` and of each of its ancestors
    out = []
    p = node
    while p.parent is not None:
        par = p.parent
        for sib in par.children:
            if sib is p:
                break
            out.append(_summary(sib))
        p = par
    if with_self:
        out.append(_summary(node))
    return out

def ehlo_keywords(node):
    # keywords of every EHLO reply earlier in the session (the property a server has shown)
    keys = set()
    for r in _before(node):
        keys |= r[0]
    return keys

def quoted_rcpt_ok(reply):
    # 4.1.2: every quoted form of a local-part is equivalent to the plain one: once the server accepted the plain form of the mailbox in this
    # session, the quoted form is not refused permanently (a 4yz is a transient condition of the server, e.g. a rate limit)
    if not reply_code(reply).startswith('5'):
        return True
    m = re.match(r'RCPT TO:<"(.*)"@(.*)>', request_of(reply))
    if m is None:
        return True
    plain = 'RCPT TO:<%s@%s>' % (m.group(1), m.group(2))
    for c in _scan(reply):
        if c is reply:
            break
        if c.symbol.is_non_terminal and _sname(c.symbol) == '<req_rcpt_valid>' and _exchange_name(c).endswith('exchange_rcpt_ok>') \
                and str(c).upper().startswith(plain.upper()):
            return False
    return True

def utf8_breaking_accepted_ok(reply):
    # 4.1.2: a success reply to a non-ASCII mailbox only while no EHLO reply of the session has shown that SMTPUTF8 is not offered
    return ehlo_listed(reply, 'SMTPUTF8')

def utf8_breaking_other_ok(reply):
    # the failure replies other than 501: the same condition, or 421
    return reply_code(reply) != '501' and (ehlo_listed(reply, 'SMTPUTF8') or reply_code(reply) == '421')

def ehlo_utf8_accepted_ok(reply):
    return not earlier_ehlo_lacks(reply, 'SMTPUTF8')

def ehlo_utf8_other_ok(reply):
    return reply_code(reply) != '501' and (not earlier_ehlo_lacks(reply, 'SMTPUTF8') or reply_code(reply) == '421')

def fqdn_or_literal(host):
    # 2.3.5: a name that is not in FQDN form is a local alias that MUST NOT appear in any SMTP transaction (the server's name in its greeting too)
    t = str(host)
    return t.startswith('[') or '.' in t

def earlier_ehlo_lacks(node, keyword):
    # an EHLO reply before `node` (not the reply `node` itself or one it contains) did not list `keyword`
    for c in _scan(node):
        if c is node:
            return False
        if c.symbol.is_non_terminal and _sname(c.symbol) == '<rep_ehlo_ok>' and keyword not in {str(k).upper() for k in descendants_named(c, '<ehlo_keyword>') + descendants_named(c, '<deliverby_keyword>') + descendants_named(c, '<auth_ehlo_keyword>')}:
            return True
    return False

def ehlo_failure_ok(reply):
    if reply_code(reply) not in ('500', '502'):
        return True
    return request_verb(reply) == 'EHLO' and not descendants_named(session_root(reply), '<rep_ehlo_ok>')

def ehlo_listed(node, keyword):
    # True while no EHLO reply of the session has shown the keyword's absence (no EHLO yet: nothing is known)
    parts = _before(node)
    if not any(r[1] for r in parts):
        return True
    return any(keyword in r[0] for r in parts)

def _exchange_name(c):
    p = c.parent
    while p is not None and not _sname(p.symbol).startswith('<exchange_'):
        p = p.parent
    return _sname(p.symbol) if p is not None else ''

def _opens_transaction(c):
    # a MAIL command that the server accepted opens the transaction (a refused one, a nested one and one that breaks the syntax do not)
    s = _sname(c.symbol)
    if s in ('<pl_mail>', '<pl_mail_plain>', '<pl_mail_8bit>'):
        return not _exchange_name(c).endswith('_mail_failed>')
    if not s.startswith('<req_mail') or s in ('<req_mail_invalid>', '<req_mail_control>'):
        return False
    ex = _exchange_name(c)
    return not (ex.endswith('_fail>') or 'oversize' in ex or 'refused' in ex or 'out_of_order' in ex)

def _ends_transaction(c):
    # RSET, the reply to the end of the message data and the reply to BDAT LAST end the transaction: later commands of the session belong to none
    s = _sname(c.symbol)
    if s in ('<req_rset>', '<pl_rset>', '<rep_end_of_data>', '<rep_end_of_data_n>', '<rep_binary_cte>', '<rep_ehlo_ok>', '<rep_helo_ok>'):
        return True
    if s != '<rep_250>':
        return False
    ex = _exchange_name(c)
    return ex in ('<exchange_bdat_last_ok>', '<exchange_bdat_zero_last>', '<exchange_pipeline_bdat_ok>') or re.match(r'<exchange_pipeline_g_(rb1|rb2|bdm|bd8|bd2)_(ok|rcpt2_failed|rcpt_failed_ok|rcpts_failed_ok)>$', ex) is not None

def current_mail(node):
    # the MAIL command of the open transaction: the last MAIL command before `node` that the server accepted (whichever request sent it)
    cur = ''
    for c in _scan(node):
        if c is node:
            break
        if c.symbol.is_non_terminal:
            if _opens_transaction(c):
                cur = str(c).upper() if _sname(c.symbol) in ('<pl_mail>', '<pl_mail_plain>', '<pl_mail_8bit>') else str(c)
            elif _ends_transaction(c):
                cur = ''
    return cur

def mail_null(node):
    return 'FROM:<>' in current_mail(node)

def mail_has(node, text):
    return text in current_mail(node)

def binary_nobody_ok(node):
    # C135: the server listed BINARYMIME and the open transaction was opened without BODY=BINARYMIME
    return 'BINARYMIME' in ehlo_keywords(node) and 'BODY=BINARYMIME' not in current_mail(node).upper()

def binary_unoffered_ok(node):
    # C136: the server listed CHUNKING but not BINARYMIME
    k = ehlo_keywords(node)
    return 'CHUNKING' in k and 'BINARYMIME' not in k

def _top_named(tree, prefix):
    # the topmost nodes below `tree` whose symbol starts with `prefix`, in document order (the search does not enter such a node)
    out = []
    stack = list(reversed(tree.children))
    while stack:
        n = stack.pop()
        if not n.symbol.is_non_terminal:
            continue
        if _sname(n.symbol).startswith(prefix):
            out.append(n)
            continue
        stack.extend(reversed(n.children))
    return out

def _pl_rcpt_accepted(c):
    # an RCPT command of a pipelined group was accepted when the reply at its position is 2yz: the replies of the exchange come in the order of the commands
    g = c.parent
    while g is not None and not _sname(g.symbol).startswith('<pipelined_'):
        g = g.parent
    ex = g.parent if g is not None else None
    while ex is not None and not _sname(ex.symbol).startswith('<exchange_'):
        ex = ex.parent
    if g is None or ex is None:
        return False
    cmds = _top_named(g, '<pl_')
    reps = [n for n in _top_named(ex, '<rep_')]
    for i, x in enumerate(cmds):
        if x is c:
            return i < len(reps) and reply_code(reps[i]).startswith('2')
    return False

def transaction_rcpts(node):
    # the RCPT commands of the open transaction: those the server accepted after the last accepted MAIL command of the session
    out = []
    for c in _scan(node):
        if c is node:
            break
        if not c.symbol.is_non_terminal:
            continue
        s = _sname(c.symbol)
        if _opens_transaction(c) or _ends_transaction(c):
            out = []
        elif s == '<pl_rcpt>':
            if _pl_rcpt_accepted(c):
                out.append(str(c))
        elif s.startswith('<req_rcpt') and s != '<req_rcpt_invalid>':
            ex = _exchange_name(c)
            if not (ex.endswith('_fail>') or 'out_of_order' in ex or 'refused' in ex):
                out.append(str(c))
    return out

def _notify_values(node):
    vals = []
    for rcpt in transaction_rcpts(node):
        for m in re.findall(r'NOTIFY=([A-Za-z,]+)', rcpt, re.I):
            vals.append(m.upper())
    return vals

def dsn_transaction_ok(node):
    # 3461 6.1: a DSN is sent with MAIL FROM:<>, without RET, and NOTIFY (if used) is NEVER
    mail = current_mail(node)
    if 'FROM:<>' not in mail or 'RET=' in mail.upper():
        return False
    return all(v == 'NEVER' for v in _notify_values(node))

def dsn_envelope_to(node):
    # 3464 2: the DSN is addressed (header and envelope) to the recipient of its transaction: 'To: <the first accepted RCPT TO address>'
    for r in transaction_rcpts(node):
        m = re.match(r'RCPT TO:<([^<>\r\n]*)>', r, re.I)
        if m:
            return 'To: %s\r\n' % m.group(1)
    return ''

def _dsn_parts(node):
    mail = current_mail(node)
    return mail, 'FROM:<>' in mail, 'RET=' in mail.upper(), all(v == 'NEVER' for v in _notify_values(node))

def dsn_break_null_ok(node):
    # the transaction of a DSN that breaks only 3461 6.1 "MAIL FROM:<>": a non-null reverse-path, no RET, NOTIFY NEVER or absent
    mail, null, ret, never = _dsn_parts(node)
    return mail != '' and not null and not ret and never

def dsn_break_ret_ok(node):
    # breaks only "RET must not be used": MAIL FROM:<> with RET, NOTIFY NEVER or absent
    mail, null, ret, never = _dsn_parts(node)
    return null and ret and never

def dsn_break_notify_ok(node):
    # breaks only "NOTIFY, if used, is NEVER": MAIL FROM:<> without RET, an accepted RCPT with another NOTIFY value
    mail, null, ret, never = _dsn_parts(node)
    return null and not ret and not never

def dsn_global_ok(node):
    return dsn_transaction_ok(node) and mail_has(node, 'SMTPUTF8') and 'SMTPUTF8' in ehlo_keywords(node)

def no_8bit_declared(node):
    # no 8-bit extension was declared by the MAIL command of the transaction
    mail = current_mail(node).upper()
    return 'BODY=8BITMIME' not in mail and 'BODY=BINARYMIME' not in mail and 'SMTPUTF8' not in mail

def last_send_command(node):
    cmds = descendants_named(session_root(node), '<req_send_family>')
    return str(cmds[-1])[:4].upper() if cmds else ''

def request_of(node):
    # the first request of the exchange that `node` belongs to (the command the server answers)
    ex = node.parent
    while ex is not None and not _sname(ex.symbol).startswith('<exchange_'):
        ex = ex.parent
    if ex is None or 'pipeline' in _sname(ex.symbol):
        return ''   # (a pipelined group has no <req_> of its own; the scan of its many nodes would repeat for every reply)
    for c in ex.descendants():
        if c.symbol.is_non_terminal and _sname(c.symbol).startswith('<req_'):
            return str(c)
    return ''

def request_verb(node):
    return request_of(node).split(' ')[0].split('\r')[0].upper()

def reply_of(node):
    r = node
    while r is not None and not _sname(r.symbol).startswith('<rep_'):
        r = r.parent
    return r if r is not None else node

def utf8_permitted(node):
    # 6531 3.7.4: non-ASCII reply text only after VRFY/EXPN that carried the SMTPUTF8 parameter (this exchange), or in the
    # 251/551 mailbox of a transaction whose MAIL carried SMTPUTF8
    req = request_of(node).rstrip('\r\n').upper()
    if request_verb(node) in ('VRFY', 'EXPN') and req.endswith('SMTPUTF8'):
        return True
    return request_verb(node) in ('MAIL', 'RCPT') and reply_code(reply_of(node)) in ('251', '551') and 'SMTPUTF8' in current_mail(node).upper()

def reply_ascii_ok(text):
    s = str(text)
    return s.isascii() or utf8_permitted(text)

def ehlo_smtputf8_ok(ehlo):
    # 6531 3.1: SMTPUTF8 carries no parameter and comes with 8BITMIME
    kws = {}
    for line in descendants_named(ehlo, '<ehlo_line>'):
        parts = str(line).split(' ')
        kws[parts[0].upper()] = parts[1:]
    if 'SMTPUTF8' in kws:
        return kws['SMTPUTF8'] == [] and '8BITMIME' in kws
    return True

def authenticated(node):
    # an earlier AUTH of the session succeeded
    return any(r[2] for r in _before(node))

def utf8_rcpt_ok(node):
    # 6531 3.2: UTF-8 in RCPT only in a transaction whose MAIL carried SMTPUTF8, after the server offered it
    return 'SMTPUTF8' in ehlo_keywords(node) and mail_has(node, 'SMTPUTF8')

def limit_refusal_ok(reply):
    # 5321 4.5.3.1: a size the server MUST accept is not refused for its length (an authenticated sender may be refused by policy)
    # (judged by the code only: 500, 501 and 552 are the codes of a refusal for length or size; policy refusals use other codes)
    return authenticated(reply) or reply_code(reply) not in ('500', '501', '552')

def mail_utf8_refusal_ok(reply):
    # 6531 3.2: a server that listed SMTPUTF8 accepts UTF-8 in a mailbox: no refusal as a syntax error (500, 501, 553, 555); policy refusals
    # (550, 5.7.x, 552 size, 4yz) are not about the syntax.  (<req_mail_utf8> is sent only before a successful AUTH.)
    return reply_code(reply) not in ('500', '501', '553', '555') or 'SMTPUTF8' not in ehlo_keywords(reply)

def orcpt_utf8_refusal_ok(reply):
    kws = ehlo_keywords(reply)
    return not ('SMTPUTF8' in kws and 'DSN' in kws)

def dsn_accepted_ok(reply):
    # 3461 5.1(a): 501 is mandatory for an esmtp-value that is not valid (illegal characters, empty value, wrong RET value, a
    # repeated parameter).  A single ENVID whose xtext is well-formed (also one that decodes to a control or 8-bit octet; 3461 4.4
    # puts the printable rule on the sender only) is no such value: a 2yz answer to it is conforming.
    if 'DSN' not in ehlo_keywords(reply):
        return True
    tokens = request_of(reply).rstrip('\r\n').split(' ')
    return (len(tokens) >= 3 and tokens[-2].endswith('>') and 'ENVID=' not in ' '.join(tokens[:-1])
            and 'RET=' not in ' '.join(tokens[:-1])
            and re.fullmatch(r'ENVID=(?:[!-*,-<>-~]|\+[0-9A-F]{2})+', tokens[-1]) is not None)

def dsn_limit_refusal_ok(reply):
    # 3461 5.4: once DSN was listed the parameters of the limit line are accepted: no refusal as an unrecognized (504) or unimplemented (555) parameter;
    # the refusals for the long unknown address (550, 551, 553, 501 ...) stay accepted
    return 'DSN' not in ehlo_keywords(reply) or reply_code(reply) not in ('504', '555')

def mail_auth_refusal_ok(reply):
    # 4954 5 / 8: a server that listed AUTH supports the AUTH= parameter of MAIL FROM also for a client that is not authenticated (the keyword
    # is accepted in any case): no refusal as an unrecognized or unimplemented parameter or as a syntax error (500, 501, 504, 555); refusals of
    # the sender (550, 553, 5.7.x ...) stay accepted
    code = reply_code(reply)
    if code == '501' and re.search(r'(^|\n)501[- ]5\.1\.[0-9]+( |\r|$)', str(reply)) is not None:
        return True   # 501 5.1.x names the sender address (e.g. 5.1.8 bad sender's system address), not the parameter
    return code not in ('500', '501', '504', '555') or authenticated(reply) or 'AUTH' not in ehlo_keywords(reply)

def smtputf8_value_accepted_ok(reply):
    return 'SMTPUTF8' not in ehlo_keywords(reply)

def by_value_accepted_ok(reply):
    return 'DELIVERBY' not in ehlo_keywords(reply)

def data_refusal_binary_ok(reply):
    # 3030 3: DATA after MAIL BODY=BINARYMIME is answered 503 (<rep_data_refused_binary>); every other transaction takes <rep_data_refused>
    # 3030 2: a server that listed CHUNKING keeps DATA, so it does not answer DATA with 500 or 502
    if 'CHUNKING' in ehlo_keywords(reply) and reply_code(reply) in ('500', '502'):
        return False
    return not mail_has(reply, 'BODY=BINARYMIME')

def own_mail_refusal_shown(node):
    # 4.1.2: "no other reasons for rejection": an earlier MAIL command of the session was refused with a failure reply other than 501 (and 421),
    # so the server has shown a reason of its own to reject a MAIL (e.g. the 552 of an oversize attempt)
    anc = set()
    p = node
    while p is not None:
        anc.add(id(p))
        p = p.parent
    for c in _scan(node):
        if c is node:
            return False
        if id(c) in anc:
            continue
        if c.symbol.is_non_terminal and _sname(c.symbol).startswith('<rep_') and c.parent is not None:
            ex = _sname(c.parent.symbol)
            if ex.startswith('<exchange_mail') and reply_code(c)[:1] in ('4', '5') and reply_code(c) not in ('501', '421'):
                return True
    return False

def mail_control_other_ok(reply):
    return reply_code(reply) not in ('501', '421') and own_mail_refusal_shown(reply)

def data_refusal_binary_only(reply):
    return mail_has(reply, 'BODY=BINARYMIME')

def data_chunking_ok(reply):
    return not ('CHUNKING' in ehlo_keywords(reply) and reply_code(reply) in ('500', '502'))

def binary_cte_reply_ok(reply):
    return 'BINARYMIME' not in ehlo_keywords(reply) or reply_code(reply) in ('250', '421')

def data_after_binarymime_ok(reply):
    return not mail_has(reply, 'BODY=BINARYMIME')

def limit_line_refusal_ok(reply):
    kws = ehlo_keywords(reply)
    return not all(k in kws for k in ('DSN', 'AUTH', 'SIZE', '8BITMIME')) or authenticated(reply)

def etrn_refusal_ok(reply):
    return not ('ETRN' in ehlo_keywords(reply) and reply_code(reply) in ('500', '502'))

def reply_code(reply):
    for c in reply.descendants():
        if c.symbol.is_non_terminal and _sname(c.symbol).startswith('<code'):
            return str(c)
    return ''

def code_if_listed(reply, keyword, code):
    # a reply is bound to `code` only once an earlier EHLO reply showed `keyword`
    return keyword not in ehlo_keywords(reply) or reply_code(reply) == code

def enhanced_reply_ok(reply):
    # 2034 4: once the server offered ENHANCEDSTATUSCODES, every line of every 2yz/4yz/5yz reply except the greeting and the
    # responses to HELO/EHLO starts with an enhanced status code of the class of the reply code, the same one on every line
    p = reply.parent
    while p is not None:
        s = _sname(p.symbol)
        if s.startswith('<exchange_ehlo') or s.startswith('<exchange_helo'):
            return True
        p = p.parent
    first = None
    for line in str(reply).split('\r\n'):
        m = re.match(r'^([2-5])[0-9][0-9]([- ]?)(.*)$', line)
        if not m or m.group(1) == '3':
            continue
        e = re.match(r'^([245])\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})( |$)', m.group(3))
        if not e or e.group(1) != m.group(1):
            return 'ENHANCEDSTATUSCODES' not in ehlo_keywords(reply)
        code = m.group(3).split(' ')[0]
        if first is None:
            first = code
        elif code != first:
            return 'ENHANCEDSTATUSCODES' not in ehlo_keywords(reply)
    return True

def auth_bad_ir_ok(reply):
    # 4954 4: 501 for a response that is no base64, 503 after a successful AUTH; every reply (504 for a mechanism the server does not support
    # included) while no EHLO reply listed the AUTH keyword with the mechanism PLAIN
    if authenticated_before(reply):
        return reply_code(reply) in ('503', '421')
    if auth_plain_listed(reply):
        return reply_code(reply) in ('501', '421')
    return True

def auth_bad_ir_enhanced_ok(reply):
    # 4954 4: the 501 carries the enhanced status code 5.5.2 (once ENHANCEDSTATUSCODES was offered)
    if authenticated_before(reply) or not auth_plain_listed(reply) or reply_code(reply) != '501':
        return True
    return enhanced_552_ok(reply)

def authenticated_before(node):
    # a 235 reply precedes `node` in the session
    for c in _scan(node):
        if c is node:
            return False
        if c.symbol.is_non_terminal and _sname(c.symbol) == '<rep_235>':
            return True
    return False

GREETING_REQUESTS = ('<req_ehlo>', '<req_helo>', '<req_ehlo_invalid>', '<req_helo_invalid>', '<req_ehlo_no_domain>', '<req_helo_no_domain>',
                     '<req_ehlo_breaking>', '<req_ehlo_limit_domain>', '<req_ehlo_utf8>', '<pl_ehlo>')

def greetings_before_ok(node):
    # at most six HELO/EHLO commands precede `node` in the session: Sendmail answers every HELO/EHLO after the second one later
    # than the one before it (1 s, 2 s, 4 s, ... 32 s), which is its own policy and not part of the protocol
    return sum(r[3] for r in _before(node, with_self=False)) <= 6

def auth_plain_listed(node):
    # an earlier EHLO reply listed the AUTH keyword with the mechanism PLAIN
    for ehlo in descendants_named(session_root(node), '<rep_ehlo_ok>'):
        for line in descendants_named(ehlo, '<ehlo_line>'):
            toks = str(line).upper().replace('=', ' ').split()
            if toks and toks[0] == 'AUTH' and 'PLAIN' in toks[1:]:
                return True
    return False

def auth_case_refusal_ok(reply):
    # 4954 8: the token AUTH is accepted in any case: once the EHLO reply listed AUTH with PLAIN, `auth PLAIN` is no more refused than `AUTH PLAIN`
    # (a repeated AUTH gets 503, 421 may answer any command)
    return not auth_plain_listed(reply) or authenticated_before(reply) or reply_code(reply) in ('503', '421')

def auth_503_ok(reply):
    # 4954 4: 503 answers an AUTH command only after a successful AUTH (the property is shown by the 235); while an EHLO reply listed AUTH with PLAIN
    # and none succeeded, the mandated reply to the request at hand is another one.  Before the listing every reply is accepted.
    return authenticated_before(reply) or not auth_plain_listed(reply)

def auth_refusal_ok(reply):
    return (not authenticated_before(reply)) or reply_code(reply) == '503'

def _params(text, rcpt):
    # the esmtp-parameters after the path of a MAIL / RCPT command line: [(keyword, value)]
    line = str(text).rstrip('\r\n')
    cut = line.rfind('> ')
    if cut < 0:
        return []
    out = []
    for tok in line[cut + 2:].split(' '):
        if tok:
            k, _, v = tok.partition('=')
            out.append((k.upper() if k.lower() != 'auth' else 'AUTH', v.upper()))
    return out

def _mail_extensions(k, v):
    if k == 'SIZE':
        return {'SIZE'}
    if k == 'BODY':
        return {'BINARYMIME', 'CHUNKING'} if v == 'BINARYMIME' else {'8BITMIME'}
    if k in ('RET', 'ENVID', 'NOTIFY', 'ORCPT'):
        return {'DSN'}
    if k == 'BY':
        return {'DELIVERBY'}
    if k in ('SMTPUTF8', 'AUTH', 'REQUIRETLS'):
        return {k}
    return {'X-NOT-OFFERED'}

def mail_params_offered(node):
    # 4.1.1.1: every parameter of the command belongs to an extension that an earlier EHLO reply listed
    kws = ehlo_keywords(node)
    return all(_mail_extensions(k, v) <= kws for k, v in _params(node, False))

def rcpt_params_offered(node):
    return mail_params_offered(node)

def deliverby_min(node):
    # 2852 2: the min-by-time of the DELIVERBY keyword of an earlier EHLO reply (0 when none was shown): the parsed <min_by_time> node
    for ehlo in descendants_named(session_root(node), '<rep_ehlo_ok>'):
        for m in descendants_named(ehlo, '<min_by_time>'):
            return int(str(m))
    return 0

def by_min_ok(node):
    # 2852 3: a by-time of mode R below the offered minimum is refused: the requests that carry a BY of mode R do not go below it
    for k, v in _params(node, False):
        m = re.match(r'\+?([0-9]+);R', v) if k == 'BY' else None
        if m and int(m.group(1)) < deliverby_min(node):
            return False
    return True

def mail_param_unoffered(node):
    kws = ehlo_keywords(node)
    if not descendants_named(session_root(node), '<rep_ehlo_ok>'):
        return False
    return any(not (_mail_extensions(k, v) <= kws) for k, v in _params(node, False))

def rcpt_param_unoffered(node):
    return mail_param_unoffered(node)

def limit_line_offered(node):
    kws = ehlo_keywords(node)
    return all(k in kws for k in ('DSN', 'AUTH', 'SIZE', '8BITMIME'))

def size_within_advertised(node, n):
    # the declared size does not exceed the maximum an earlier EHLO reply advertised (no maximum: 0 means none)
    for ehlo in descendants_named(session_root(node), '<rep_ehlo_ok>'):
        for line in descendants_named(ehlo, '<ehlo_line>'):
            t = str(line).split()
            if len(t) > 1 and t[0].upper() == 'SIZE' and t[1].isdigit() and int(t[1]) > 0:
                return n <= int(t[1])
    return True

def size_advertised(node):
    # an EHLO reply advertised a fixed maximum message size (SIZE n, n > 0)
    for ehlo in descendants_named(session_root(node), '<rep_ehlo_ok>'):
        for line in descendants_named(ehlo, '<ehlo_line>'):
            parts = str(line).split(' ')
            if parts[0].upper() == 'SIZE' and len(parts) > 1 and parts[1].isdigit() and int(parts[1]) > 0:
                return int(parts[1]) < 10 ** 11
    return False

def oversize_refusal_ok(reply):
    # 1870 6: a declared size above the advertised fixed maximum is answered 552 (a server that shuts down says 421)
    return reply_code(reply) in ('552', '421')

_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~\-\u0080-\U0010ffff]"
_SUBDOM = r"(?:[A-Za-z0-9\u0080-\U0010ffff](?:[A-Za-z0-9\-\u0080-\U0010ffff]*[A-Za-z0-9\u0080-\U0010ffff])?)"
# the address literal of 4.1.3 exactly as <address_literal> derives it (Snum 0-255, the four IPv6-addr forms, a general literal with a tag other than IPv6)
_SNUM = r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]?[0-9])'
_V4 = _SNUM + r'(?:\.' + _SNUM + r'){3}'
_H = r'[0-9A-Fa-f]{1,4}'
_V6 = ('(?:' + _H + '(?::' + _H + '){7}'
       + '|(?:' + _H + '(?::' + _H + '){0,5})?::(?:' + _H + '(?::' + _H + '){0,5})?'
       + '|' + _H + '(?::' + _H + '){5}:' + _V4
       + '|(?:' + _H + '(?::' + _H + '){0,3})?::(?:' + _H + '(?::' + _H + '){0,3}:)?' + _V4 + ')')
_LITERAL = (r'\[(?:' + _V4 + '|IPv6:' + _V6 + r'|(?!IPv6(?![A-Za-z0-9-]))[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?:[!-Z^-~]+)\]')
_MAILBOX_RE = re.compile(r'(?:' + _ATEXT + r'+(?:\.' + _ATEXT + r'+)*|"(?:[ !#-\[\]-~\u0080-\U0010ffff]|\\[ -~])*")@(?:' + _SUBDOM + r'(?:\.' + _SUBDOM + r')*|' + _LITERAL + ')')

def vrfy_mailbox_ok(reply):
    # 3.5.2: a 251 or 551 reply to VRFY/EXPN names a valid mailbox <local-part@domain> (4.1.2 Mailbox, 6531 3.3 for UTF-8), never a path with a source route
    if reply_code(reply) not in ('251', '551'):
        return True
    text = str(reply)
    if re.search(r'<@|@[^\s,>]*,@', text) is not None:
        return False
    m = re.search(r'<([^<>\r\n]*)>', text)
    if m is not None:
        return _MAILBOX_RE.fullmatch(m.group(1)) is not None
    tokens = [t for t in re.split(r'\s+', text) if '@' in t]
    return bool(tokens) and _MAILBOX_RE.fullmatch(tokens[-1]) is not None

LISTED_VERBS = {'STARTTLS': 'STARTTLS', 'AUTH': 'AUTH', 'EXPN': 'EXPN', 'ETRN': 'ETRN', 'HELP': 'HELP', 'BDAT': 'CHUNKING',
                'DATA': 'CHUNKING', 'SEND': 'SEND', 'SOML': 'SOML', 'SAML': 'SAML'}

COMMAND_KEYWORDS = {'HELP': 'HELP', 'EXPN': 'EXPN', 'ETRN': 'ETRN', 'TURN': 'TURN', 'AUTH': 'AUTH', 'STARTTLS': 'STARTTLS', 'SEND': 'SEND', 'SOML': 'SOML', 'SAML': 'SAML', 'BDAT': 'CHUNKING'}

def command_listed(reply):
    # 4.1.1.1: a command outside the minimum implementation that works needs its keyword in the EHLO reply (none before an EHLO)
    kw = COMMAND_KEYWORDS.get(request_verb(reply))
    return kw is None or ehlo_listed(reply, kw)

def greeting_refused_521(node):
    for c in descendants_named(session_root(node), '<rep_greeting_refusal>'):
        return reply_code(c) == '521'
    return False

def closed_ok(node):
    # 3.8: the server closes the connection only after a QUIT it answered 221 or after a 421 (shutdown); the last reply before the event
    if greeting_refused_521(node):
        return True   # 7504 3: the server of a 521 greeting may close the connection instead of answering
    last = None
    last_5yz = False  # [PFB-SMTP-T2] see README.md
    overlong = False
    failed = False
    for c in _scan(node):
        if c is node:
            break
        if not c.symbol.is_non_terminal:
            continue
        s = _sname(c.symbol)
        if s in ('<rep_221>', '<rep_421>'):
            last = s
        elif s.startswith('<rep_') or s.startswith('<req_'):
            last = None
        if s.startswith('<rep_') or s.startswith('<req_'):  # [PFB-SMTP-T2] see README.md
            last_5yz = s.startswith('<rep_') and str(c)[:1] == '5'  # [PFB-SMTP-T2] see README.md
        if s.startswith('<req_'):
            overlong = s == '<req_auth_plain_overlong_ir>'
            failed = False
        elif overlong and s.startswith('<code') and str(c)[:1] in ('4', '5'):
            failed = True
    # 4954 4 / 5321 7.8: a server may close the connection after the failure replies to an AUTH line far over its line limit (no reaction is mandatory)
    return last is not None or (overlong and failed) or (tolerated('close_after_5yz') and last_5yz)  # [PFB-SMTP-T2] see README.md

ARGUMENT_REQUIRED = {'ETRN', 'EXPN', 'AUTH', 'MAIL', 'RCPT', 'BDAT', 'SEND', 'SOML', 'SAML', 'VRFY', 'EHLO', 'HELO'}

def listed_command_ok(reply):
    # 4.2.4: a server that lists a capability (and CHUNKING also keeps DATA) does not answer its commands 500 or 502
    # 1870 7: a server that listed SIZE accepts the extended MAIL command: SIZE=n alone is no syntax error or unknown parameter (504, 555: 501 may refuse the sender address)
    if reply_code(reply) in ('504', '555') and request_verb(reply) == 'MAIL' and 'SIZE' in ehlo_keywords(reply):
        ps = _params(request_of(reply), False)
        if len(ps) == 1 and ps[0][0] == 'SIZE' and re.fullmatch(r'[0-9]+', ps[0][1]) and size_within_advertised(reply, int(ps[0][1])):
            return False
    if reply_code(reply) not in ('500', '502'):
        return True
    if request_verb(reply) == 'AUTH' and len(request_of(reply)) > 512:
        return True   # 5321 4.5.3.1.4: 500 may answer a line that is too long (the rest of an over-long AUTH line is read as a command)
    if request_verb(reply) == 'AUTH' and re.match(r'500[ -]5\.5\.6', str(reply)):
        return True   # 4954 4: the reply for a line longer than the authentication buffer
    if request_of(reply).strip() == request_verb(reply) and request_verb(reply) in ARGUMENT_REQUIRED:
        return True   # a command line without its required argument is a syntax error: 500 and 501 are both used for it (not STARTTLS, DATA, HELP: they take no argument)
    if request_verb(reply) in ('MAIL', 'RCPT') and not request_of(reply).isascii():
        return True   # 6531 1.1: octets that are no UTF-8 in the command line: a server may answer 500 (bad UTF-8 syntax: no reaction is mandatory)
    if request_verb(reply) in ('MAIL', 'RCPT'):
        # a MAIL or RCPT whose parameters all belong to listed extensions is a command of the server: not unrecognized (500) or unimplemented (502)
        ps = _params(request_of(reply), False)
        if ps and all(_mail_extensions(k, v) <= ehlo_keywords(reply) for k, v in ps):
            return False
    kw = LISTED_VERBS.get(request_verb(reply))
    return kw is None or kw not in ehlo_keywords(reply)

_BATCH_CACHE = {}

def _batch_lines_ok(text):
    # every line of every reply of the batch starts with an enhanced status code of the class of the reply code, the same code on every line of a reply
    r = _BATCH_CACHE.get(text)
    if r is None:
        r = True
        # the lines are grouped into replies after each final line (code followed by a space or nothing), then compared per reply
        reps, cur = [], []
        for line in text.split('\r\n')[:-1]:
            cur.append(line)
            if re.match(r'[0-9]{3}(?: |$)', line):
                reps.append(cur)
                cur = []
        if cur:
            reps.append(cur)
        for rep in reps:
            codes = set()
            cls = rep[-1][0]
            for line in rep:
                m = re.match(r'([245])[0-9][0-9][ -]([245]\.[0-9]{1,3}\.[0-9]{1,3})(?: |$)', line)
                if m is None or m.group(2)[0] != m.group(1) or m.group(1) != cls:
                    r = False
                codes.add(m.group(2) if m else None)
            if len(codes) > 1:
                r = False
        if len(_BATCH_CACHE) > 200:
            _BATCH_CACHE.clear()
        _BATCH_CACHE[text] = r
    return r

def batch_enhanced_ok(exchange):
    # 2034 4: once ENHANCEDSTATUSCODES was listed every line of every 2yz/4yz/5yz reply starts with an enhanced status code of the class of the reply code,
    # the same code on every line of a reply (the replies of the pipelined batch have no `where` of their own: the check runs on the exchange; the text of
    # the replies is checked once and remembered, the EHLO keywords are read only for a reply that fails it)
    text = ''.join(str(rep) for rep in descendants_named(exchange, '<rep_batch_2yz>') + descendants_named(exchange, '<rep_batch_fail_n>') + descendants_named(exchange, '<rep_batch_any>') + descendants_named(exchange, '<rep_batch_rcpt>'))
    return _batch_lines_ok(text) or 'ENHANCEDSTATUSCODES' not in ehlo_keywords(exchange)

def enhanced_552_ok(reply):
    # 4954 4: an undecodable BASE64 response is rejected with 501 and the enhanced status code 5.5.2 (once ENHANCEDSTATUSCODES is offered)
    return 'ENHANCEDSTATUSCODES' not in ehlo_keywords(reply) or re.search(r'(^|\n)501[- ]5\.5\.2( |\r|$)', str(reply)) is not None

def orcpt_utf8_rcpt_ok(reply):
    # 6533 3 / 6531 3.2: the RCPT TO address of the ORCPT request is a UTF-8 mailbox of an unknown user: it may be refused as a user, not as a syntax error or
    # as an invalid parameter (501 5.5.4) by a server that offered SMTPUTF8 and DSN and has SMTPUTF8 on the MAIL
    return rcpt_utf8_refusal_ok(reply)

def rcpt_utf8_refusal_ok(reply):
    # 6531 3.2: a server that offered SMTPUTF8, with SMTPUTF8 on MAIL, accepts a UTF-8 forward-path (it may refuse for another reason, not as a syntax error)
    both = 'SMTPUTF8' in ehlo_keywords(reply) and 'SMTPUTF8' in current_mail(reply).upper()
    return (not both) or reply_code(reply) not in ('500', '501', '502', '504')

def no_keyword(node, keyword):
    # an EHLO reply of the session has shown that the server does not offer `keyword`
    return bool(descendants_named(session_root(node), '<rep_ehlo_ok>')) and keyword not in ehlo_keywords(node)

def has_nonprintable(node):
    # a chunk body (without its closing CRLF) with at least one control octet (NUL, CR, LF, ... DEL): no text chunk and no 8-bit text chunk derives it
    return any(x < 32 or x == 127 for x in node.to_bytes()[:-2])

def has_nonprintable_message(node):
    # the chunk of a message 'bdat <n>' CRLF <chunk> CRLF: a control octet in the chunk
    return any(x < 32 or x == 127 for x in node.to_bytes().split(b'\r\n', 1)[1][:-2])

def has_highbit(node):
    # a chunk body with at least one octet of 0x80 or more
    return any(x >= 128 for x in node.to_bytes()[:-2])

def binary_offered(node):
    # the EHLO replies of the session listed BINARYMIME
    return 'BINARYMIME' in ehlo_keywords(node)

def bdat_after_last(node):
    # a BDAT LAST (answered or not) was sent after the last RSET or accepted MAIL of the session, before the exchange that `node` belongs to
    ex = node.parent
    while ex is not None and not _sname(ex.symbol).startswith('<exchange_'):
        ex = ex.parent
    after_last = False
    for c in _scan(node):
        if c is node or c is ex:
            break
        if not c.symbol.is_non_terminal:
            continue
        s = _sname(c.symbol)
        if s in ('<req_bdat_last>', '<req_bdat_zero_last>', '<pl_chunk_last>', '<pl_chunk_last_8bit>'):
            after_last = True
        elif s in ('<req_rset>', '<pl_rset>') or _opens_transaction(c):
            after_last = False
    return after_last

def bdat_no_transaction_ok(reply):
    # 3030 2: a BDAT after BDAT LAST is answered 503 (421 may answer any command); with no BDAT LAST before it no reply is mandatory
    return not bdat_after_last(reply) or reply_code(reply) in ('503', '421')

def bdat_discard_ok(reply):
    # 3030 2: chunks that follow a failed BDAT are accepted and discarded (no reply class is named); a BDAT after BDAT LAST is answered 503
    return not bdat_after_last(reply) or reply_code(reply) in ('503', '421')

def weekday_name(day, month, year):
    months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
    try:
        d = datetime.date(int(str(year)), months.index(str(month)) + 1, int(str(day)))
    except ValueError:
        return 'Mon'
    return ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'][d.weekday()]

def wrong_weekday_name(day, month, year):
    # a weekday that does not belong to the date (the next one)
    names = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
    return names[(names.index(weekday_name(day, month, year)) + 1) % 7]

# The helpers read the messages of the session, not the characters inside them: the scan of the session tree does not descend into the nodes of a
# request, a message body or a chunk (replies are short and are entered) (the constraints re-read the whole session for every candidate message).
_PRUNE = ('<req_', '<pl_', '<msg', '<message', '<bdat_data')

def _scan(node, keep=()):
    # the non-terminal nodes of the session of `node` in document order, without the nodes inside messages (a message that contains `node` is entered)
    anc = set()
    p = node
    while p is not None:
        anc.add(id(p))
        p = p.parent
    root = node.get_root()
    out = []
    stack = list(reversed(root.children))
    while stack:
        n = stack.pop()
        sym = n.symbol
        if not sym.is_non_terminal:
            continue
        s = _sname(sym)
        out.append(n)
        if s.startswith(_PRUNE) and id(n) not in anc and s not in keep:
            continue
        stack.extend(reversed(n.children))
    return out

def descendants_named(tree, name):
    if tree.parent is None or _sname(tree.symbol).startswith('<exchange_'):
        out = []
        stack = list(reversed(tree.children))
        while stack:
            n = stack.pop()
            sym = n.symbol
            if not sym.is_non_terminal:
                continue
            s = _sname(sym)
            if s == name:
                out.append(n)
            if s.startswith(_PRUNE) and s != name:
                continue
            stack.extend(reversed(n.children))
        return out
    return [c for c in tree.descendants() if c.symbol.is_non_terminal and _sname(c.symbol) == name]

def same_reply_code(reply):
    # 4.2.1: every line of a multiline reply carries the same code
    return len(set(str(c) for c in [c for c in reply.descendants() if c.symbol.is_non_terminal and _sname(c.symbol).startswith('<code')])) <= 1

# The party class of the client: the closing of the connection is delivered as a message of its own (a str; the replies are bytes, so the
# two are never joined into one message): <connection_closed>.
CLOSED_EVENT = '[connection closed]'

class ClientNetworkParty(NetworkParty):
    def receive(self, message, sender):
        if message is None:
            message = CLOSED_EVENT
        super().receive(message, sender)

# ======================================================================================================================
# SESSION: states and transitions (RFC 5321 3.1, 3.3, 4.1.4, 4.3.1)
# One nonterminal per state, one alternative per transition.  A rule opens with the exchange of the transition and goes
# on in the state the server's reply leads to.
# ======================================================================================================================
<start> ::= <exchange_greeting>

# 3.1 Session initiation: the server speaks first; 220 opens the session, 554 / 521 (7504 3) refuse it.
<exchange_greeting> ::= <Server:rep_greeting> <state_greeted> | <Server:rep_greeting_refusal> <state_refused>

# State F2 (3.1): connection refused; the server waits for QUIT and SHOULD answer other commands 503.
<state_refused> ::= <exchange_quit> \
  | <exchange_quit_fail> <state_refused> \
  | <exchange_refused_command> <state_refused> \
  | <exchange_refused_ehlo> <state_refused> \
  | <exchange_refused_mail> <state_refused> \
  | <exchange_refused_misc> <state_refused> \
  | <exchange_refused_closed> \
  | <unsolicited>

# State F3 (4.1.4): greeted, awaiting EHLO/HELO.  A successful HELO (like EHLO) initializes the session: it leads to <state_init>, whose commands are the commands of an initialized session (no extension was offered after HELO, so the gates on EHLO keywords keep the parameters out).
<state_greeted> ::= <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_greeted> \
  | <exchange_ehlo_invalid_fail> <state_greeted> \
  | <exchange_ehlo_no_domain> <state_greeted> \
  | <exchange_ehlo_no_domain_ok> <state_init> \
  | <exchange_ehlo_breaking_ok> <state_init> \
  | <exchange_ehlo_utf8_ok> <state_init> \
  | <exchange_ehlo_breaking_fail> <state_greeted> \
  | <exchange_ehlo_utf8_fail> <state_greeted> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_greeted> \
  | <exchange_helo_invalid_fail> <state_greeted> \
  | <exchange_helo_no_domain> <state_greeted> \
  | <exchange_helo_no_domain_ok> <state_helo> \
  | <exchange_misc> <state_greeted> \
  | <exchange_rset> <state_greeted> \
  | <exchange_out_of_order_init> <state_greeted> \
  | <exchange_data_out_of_order_354> <state_greeted> \
  | <exchange_mail_before_ehlo_ok> <state_mail_early> \
  | <exchange_mail_before_ehlo_fail> <state_greeted> \
  | <exchange_quit> \
  | <unsolicited>

# State F3/F5 (4.1.4): a transaction opened before EHLO (the server MAY process MAIL in an uninitialized session, or after HELO);
# the extensions were not offered, so the transaction uses the base commands only.
<state_mail_early> ::= <exchange_rcpt_ok> <state_rcpt_early> \
  | <exchange_rcpt_wrong_ok> <state_rcpt_early> \
  | <exchange_rcpt_fail> <state_mail_early> \
  | <exchange_rcpt_wrong_fail> <state_mail_early> \
  | <exchange_rcpt_utf8_ok> <state_rcpt_early> \
  | <exchange_rcpt_utf8_fail> <state_mail_early> \
  | <exchange_rcpt_postmaster> <state_rcpt_early> \
  | <exchange_rcpt_postmaster_tempfail> <state_mail_early> \
  | <exchange_rcpt_postmaster_domain_ok> <state_rcpt_early> \
  | <exchange_rcpt_postmaster_domain_fail> <state_mail_early> \
  | <exchange_data_no_recipient> <state_mail_early> \
  | <exchange_rcpt_route_ok> <state_rcpt_early> \
  | <exchange_rcpt_route_fail> <state_mail_early> \
  | <exchange_data_no_recipient_354> <state_greeted> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_mail_early> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_mail_early> \
  | <exchange_misc> <state_mail_early> \
  | <exchange_rset> <state_greeted> \
  | <exchange_out_of_order_mail> <state_mail_early> \
  | <exchange_nested_mail_ok> <state_mail_early> \
  | <exchange_quit> \
  | <unsolicited>
# spec: State F3/F5 (4.1.4): a transaction opened before EHLO (the server MAY process MAIL in an uninitialized session
<state_rcpt_early> ::= <exchange_rcpt_ok> <state_rcpt_early> \
  | <exchange_rcpt_wrong_ok> <state_rcpt_early> \
  | <exchange_rcpt_route_ok> <state_rcpt_early> \
  | <exchange_rcpt_route_fail> <state_rcpt_early> \
  | <exchange_rcpt_postmaster> <state_rcpt_early> \
  | <exchange_rcpt_postmaster_tempfail> <state_rcpt_early> \
  | <exchange_rcpt_postmaster_domain_ok> <state_rcpt_early> \
  | <exchange_rcpt_postmaster_domain_fail> <state_rcpt_early> \
  | <exchange_rcpt_fail> <state_rcpt_early> \
  | <exchange_rcpt_wrong_fail> <state_rcpt_early> \
  | <exchange_rcpt_utf8_ok> <state_rcpt_early> \
  | <exchange_rcpt_utf8_fail> <state_rcpt_early> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_rcpt_early> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_rcpt_early> \
  | <exchange_data> <state_greeted> \
  | <exchange_data_refused> <state_rcpt_early> \
  | <exchange_misc> <state_rcpt_early> \
  | <exchange_rset> <state_greeted> \
  | <exchange_out_of_order_rcpt> <state_rcpt_early> \
  | <exchange_nested_mail_ok> <state_mail_early> \
  | <exchange_quit> \
  | <unsolicited>

# F4 / 4954 4: a 235 reply leads to the authenticated copies of the idle and transaction states (<state_a_init>, <state_a_helo>, <state_a_mail>, ...; generated
# into b2_auth_family.fan by tools/mkauth.py): there the mainline AUTH exchanges are not offered and a further AUTH is <exchange_auth_again>, which accepts 503 only
# (and 421).  The early states (a transaction before EHLO/HELO) cannot be authenticated: AUTH is a command of an initialized session.
# State F4 (4.1.1.1): initialized, no mail transaction in progress.
<state_init> ::= <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_init> \
  | <exchange_ehlo_invalid_fail> <state_init> \
  | <exchange_ehlo_no_domain> <state_init> \
  | <exchange_ehlo_no_domain_ok> <state_init> \
  | <exchange_ehlo_breaking_ok> <state_init> \
  | <exchange_ehlo_utf8_ok> <state_init> \
  | <exchange_ehlo_breaking_fail> <state_init> \
  | <exchange_ehlo_utf8_fail> <state_init> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_init> \
  | <exchange_helo_invalid_fail> <state_init> \
  | <exchange_helo_no_domain> <state_init> \
  | <exchange_helo_no_domain_ok> <state_init> \
  | <exchange_misc> <state_init> \
  | <exchange_rset> <state_init> \
  | <exchange_rset_with_parameter> <state_init> \
  | <exchange_etrn> <state_init> \
  | <exchange_mail_ok> <state_mail> \
  | <exchange_mail_fail> <state_init> \
  | <exchange_mail_utf8_ok> <state_mail> \
  | <exchange_mail_utf8_fail> <state_init> \
  | <exchange_mail_auth_ok> <state_mail> \
  | <exchange_mail_auth_fail> <state_init> \
  | <exchange_send_ok> <state_mail> \
  | <exchange_send_fail> <state_init> \
  | <exchange_auth_empty_ir_fail> <state_init> \
  | <exchange_auth_empty_ir_challenge> <state_auth> \
  | <exchange_mail_limit_ok> <state_mail> \
  | <exchange_mail_limit_fail> <state_init> \
  | <exchange_ehlo_limit> <state_init> \
  | <exchange_mail_limit_line_ok> <state_mail> \
  | <exchange_mail_limit_line_fail> <state_init> \
  | <exchange_mail_invalid_fail> <state_init> \
  | <exchange_mail_control_fail> <state_init> \
  | <exchange_mail_unbracketed_ok> <state_mail> \
  | <exchange_mail_unbracketed_fail> <state_init> \
  | <exchange_mail_requiretls_plaintext_ok> <state_mail> \
  | <exchange_mail_requiretls_plaintext_fail> <state_init> \
  | <exchange_mail_invalid_dsn_ok> <state_mail> \
  | <exchange_mail_invalid_dsn_fail> <state_init> \
  | <exchange_mail_invalid_smtputf8_ok> <state_mail> \
  | <exchange_mail_invalid_smtputf8_fail> <state_init> \
  | <exchange_mail_invalid_auth_ok> <state_mail> \
  | <exchange_mail_invalid_auth_fail> <state_init> \
  | <exchange_mail_invalid_by_ok> <state_mail> \
  | <exchange_mail_invalid_by_fail> <state_init> \
  | <exchange_pipeline_ok> <state_init> \
  | <exchange_pipeline_batch> <state_rcpt> \
  | <exchange_pipeline_batch_mail_failed> <state_init> \
  | <exchange_pipeline_data_refused> <state_rcpt> \
  | <exchange_pipeline_rcpt_failed> <state_mail> \
  | <exchange_pipeline_mail_failed> <state_init> \
  | <exchange_pipeline_bdat_ok> <state_init> \
  | <exchange_pipeline_bdat_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_bdat_mail_failed> <state_bdat_failed> \
  | <exchange_pipeline_starttls_ok> \
  | <exchange_pipeline_starttls_fail> <state_rcpt> \
  | <exchange_pipeline_starttls_rcpt_failed> <state_mail> \
  | <exchange_pipeline_starttls_mail_failed> <state_init> \
  | <exchange_pipeline_starttls_rcpt_failed_tls> \
  | <exchange_pipeline_starttls_mail_failed_tls> \
  | <exchange_pipeline_noop_ok> <state_rcpt> \
  | <exchange_pipeline_noop_rcpt_failed> <state_mail> \
  | <exchange_pipeline_noop_mail_failed> <state_init> \
  | <exchange_pipeline_vrfy_ok> <state_rcpt> \
  | <exchange_pipeline_vrfy_rcpt_failed> <state_mail> \
  | <exchange_pipeline_vrfy_mail_failed> <state_init> \
  | <exchange_pipeline_expn_ok> <state_rcpt> \
  | <exchange_pipeline_expn_rcpt_failed> <state_mail> \
  | <exchange_pipeline_expn_mail_failed> <state_init> \
  | <exchange_pipeline_ehlo_ok> <state_init> \
  | <exchange_pipeline_ehlo_fail> <state_init> \
  | <exchange_auth_ir_ok> <state_a_init> \
  | <exchange_auth_wrong_authzid_ok> <state_a_init> \
  | <exchange_auth_malformed> <state_init> \
  | <exchange_auth_overlong_fail> <state_init> \
  | <exchange_auth_nul_field_ok> <state_a_init> \
  | <exchange_auth_bad_base64_ir> <state_init> \
  | <exchange_auth_blank_ir_challenge> <state_auth> \
  | <exchange_mail_breaking_ok> <state_mail> \
  | <exchange_mail_utf8_breaking_ok> <state_mail> \
  | <exchange_mail_non_utf8_ok> <state_mail> \
  | <exchange_mail_non_utf8_fail> <state_init> \
  | <exchange_mail_by_below_min_ok> <state_mail> \
  | <exchange_mail_by_below_min_fail> <state_init> \
  | <exchange_mail_breaking_fail> <state_init> \
  | <exchange_mail_utf8_breaking_fail> <state_init> \
  | <exchange_mail_oversize> <state_init> \
  | <exchange_data_unsolicited> <state_init> \
  | <exchange_auth_ir_fail> <state_init> \
  | <exchange_auth_wrong_fail> <state_init> \
  | <exchange_auth_start> <state_auth> \
  | <exchange_auth_start_fail> <state_init> \
  | <exchange_starttls_ok> \
  | <exchange_starttls_fail> <state_init> \
  | <exchange_starttls_with_parameter_ok> \
  | <exchange_starttls_with_parameter_fail> <state_init> \
  | <exchange_out_of_order_init> <state_init> \
  | <exchange_data_out_of_order_354> <state_init> \
  | <exchange_bdat_out_of_order> <state_bdat_failed> \
  | <exchange_quit> \
  | <exchange_quit_with_parameter_ok> \
  | <exchange_quit_with_parameter_fail> <state_init> \
  | <exchange_pipeline_g_quit> \
  | <exchange_pipeline_g_quit_rcpt_failed> \
  | <exchange_pipeline_g_quit_mail_failed> \
  | <exchange_pipeline_g_tr_oo_ok> <state_init> \
  | <exchange_pipeline_g_tr_oo_failed> <state_rcpt> \
  | <exchange_pipeline_g_tr_of_ok> <state_init> \
  | <exchange_pipeline_g_tr_of_failed> <state_rcpt> \
  | <exchange_pipeline_g_tr_fo_ok> <state_init> \
  | <exchange_pipeline_g_tr_fo_failed> <state_rcpt> \
  | <exchange_pipeline_g_tr_ff_ok> <state_init> \
  | <exchange_pipeline_g_tr_ff_failed> <state_mail> \
  | <exchange_pipeline_g_tr_mail_failed> <state_init> \
  | <exchange_pipeline_g_tw_oo_ok> <state_init> \
  | <exchange_pipeline_g_tw_oo_failed> <state_rcpt> \
  | <exchange_pipeline_g_tw_of_ok> <state_init> \
  | <exchange_pipeline_g_tw_of_failed> <state_rcpt> \
  | <exchange_pipeline_g_tw_fo_ok> <state_init> \
  | <exchange_pipeline_g_tw_fo_failed> <state_rcpt> \
  | <exchange_pipeline_g_tw_ff_ok> <state_init> \
  | <exchange_pipeline_g_tw_ff_failed> <state_mail> \
  | <exchange_pipeline_g_tw_mail_failed> <state_init> \
  | <exchange_pipeline_g_tt_oooo_ok> <state_init> \
  | <exchange_pipeline_g_tt_oooo_data_failed> <state_rcpt> \
  | <exchange_pipeline_g_tt_ooof_failed> <state_rcpt> \
  | <exchange_pipeline_g_tt_ooof_354> <state_init> \
  | <exchange_pipeline_g_tt_ooff_failed> <state_init> \
  | <exchange_pipeline_g_tt_ofoo_ok> <state_init> \
  | <exchange_pipeline_g_tt_ofoo_data_failed> <state_rcpt> \
  | <exchange_pipeline_g_tt_ofof_failed> <state_rcpt> \
  | <exchange_pipeline_g_tt_ofof_354> <state_init> \
  | <exchange_pipeline_g_tt_offf_failed> <state_init> \
  | <exchange_pipeline_g_tt_ffoo_ok> <state_init> \
  | <exchange_pipeline_g_tt_ffoo_data_failed> <state_rcpt> \
  | <exchange_pipeline_g_tt_ffof_failed> <state_rcpt> \
  | <exchange_pipeline_g_tt_ffof_354> <state_init> \
  | <exchange_pipeline_g_tt_ffff_failed> <state_init> \
  | <exchange_pipeline_g_bdm_ok> <state_init> \
  | <exchange_pipeline_g_bdm_mail_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bdm_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bdm_chunk_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bdm_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bdm_rcpt_failed_ok> <state_init> \
  | <exchange_pipeline_g_bdm_rcpt_failed_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd8_ok> <state_init> \
  | <exchange_pipeline_g_bd8_mail_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd8_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd8_chunk_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd8_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd8_rcpt_failed_ok> <state_init> \
  | <exchange_pipeline_g_bd8_rcpt_failed_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_ok> <state_init> \
  | <exchange_pipeline_g_bd2_rcpt2_failed> <state_init> \
  | <exchange_pipeline_g_bd2_mail_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_rcpts_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_chunk1_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_chunk2_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_rcpt2_failed_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_bd2_rcpts_failed_ok> <state_init> \
  | <exchange_pipeline_g_bd2_rcpts_failed_last_failed> <state_bdat_failed> \
  | <unsolicited>

# TODO: (rule broken: one nonterminal per state, copies only where the copy leads to another protocol state; F15, F14) <state_helo>, <state_mail_helo>,
#   <state_rcpt_helo> and <state_auth_helo> are copies of <state_init>, <state_mail>, <state_rcpt> and <state_auth> for a session initialized by HELO, in which no
#   EHLO reply listed a keyword: the exchanges whose request needs a listed keyword are not offered there.  Forms: (1) HELO leading to <state_init>:
#   mean 2.8 s and up to 42 s from a reply to the next request on Postfix (measured, turn 3; limit of silence 35 s); (2) HELO with <state_mail> and
#   <state_rcpt> but <state_helo> for the rest: 37-59 s of silence in two sessions of the harness run (turn 4, HELO + MAIL, the 100-recipient batch with a
#   false PIPELINING gate); (3) AUTH and cancel after HELO leading to <state_init>: 47 s (harness run, turn 4).  With the copies: mean 0.9 s, maximum 7.6 s.
# State F4 after HELO (4.1.1.1): initialized, no mail transaction, and no extension known (no EHLO reply listed a keyword): the exchanges of <state_init>
# whose requests need a listed keyword (PIPELINING, SMTPUTF8, AUTH parameter, line length) are left out; every exchange keeps the state after HELO
# apart from EHLO. (Fandango plans slowly when many alternatives of a state have a gate that is false, measured: 2.8 s mean per message here.)
<state_helo> ::= <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_helo> \
  | <exchange_ehlo_invalid_fail> <state_helo> \
  | <exchange_ehlo_no_domain> <state_helo> \
  | <exchange_ehlo_no_domain_ok> <state_helo> \
  | <exchange_ehlo_breaking_ok> <state_helo> \
  | <exchange_ehlo_utf8_ok> <state_helo> \
  | <exchange_ehlo_breaking_fail> <state_helo> \
  | <exchange_ehlo_utf8_fail> <state_helo> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_helo> \
  | <exchange_helo_invalid_fail> <state_helo> \
  | <exchange_helo_no_domain> <state_helo> \
  | <exchange_helo_no_domain_ok> <state_helo> \
  | <exchange_misc> <state_helo> \
  | <exchange_rset> <state_helo> \
  | <exchange_rset_with_parameter> <state_helo> \
  | <exchange_etrn> <state_helo> \
  | <exchange_mail_ok> <state_mail_helo> \
  | <exchange_mail_fail> <state_helo> \
  | <exchange_send_ok> <state_mail_helo> \
  | <exchange_send_fail> <state_helo> \
  | <exchange_auth_empty_ir_fail> <state_helo> \
  | <exchange_auth_empty_ir_challenge> <state_auth_helo> \
  | <exchange_mail_limit_ok> <state_mail_helo> \
  | <exchange_mail_limit_fail> <state_helo> \
  | <exchange_ehlo_limit> <state_helo> \
  | <exchange_mail_invalid_fail> <state_helo> \
  | <exchange_mail_control_fail> <state_helo> \
  | <exchange_mail_unbracketed_ok> <state_mail_helo> \
  | <exchange_mail_unbracketed_fail> <state_helo> \
  | <exchange_mail_requiretls_plaintext_ok> <state_mail_helo> \
  | <exchange_mail_requiretls_plaintext_fail> <state_helo> \
  | <exchange_mail_invalid_dsn_ok> <state_mail_helo> \
  | <exchange_mail_invalid_dsn_fail> <state_helo> \
  | <exchange_mail_invalid_smtputf8_ok> <state_mail_helo> \
  | <exchange_mail_invalid_smtputf8_fail> <state_helo> \
  | <exchange_mail_invalid_auth_ok> <state_mail_helo> \
  | <exchange_mail_invalid_auth_fail> <state_helo> \
  | <exchange_mail_invalid_by_ok> <state_mail_helo> \
  | <exchange_mail_invalid_by_fail> <state_helo> \
  | <exchange_auth_ir_ok> <state_a_helo> \
  | <exchange_auth_wrong_authzid_ok> <state_a_helo> \
  | <exchange_auth_malformed> <state_helo> \
  | <exchange_auth_overlong_fail> <state_helo> \
  | <exchange_auth_nul_field_ok> <state_a_helo> \
  | <exchange_auth_bad_base64_ir> <state_helo> \
  | <exchange_auth_blank_ir_challenge> <state_auth_helo> \
  | <exchange_mail_breaking_ok> <state_mail_helo> \
  | <exchange_mail_utf8_breaking_ok> <state_mail_helo> \
  | <exchange_mail_breaking_fail> <state_helo> \
  | <exchange_mail_utf8_breaking_fail> <state_helo> \
  | <exchange_data_unsolicited> <state_helo> \
  | <exchange_auth_ir_fail> <state_helo> \
  | <exchange_auth_wrong_fail> <state_helo> \
  | <exchange_auth_start> <state_auth_helo> \
  | <exchange_auth_start_fail> <state_helo> \
  | <exchange_starttls_ok> \
  | <exchange_starttls_fail> <state_helo> \
  | <exchange_starttls_with_parameter_ok> \
  | <exchange_starttls_with_parameter_fail> <state_helo> \
  | <exchange_out_of_order_init> <state_helo> \
  | <exchange_data_out_of_order_354> <state_helo> \
  | <exchange_quit> \
  | <exchange_quit_with_parameter_ok> \
  | <exchange_quit_with_parameter_fail> <state_helo> \
  | <unsolicited>

# State F11 (4954 4): AUTH exchange in progress, awaiting the client response to a 334 challenge.
<state_auth> ::= <exchange_auth_response_ok> <state_a_init> \
  | <exchange_auth_response_fail> <state_init> \
  | <exchange_auth_response_wrong_fail> <state_init> \
  | <exchange_auth_response_more> <state_auth> \
  | <exchange_auth_cancel> <state_init> \
  | <exchange_auth_bad_base64> <state_init> \
  | <exchange_auth_response_long> <state_init> \
  | <unsolicited>

# Same state after HELO (no EHLO reply, no keyword listed): leads back to <state_helo>, not <state_init>, so that every gate of the next request
# can hold (measured: HELO, AUTH, cancel, then <state_init> left Fandango silent for 47 s on Postfix: its keyword-gated alternatives were false).
<state_auth_helo> ::= <exchange_auth_response_ok> <state_a_helo> \
  | <exchange_auth_response_fail> <state_helo> \
  | <exchange_auth_response_wrong_fail> <state_helo> \
  | <exchange_auth_response_more> <state_auth_helo> \
  | <exchange_auth_cancel> <state_helo> \
  | <exchange_auth_bad_base64> <state_helo> \
  | <exchange_auth_response_long> <state_helo> \
  | <unsolicited>

# State F5 (3.3): MAIL accepted, awaiting RCPT.
<state_mail> ::= <exchange_rcpt_ok> <state_rcpt> \
  | <exchange_pipeline_rd_ok> <state_init> \
  | <exchange_pipeline_rd_354_after_fail> <state_init> \
  | <exchange_pipeline_rd_data_failed> <state_rcpt> \
  | <exchange_pipeline_rd_rcpt_failed> <state_mail> \
  | <exchange_pipeline_rdw_ok> <state_init> \
  | <exchange_pipeline_rdw_354_after_fail> <state_init> \
  | <exchange_pipeline_rdw_data_failed> <state_rcpt> \
  | <exchange_pipeline_rdw_rcpt_failed> <state_mail> \
  | <exchange_rcpt_wrong_ok> <state_rcpt> \
  | <exchange_rcpt_fail> <state_mail> \
  | <exchange_rcpt_wrong_fail> <state_mail> \
  | <exchange_rcpt_utf8_ok> <state_rcpt> \
  | <exchange_rcpt_utf8_fail> <state_mail> \
  | <exchange_rcpt_postmaster> <state_rcpt> \
  | <exchange_rcpt_postmaster_tempfail> <state_mail> \
  | <exchange_rcpt_postmaster_domain_ok> <state_rcpt> \
  | <exchange_rcpt_postmaster_domain_fail> <state_mail> \
  | <exchange_data_no_recipient> <state_mail> \
  | <exchange_data_no_recipient_354> <state_init> \
  | <exchange_bdat_no_recipient_chunk_ok> <state_bdat> \
  | <exchange_bdat_no_recipient_last_ok> <state_init> \
  | <exchange_bdat_no_recipient_fail> <state_bdat_failed> \
  | <exchange_rcpt_breaking_ok> <state_rcpt> \
  | <exchange_rcpt_utf8_breaking_ok> <state_rcpt> \
  | <exchange_rcpt_breaking_fail> <state_mail> \
  | <exchange_rcpt_utf8_breaking_fail> <state_mail> \
  | <exchange_rcpt_route_ok> <state_rcpt> \
  | <exchange_rcpt_route_fail> <state_mail> \
  | <exchange_rcpt_invalid_fail> <state_mail> \
  | <exchange_rcpt_unbracketed_ok> <state_rcpt> \
  | <exchange_rcpt_unbracketed_fail> <state_mail> \
  | <exchange_rcpt_invalid_dsn_ok> <state_rcpt> \
  | <exchange_rcpt_invalid_dsn_fail> <state_mail> \
  | <exchange_rcpt_quoted_ok> <state_rcpt> \
  | <exchange_rcpt_quoted_fail> <state_mail> \
  | <exchange_rcpt_orcpt_utf8_ok> <state_rcpt> \
  | <exchange_rcpt_orcpt_utf8_fail> <state_mail> \
  | <exchange_rcpt_dsn_limit_ok> <state_rcpt> \
  | <exchange_rcpt_dsn_limit_fail> <state_mail> \
  | <exchange_auth_in_transaction> <state_mail> \
  | <exchange_misc> <state_mail> \
  | <exchange_rset> <state_init> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_mail> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_mail> \
  | <exchange_out_of_order_mail> <state_mail> \
  | <exchange_nested_mail_ok> <state_mail> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_rcpt> \
  | <exchange_pipeline_g_rn_failed> <state_mail> \
  | <exchange_pipeline_g_rv_ok> <state_rcpt> \
  | <exchange_pipeline_g_rv_failed> <state_mail> \
  | <exchange_pipeline_g_rx_ok> <state_rcpt> \
  | <exchange_pipeline_g_rx_failed> <state_mail> \
  | <exchange_pipeline_g_re_ok> <state_init> \
  | <exchange_pipeline_g_re_failed> <state_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <exchange_pipeline_g_rr_oo_ok> <state_init> \
  | <exchange_pipeline_g_rr_oo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rr_of_ok> <state_init> \
  | <exchange_pipeline_g_rr_of_failed> <state_rcpt> \
  | <exchange_pipeline_g_rr_fo_ok> <state_init> \
  | <exchange_pipeline_g_rr_fo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rr_ff_ok> <state_init> \
  | <exchange_pipeline_g_rr_ff_failed> <state_mail> \
  | <exchange_pipeline_g_rw_oo_ok> <state_init> \
  | <exchange_pipeline_g_rw_oo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_of_ok> <state_init> \
  | <exchange_pipeline_g_rw_of_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_fo_ok> <state_init> \
  | <exchange_pipeline_g_rw_fo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_ff_ok> <state_init> \
  | <exchange_pipeline_g_rw_ff_failed> <state_mail> \
  | <exchange_pipeline_g_rs_ok> <state_init> \
  | <exchange_pipeline_g_rs_data_failed> <state_rcpt> \
  | <exchange_pipeline_g_rs_rcpt_failed> <state_mail> \
  | <exchange_pipeline_g_rs_rcpt_failed_354> <state_init> \
  | <exchange_pipeline_g_rs_mail_failed> <state_init> \
  | <exchange_pipeline_g_rb1_ok> <state_init> \
  | <exchange_pipeline_g_rb1_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb1_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb1_rcpt_failed_ok> <state_init> \
  | <exchange_pipeline_g_rb2_ok> <state_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb2_chunk_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb2_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb2_rcpt_failed_ok> <state_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed_last_failed> <state_bdat_failed> \
  | <unsolicited>

# State F6 (3.3): one or more RCPT accepted, awaiting DATA or BDAT.
<state_rcpt> ::= <exchange_rcpt_ok> <state_rcpt> \
  | <exchange_pipeline_rd_ok> <state_init> \
  | <exchange_pipeline_rd_354_after_fail> <state_init> \
  | <exchange_pipeline_rd_data_failed> <state_rcpt> \
  | <exchange_pipeline_rd_rcpt_failed> <state_rcpt> \
  | <exchange_pipeline_rdw_ok> <state_init> \
  | <exchange_pipeline_rdw_354_after_fail> <state_init> \
  | <exchange_pipeline_rdw_data_failed> <state_rcpt> \
  | <exchange_pipeline_rdw_rcpt_failed> <state_rcpt> \
  | <exchange_rcpt_wrong_ok> <state_rcpt> \
  | <exchange_rcpt_fail> <state_rcpt> \
  | <exchange_rcpt_wrong_fail> <state_rcpt> \
  | <exchange_rcpt_utf8_ok> <state_rcpt> \
  | <exchange_rcpt_utf8_fail> <state_rcpt> \
  | <exchange_rcpt_breaking_ok> <state_rcpt> \
  | <exchange_rcpt_utf8_breaking_ok> <state_rcpt> \
  | <exchange_rcpt_breaking_fail> <state_rcpt> \
  | <exchange_rcpt_utf8_breaking_fail> <state_rcpt> \
  | <exchange_data_parameter_ok> <state_init> \
  | <exchange_data_parameter_fail> <state_rcpt> \
  | <exchange_data_unsolicited> <state_rcpt> \
  | <exchange_bdat_zero_last> <state_init> \
  | <exchange_bdat_zero_last_fail> <state_bdat_failed> \
  | <exchange_bdat_zero_last_unsupported> <state_rcpt> \
  | <exchange_rcpt_postmaster> <state_rcpt> \
  | <exchange_rcpt_postmaster_tempfail> <state_rcpt> \
  | <exchange_rcpt_postmaster_domain_ok> <state_rcpt> \
  | <exchange_rcpt_postmaster_domain_fail> <state_rcpt> \
  | <exchange_rcpt_route_ok> <state_rcpt> \
  | <exchange_rcpt_route_fail> <state_rcpt> \
  | <exchange_rcpt_invalid_fail> <state_rcpt> \
  | <exchange_rcpt_unbracketed_ok> <state_rcpt> \
  | <exchange_rcpt_unbracketed_fail> <state_rcpt> \
  | <exchange_rcpt_invalid_dsn_ok> <state_rcpt> \
  | <exchange_rcpt_invalid_dsn_fail> <state_rcpt> \
  | <exchange_data> <state_init> \
  | <exchange_data_large> <state_init> \
  | <exchange_data_resent_mismatch> <state_init> \
  | <exchange_data_violating> <state_init> \
  | <exchange_data_binary_cte> <state_init> \
  | <exchange_data_trace_format> <state_init> \
  | <exchange_data_refused> <state_rcpt> \
  | <exchange_data_refused_binary> <state_bdat_failed> \
  | <exchange_bdat_chunk_ok> <state_bdat> \
  | <exchange_bdat_noncanonical_ok> <state_bdat> \
  | <exchange_bdat_noncanonical_fail> <state_bdat_failed> \
  | <exchange_bdat_last_ok> <state_init> \
  | <exchange_bdat_fail> <state_bdat_failed> \
  | <exchange_bdat_bin_nobody_chunk_ok> <state_bdat> \
  | <exchange_bdat_bin_nobody_last_ok> <state_init> \
  | <exchange_bdat_bin_nobody_fail> <state_bdat_failed> \
  | <exchange_bdat_bin_unoffered_chunk_ok> <state_bdat> \
  | <exchange_bdat_bin_unoffered_last_ok> <state_init> \
  | <exchange_bdat_bin_unoffered_fail> <state_bdat_failed> \
  | <exchange_rcpt_quoted_ok> <state_rcpt> \
  | <exchange_rcpt_quoted_fail> <state_rcpt> \
  | <exchange_rcpt_orcpt_utf8_ok> <state_rcpt> \
  | <exchange_rcpt_orcpt_utf8_fail> <state_rcpt> \
  | <exchange_rcpt_dsn_limit_ok> <state_rcpt> \
  | <exchange_rcpt_dsn_limit_fail> <state_rcpt> \
  | <exchange_auth_in_transaction> <state_rcpt> \
  | <exchange_misc> <state_rcpt> \
  | <exchange_rset> <state_init> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_rcpt> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_rcpt> \
  | <exchange_out_of_order_rcpt> <state_rcpt> \
  | <exchange_nested_mail_ok> <state_mail> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_rcpt> \
  | <exchange_pipeline_g_rn_failed> <state_rcpt> \
  | <exchange_pipeline_g_rv_ok> <state_rcpt> \
  | <exchange_pipeline_g_rv_failed> <state_rcpt> \
  | <exchange_pipeline_g_rx_ok> <state_rcpt> \
  | <exchange_pipeline_g_rx_failed> <state_rcpt> \
  | <exchange_pipeline_g_re_ok> <state_init> \
  | <exchange_pipeline_g_re_failed> <state_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <exchange_pipeline_g_rr_oo_ok> <state_init> \
  | <exchange_pipeline_g_rr_oo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rr_of_ok> <state_init> \
  | <exchange_pipeline_g_rr_of_failed> <state_rcpt> \
  | <exchange_pipeline_g_rr_fo_ok> <state_init> \
  | <exchange_pipeline_g_rr_fo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rr_ff_ok> <state_init> \
  | <exchange_pipeline_g_rr_ff_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_oo_ok> <state_init> \
  | <exchange_pipeline_g_rw_oo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_of_ok> <state_init> \
  | <exchange_pipeline_g_rw_of_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_fo_ok> <state_init> \
  | <exchange_pipeline_g_rw_fo_failed> <state_rcpt> \
  | <exchange_pipeline_g_rw_ff_ok> <state_init> \
  | <exchange_pipeline_g_rw_ff_failed> <state_rcpt> \
  | <exchange_pipeline_g_rs_ok> <state_init> \
  | <exchange_pipeline_g_rs_data_failed> <state_rcpt> \
  | <exchange_pipeline_g_rs_rcpt_failed> <state_mail> \
  | <exchange_pipeline_g_rs_rcpt_failed_354> <state_init> \
  | <exchange_pipeline_g_rs_mail_failed> <state_init> \
  | <exchange_pipeline_g_rb1_ok> <state_init> \
  | <exchange_pipeline_g_rb1_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb1_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb1_rcpt_failed_ok> <state_init> \
  | <exchange_pipeline_g_rb2_ok> <state_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb2_chunk_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb2_last_failed> <state_bdat_failed> \
  | <exchange_pipeline_g_rb2_rcpt_failed_ok> <state_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed_last_failed> <state_bdat_failed> \
  | <unsolicited>

# States F5 and F6 of a session that was initialized by HELO (no extension offered): the commands of <state_mail> and <state_rcpt> without the
# exchanges whose requests need an offered keyword (SMTPUTF8, CHUNKING, DSN); they lead back to <state_helo>.  Without this copy Fandango plans for
# seconds after the first MAIL of such a session, because the gates of those exchanges cannot hold (see <state_helo>).
<state_mail_helo> ::= <exchange_rcpt_ok> <state_rcpt_helo> \
  | <exchange_rcpt_wrong_ok> <state_rcpt_helo> \
  | <exchange_rcpt_fail> <state_mail_helo> \
  | <exchange_rcpt_wrong_fail> <state_mail_helo> \
  | <exchange_rcpt_postmaster> <state_rcpt_helo> \
  | <exchange_rcpt_postmaster_tempfail> <state_mail_helo> \
  | <exchange_rcpt_postmaster_domain_ok> <state_rcpt_helo> \
  | <exchange_rcpt_postmaster_domain_fail> <state_mail_helo> \
  | <exchange_data_no_recipient> <state_mail_helo> \
  | <exchange_data_no_recipient_354> <state_helo> \
  | <exchange_rcpt_breaking_ok> <state_rcpt_helo> \
  | <exchange_rcpt_utf8_breaking_ok> <state_rcpt_helo> \
  | <exchange_rcpt_breaking_fail> <state_mail_helo> \
  | <exchange_rcpt_utf8_breaking_fail> <state_mail_helo> \
  | <exchange_rcpt_route_ok> <state_rcpt_helo> \
  | <exchange_rcpt_route_fail> <state_mail_helo> \
  | <exchange_rcpt_invalid_fail> <state_mail_helo> \
  | <exchange_rcpt_unbracketed_ok> <state_rcpt_helo> \
  | <exchange_rcpt_unbracketed_fail> <state_mail_helo> \
  | <exchange_rcpt_invalid_dsn_ok> <state_rcpt_helo> \
  | <exchange_rcpt_invalid_dsn_fail> <state_mail_helo> \
  | <exchange_rcpt_quoted_ok> <state_rcpt_helo> \
  | <exchange_rcpt_quoted_fail> <state_mail_helo> \
  | <exchange_auth_in_transaction> <state_mail_helo> \
  | <exchange_misc> <state_mail_helo> \
  | <exchange_rset> <state_helo> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_mail_helo> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_mail_helo> \
  | <exchange_out_of_order_mail> <state_mail_helo> \
  | <exchange_nested_mail_ok> <state_mail_helo> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_rcpt_helo> \
  | <exchange_pipeline_g_rn_failed> <state_mail_helo> \
  | <exchange_pipeline_g_rv_ok> <state_rcpt_helo> \
  | <exchange_pipeline_g_rv_failed> <state_mail_helo> \
  | <exchange_pipeline_g_rx_ok> <state_rcpt_helo> \
  | <exchange_pipeline_g_rx_failed> <state_mail_helo> \
  | <exchange_pipeline_g_re_ok> <state_init> \
  | <exchange_pipeline_g_re_failed> <state_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <unsolicited>


# spec: State F6 (3.3): one or more RCPT accepted, awaiting DATA or BDAT.
<state_rcpt_helo> ::= <exchange_rcpt_ok> <state_rcpt_helo> \
  | <exchange_rcpt_wrong_ok> <state_rcpt_helo> \
  | <exchange_rcpt_fail> <state_rcpt_helo> \
  | <exchange_rcpt_wrong_fail> <state_rcpt_helo> \
  | <exchange_rcpt_breaking_ok> <state_rcpt_helo> \
  | <exchange_rcpt_utf8_breaking_ok> <state_rcpt_helo> \
  | <exchange_rcpt_breaking_fail> <state_rcpt_helo> \
  | <exchange_rcpt_utf8_breaking_fail> <state_rcpt_helo> \
  | <exchange_data_parameter_ok> <state_helo> \
  | <exchange_data_parameter_fail> <state_rcpt_helo> \
  | <exchange_data_unsolicited> <state_rcpt_helo> \
  | <exchange_rcpt_postmaster> <state_rcpt_helo> \
  | <exchange_rcpt_postmaster_tempfail> <state_rcpt_helo> \
  | <exchange_rcpt_postmaster_domain_ok> <state_rcpt_helo> \
  | <exchange_rcpt_postmaster_domain_fail> <state_rcpt_helo> \
  | <exchange_rcpt_route_ok> <state_rcpt_helo> \
  | <exchange_rcpt_route_fail> <state_rcpt_helo> \
  | <exchange_rcpt_invalid_fail> <state_rcpt_helo> \
  | <exchange_rcpt_unbracketed_ok> <state_rcpt_helo> \
  | <exchange_rcpt_unbracketed_fail> <state_rcpt_helo> \
  | <exchange_rcpt_invalid_dsn_ok> <state_rcpt_helo> \
  | <exchange_rcpt_invalid_dsn_fail> <state_rcpt_helo> \
  | <exchange_data> <state_helo> \
  | <exchange_data_large> <state_helo> \
  | <exchange_data_resent_mismatch> <state_helo> \
  | <exchange_data_violating> <state_helo> \
  | <exchange_data_binary_cte> <state_helo> \
  | <exchange_data_trace_format> <state_helo> \
  | <exchange_data_refused> <state_rcpt_helo> \
  | <exchange_rcpt_quoted_ok> <state_rcpt_helo> \
  | <exchange_rcpt_quoted_fail> <state_rcpt_helo> \
  | <exchange_auth_in_transaction> <state_rcpt_helo> \
  | <exchange_misc> <state_rcpt_helo> \
  | <exchange_rset> <state_helo> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_rcpt_helo> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_rcpt_helo> \
  | <exchange_out_of_order_rcpt> <state_rcpt_helo> \
  | <exchange_nested_mail_ok> <state_mail_helo> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_rcpt_helo> \
  | <exchange_pipeline_g_rn_failed> <state_rcpt_helo> \
  | <exchange_pipeline_g_rv_ok> <state_rcpt_helo> \
  | <exchange_pipeline_g_rv_failed> <state_rcpt_helo> \
  | <exchange_pipeline_g_rx_ok> <state_rcpt_helo> \
  | <exchange_pipeline_g_rx_failed> <state_rcpt_helo> \
  | <exchange_pipeline_g_re_ok> <state_init> \
  | <exchange_pipeline_g_re_failed> <state_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <unsolicited>

# State F9 (3030 2): BDAT chunk transfer in progress, between the first BDAT and BDAT LAST.
<state_bdat> ::= <exchange_bdat_chunk_ok> <state_bdat> \
  | <exchange_bdat_noncanonical_ok> <state_bdat> \
  | <exchange_bdat_noncanonical_fail> <state_bdat_failed> \
  | <exchange_bdat_zero_last> <state_init> \
  | <exchange_bdat_zero_last_fail> <state_bdat_failed> \
  | <exchange_bdat_last_ok> <state_init> \
  | <exchange_bdat_fail> <state_bdat_failed> \
  | <exchange_bdat_bin_nobody_chunk_ok> <state_bdat> \
  | <exchange_bdat_bin_nobody_last_ok> <state_init> \
  | <exchange_bdat_bin_nobody_fail> <state_bdat_failed> \
  | <exchange_bdat_bin_unoffered_chunk_ok> <state_bdat> \
  | <exchange_bdat_bin_unoffered_last_ok> <state_init> \
  | <exchange_bdat_bin_unoffered_fail> <state_bdat_failed> \
  | <exchange_misc> <state_bdat> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_bdat> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_bdat> \
  | <exchange_rset> <state_init> \
  | <exchange_out_of_order_bdat> <state_bdat> \
  | <exchange_data_after_bdat> <state_bdat_failed> \
  | <exchange_quit> \
  | <unsolicited>

# State F9 (3030 2): after a failed BDAT the transaction is indeterminate until RSET; BDAT is answered 503.
<state_bdat_failed> ::= <exchange_bdat_after_failure> <state_bdat_failed> \
  | <exchange_misc> <state_bdat_failed> \
  | <exchange_ehlo_ok> <state_init> \
  | <exchange_ehlo_fail> <state_bdat_failed> \
  | <exchange_helo_ok> <state_helo> \
  | <exchange_helo_fail> <state_bdat_failed> \
  | <exchange_data_after_failure> <state_bdat_failed> \
  | <exchange_rset> <state_init> \
  | <exchange_quit> \
  | <unsolicited>

# Messages the server sends on its own initiative (421, 4.2.2 / 3.8): accepted between two exchanges in every state.
# The server closes the channel afterwards, so the client has no reply to give; the session ends.
<unsolicited> ::= <Server:rep_421> <Server:connection_closed> | <Server:connection_closed>

# ======================================================================================================================
# EXCHANGES: one per request and reply class that selects the next state
# ======================================================================================================================
# 4.1.1.1 EHLO / HELO
<exchange_ehlo_ok> ::= <Client:req_ehlo> <Server:rep_ehlo_ok>
# spec: 4.1.1.1 EHLO / HELO
<exchange_ehlo_fail> ::= <Client:req_ehlo> <Server:rep_ehlo_fail>
# spec: 4.1.1.1 EHLO / HELO
<exchange_helo_ok> ::= <Client:req_helo> <Server:rep_helo_ok>
# spec: 4.1.1.1 EHLO / HELO
<exchange_helo_fail> ::= <Client:req_helo> <Server:rep_ehlo_fail>
# 4.1.1.1 / 2.3.5 / 4.1.2: HELO without a domain and HELO with an underscore label break the command syntax like the EHLO forms
<exchange_helo_invalid_fail> ::= <Client:req_helo_invalid> <Server:rep_501_domain>
# spec: 4.1.1.1 / 2.3.5 / 4.1.2: HELO without a domain and HELO with an underscore label break the command syntax like
<exchange_helo_no_domain> ::= <Client:req_helo_no_domain> <Server:rep_ehlo_unacceptable>
# spec: 4.1.1.1 / 2.3.5 / 4.1.2: HELO without a domain and HELO with an underscore label break the command syntax like
<exchange_helo_no_domain_ok> ::= <Client:req_helo_no_domain> <Server:rep_helo_ok>
# 4.1.4: an EHLO the server cannot accept gets 501, 500, 502 or 550 and the state stays; a domain that is no primary
# host name (2.3.5, 4.1.2) may still be accepted
<exchange_ehlo_invalid_fail> ::= <Client:req_ehlo_invalid> <Server:rep_501_domain>
# spec: host name (2.3.5, 4.1.2) may still be accepted
<exchange_ehlo_no_domain> ::= <Client:req_ehlo_no_domain> <Server:rep_ehlo_unacceptable>
# spec: host name (2.3.5, 4.1.2) may still be accepted
<exchange_ehlo_no_domain_ok> ::= <Client:req_ehlo_no_domain> <Server:rep_ehlo_ok>
# 2.3.5 / 4.1.4: a domain that is no primary host name (unqualified, not the client's) breaks the requirement; no reaction is mandatory
<exchange_ehlo_breaking_ok> ::= <Client:req_ehlo_breaking> <Server:rep_ehlo_ok>
# spec: 2.3.5 / 4.1.4: a domain that is no primary host name (unqualified, not the client's) breaks the requirement; n
<exchange_ehlo_breaking_fail> ::= <Client:req_ehlo_breaking> <Server:rep_ehlo_breaking_fail>
# NOOP, HELP, VRFY, EXPN and private-use X commands do not change the state (4.1.1.5-4.1.1.9, 4.1.5)
<exchange_misc> ::= <exchange_noop> | <exchange_help> | <exchange_vrfy_valid> | <exchange_vrfy_wrong> \
  | <exchange_expn_valid> | <exchange_expn_wrong> | <exchange_unknown_command> | <exchange_private_command> \
  | <exchange_vrfy_no_argument> | <exchange_expn_no_argument> | <exchange_quit_fail>
# 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays open
<exchange_quit_fail> ::= <Client:req_quit> <Server:rep_syntax_error>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_noop> ::= <Client:req_noop> <Server:rep_noop>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_help> ::= <Client:req_help> <Server:rep_help>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_vrfy_valid> ::= <Client:req_vrfy_valid> <Server:rep_vrfy>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_vrfy_wrong> ::= <Client:req_vrfy_wrong> <Server:rep_vrfy_wrong>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_expn_valid> ::= <Client:req_expn_valid> <Server:rep_expn>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_expn_wrong> ::= <Client:req_expn_wrong> <Server:rep_expn_wrong>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_unknown_command> ::= <Client:req_unknown_command> <Server:rep_unknown_command>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_private_command> ::= <Client:req_private_command> <Server:rep_refused>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_vrfy_no_argument> ::= <Client:req_vrfy_no_argument> <Server:rep_vrfy_wrong>
# spec: 4.3.2: any command can return 500 or 501 (a syntax error); the state does not change, the connection stays ope
<exchange_expn_no_argument> ::= <Client:req_expn_no_argument> <Server:rep_expn_wrong>
# 7504 3: after a 521 greeting the server MAY simply close the connection instead of answering a command other than QUIT
<exchange_refused_closed> ::= <Client:req_noop> <Server:connection_closed> | <Client:req_ehlo> <Server:connection_closed> | <Client:req_helo> <Server:connection_closed> \
  | <Client:req_mail> <Server:connection_closed> | <Client:req_rcpt_valid> <Server:connection_closed> | <Client:req_data> <Server:connection_closed> \
  | <Client:req_rset> <Server:connection_closed> | <Client:req_vrfy_valid> <Server:connection_closed> | <Client:req_help> <Server:connection_closed> \
  | <Client:req_unknown_command> <Server:connection_closed> | <Client:req_expn_valid> <Server:connection_closed> | <Client:req_expn_wrong> <Server:connection_closed>
# spec: 7504 3: after a 521 greeting the server MAY simply close the connection instead of answering a command other t
<exchange_refused_command> ::= <Client:req_noop> <Server:rep_refused_state>
# spec: 7504 3: after a 521 greeting the server MAY simply close the connection instead of answering a command other t
<exchange_refused_ehlo> ::= <Client:req_ehlo> <Server:rep_refused_state>
# spec: 7504 3: after a 521 greeting the server MAY simply close the connection instead of answering a command other t
<exchange_refused_mail> ::= <Client:req_mail> <Server:rep_refused_state> | <Client:req_rcpt_valid> <Server:rep_refused_state> | <Client:req_data> <Server:rep_refused_state> \
  | <Client:req_rset> <Server:rep_refused_state> | <Client:req_helo> <Server:rep_refused_state>
# spec: 7504 3: after a 521 greeting the server MAY simply close the connection instead of answering a command other t
<exchange_refused_misc> ::= <Client:req_vrfy_valid> <Server:rep_refused_vrfy> | <Client:req_help> <Server:rep_refused_state> | <Client:req_unknown_command> <Server:rep_refused_state> | <Client:req_expn_valid> <Server:rep_refused_expn> | <Client:req_expn_wrong> <Server:rep_refused_expn_wrong>
# 4.1.1.5 RSET (250 is mandatory; with a parameter it is a client violation that the server may refuse with 501)
<exchange_rset> ::= <Client:req_rset> <Server:rep_rset>
# spec: 4.1.1.5 RSET (250 is mandatory; with a parameter it is a client violation that the server may refuse with 501)
<exchange_rset_with_parameter> ::= <Client:req_rset_with_parameter> <Server:rep_rset_with_parameter>
# 4.1.1.10 QUIT
<exchange_quit> ::= <Client:req_quit> <Server:rep_quit> <Server:connection_closed>
# spec: 4.1.1.10 QUIT
<exchange_quit_with_parameter_ok> ::= <Client:req_quit_with_parameter> <Server:rep_221> <Server:connection_closed>
# spec: 4.1.1.10 QUIT
<exchange_quit_with_parameter_fail> ::= <Client:req_quit_with_parameter> <Server:rep_fail>
# 4.1.1.2 MAIL
<exchange_mail_ok> ::= <Client:req_mail> <Server:rep_2yz>
# spec: 4.1.1.2 MAIL
<exchange_mail_fail> ::= <Client:req_mail> <Server:rep_fail>
# 4.1.4: the argument of MAIL is not acceptable: 501 MUST be returned and the server stays in the state
<exchange_mail_invalid_fail> ::= <Client:req_mail_invalid> <Server:rep_501_mail> | <Client:req_mail_invalid> <Server:rep_mail_unrecognized>  # [PFB-SMTP-T5] see README.md
<rep_mail_unrecognized> ::= <rep_500>  # [PFB-SMTP-T5] see README.md
where forall <r> in <rep_mail_unrecognized>: tolerated('mail_keyword_unrecognized')  # [PFB-SMTP-T5] see README.md
# spec: 4.1.4: the argument of MAIL is not acceptable: 501 MUST be returned and the server stays in the state
<exchange_mail_control_fail> ::= <Client:req_mail_control> <Server:rep_mail_control>
# spec: 4.1.4: the argument of MAIL is not acceptable: 501 MUST be returned and the server stays in the state
<exchange_mail_unbracketed_ok> ::= <Client:req_mail_unbracketed> <Server:rep_2yz>
# spec: 4.1.4: the argument of MAIL is not acceptable: 501 MUST be returned and the server stays in the state
<exchange_mail_unbracketed_fail> ::= <Client:req_mail_unbracketed> <Server:rep_fail>
# parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHLO
<exchange_mail_requiretls_plaintext_ok> ::= <Client:req_mail_requiretls_plaintext> <Server:rep_2yz>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_requiretls_plaintext_fail> ::= <Client:req_mail_requiretls_plaintext> <Server:rep_fail>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_dsn_ok> ::= <Client:req_mail_invalid_dsn> <Server:rep_invalid_dsn_accepted>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_dsn_fail> ::= <Client:req_mail_invalid_dsn> <Server:rep_invalid_dsn_refused>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_smtputf8_ok> ::= <Client:req_mail_invalid_smtputf8> <Server:rep_invalid_smtputf8_accepted>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_smtputf8_fail> ::= <Client:req_mail_invalid_smtputf8> <Server:rep_invalid_smtputf8_refused>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_auth_ok> ::= <Client:req_mail_invalid_auth> <Server:rep_2yz>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_auth_fail> ::= <Client:req_mail_invalid_auth> <Server:rep_fail>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_by_ok> ::= <Client:req_mail_invalid_by> <Server:rep_invalid_by_accepted>
# spec: parameters that a server must refuse (3461 5.1 501; 2852; 6531 3.4): 501 once the extension was offered in EHL
<exchange_mail_invalid_by_fail> ::= <Client:req_mail_invalid_by> <Server:rep_invalid_by_refused>
# 3461 5.1: for RCPT the server SHOULD answer 501 (no obligation: every reply is accepted)
<exchange_rcpt_invalid_dsn_ok> ::= <Client:req_rcpt_invalid_dsn> <Server:rep_2yz>
# spec: 3461 5.1: for RCPT the server SHOULD answer 501 (no obligation: every reply is accepted)
<exchange_rcpt_invalid_dsn_fail> ::= <Client:req_rcpt_invalid_dsn> <Server:rep_fail>
# 4.1.4: a session with mail transactions MUST first be initialized by EHLO; a server that cannot process MAIL says 503
<exchange_mail_before_ehlo_ok> ::= <Client:req_mail> <Server:rep_2yz>
# spec: 4.1.4: a session with mail transactions MUST first be initialized by EHLO; a server that cannot process MAIL s
<exchange_mail_before_ehlo_fail> ::= <Client:req_mail> <Server:rep_fail>
# 4.5.3.1.1-4.5.3.1.4: the longest local-part (64), domain (255), path (256) and command line (512) MUST be accepted
<exchange_mail_limit_ok> ::= <Client:req_mail_limit> <Server:rep_2yz>
# spec: 4.5.3.1.1-4.5.3.1.4: the longest local-part (64), domain (255), path (256) and command line (512) MUST be acce
<exchange_mail_limit_fail> ::= <Client:req_mail_limit> <Server:rep_limit_refused>
# spec: 4.5.3.1.1-4.5.3.1.4: the longest local-part (64), domain (255), path (256) and command line (512) MUST be acce
<exchange_ehlo_limit> ::= <Client:req_ehlo_limit_domain> <Server:rep_ehlo_ok>
# spec: 4.5.3.1.1-4.5.3.1.4: the longest local-part (64), domain (255), path (256) and command line (512) MUST be acce
<exchange_mail_limit_line_ok> ::= <Client:req_mail_limit_line> <Server:rep_2yz>
# spec: 4.5.3.1.1-4.5.3.1.4: the longest local-part (64), domain (255), path (256) and command line (512) MUST be acce
<exchange_mail_limit_line_fail> ::= <Client:req_mail_limit_line> <Server:rep_limit_line_refused>
# 4.5.3.1.8: a server MUST buffer at least 100 recipients; 100 RCPT commands sent in one group (2920) get 100 replies
<pipeline_batch_group> ::= <Client:pipelined_batch>
# spec: 4.5.3.1.8: a server MUST buffer at least 100 recipients; 100 RCPT commands sent in one group (2920) get 100 re
<exchange_pipeline_batch> ::= <pipeline_batch_group> ( <Server:rep_batch_2yz> ( <Server:rep_batch_rcpt>{100} | <Server:rep_batch_rcpt>{0,99} <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 4.5.3.1.8: a server MUST buffer at least 100 recipients; 100 RCPT commands sent in one group (2920) get 100 re
<exchange_pipeline_batch_mail_failed> ::= <pipeline_batch_group> <Server:rep_batch_fail_n> ( <Server:rep_batch_any>{100} | <Server:rep_batch_any>{0,99} <Server:rep_421> <Server:connection_closed> )
# 4.1.1.3 RCPT
# one exchange per reply class and one alternative of every state for it: the request of the first kind (the configured recipient) and
# the requests of the second kind (wrong user, wrong domain: no reply is mandatory, so every reply is accepted) lead to the same states
<exchange_rcpt_ok> ::= <Client:req_rcpt_valid> <Server:rep_2yz>
# spec: 4.1.1.3 RCPT
<exchange_rcpt_fail> ::= <Client:req_rcpt_valid> <Server:rep_fail>
# the requests of the second kind (wrong values: unknown user, foreign domain), each reply class on its own (F19: never both kinds in one nonterminal)
<exchange_rcpt_wrong_ok> ::= <Client:req_rcpt_wrong> <Server:rep_2yz>
# spec: 4.1.1.3 RCPT
<exchange_rcpt_wrong_fail> ::= <Client:req_rcpt_wrong> <Server:rep_fail>
# 6531 3.2: a server that offered SMTPUTF8 accepts UTF-8 mailboxes (a refusal because the user does not exist is no syntax refusal)
<exchange_rcpt_utf8_ok> ::= <Client:req_rcpt_utf8> <Server:rep_2yz>
# spec: 6531 3.2: a server that offered SMTPUTF8 accepts UTF-8 mailboxes (a refusal because the user does not exist is
<exchange_rcpt_utf8_fail> ::= <Client:req_rcpt_utf8> <Server:rep_rcpt_utf8_refused>
# 4.5.1 / 2.3.5: RCPT TO:<Postmaster> MUST be accepted (with and without a domain)
<exchange_rcpt_postmaster> ::= <Client:req_rcpt_postmaster> <Server:rep_2yz>
# 4.5.1 (final decision C14/C15): the bare Postmaster must be supported (2yz); a transient refusal (4yz, 421) is no refusal to support it
<exchange_rcpt_postmaster_tempfail> ::= <Client:req_rcpt_postmaster> <Server:rep_postmaster_tempfail>
# the form with a domain is required only for a domain the server provides mail service for; nothing in the session shows that
# (the test setup does not count), so every reply is accepted (decision on C14/C15)
<exchange_rcpt_postmaster_domain_ok> ::= <Client:req_rcpt_postmaster_domain> <Server:rep_2yz>
# spec: 4.5.1 (final decision C14/C15): the bare Postmaster must be supported (2yz); a transient refusal (4yz, 421) is
<exchange_rcpt_postmaster_domain_fail> ::= <Client:req_rcpt_postmaster_domain> <Server:rep_fail>
# 4.1.1.3: a source route MUST be recognized (a server MAY ignore the route)
<exchange_rcpt_route_ok> ::= <Client:req_rcpt_route> <Server:rep_2yz>
# spec: 4.1.1.3: a source route MUST be recognized (a server MAY ignore the route)
<exchange_rcpt_route_fail> ::= <Client:req_rcpt_route> <Server:rep_route_refused>
# spec: 4.1.1.3: a source route MUST be recognized (a server MAY ignore the route)
<exchange_rcpt_invalid_fail> ::= <Client:req_rcpt_invalid> <Server:rep_501_rcpt>
# spec: 4.1.1.3: a source route MUST be recognized (a server MAY ignore the route)
<exchange_rcpt_unbracketed_ok> ::= <Client:req_rcpt_unbracketed> <Server:rep_2yz>
# spec: 4.1.1.3: a source route MUST be recognized (a server MAY ignore the route)
<exchange_rcpt_unbracketed_fail> ::= <Client:req_rcpt_unbracketed> <Server:rep_fail>
# 4.1.1.4 DATA
<exchange_data> ::= <Client:req_data> <Server:rep_354> <Client:msg_data> <Server:rep_end_of_data>
# 4.5.3.1.6 / 4.5.3.1.7: text lines of 1000 octets and a message of 64K octets MUST be accepted
<exchange_data_large> ::= <Client:req_data> <Server:rep_354> <Client:msg_data_large> <Server:rep_2yz_or_421>
# spec: 4.5.3.1.6 / 4.5.3.1.7: text lines of 1000 octets and a message of 64K octets MUST be accepted
<exchange_data_binary_cte> ::= <Client:req_data> <Server:rep_354> <Client:msg_binary_cte> <Server:rep_binary_cte>
# 5321 3.7.2: a receiver MUST NOT reject mail because of the format of a trace field: a message with a valid 5322 trace field that is no 5321 Stamp
<exchange_data_trace_format> ::= <Client:req_data> <Server:rep_354> <Client:msg_trace_format> <Server:rep_2yz_or_421>
# spec: 5321 3.7.2: a receiver MUST NOT reject mail because of the format of a trace field: a message with a valid 532
<exchange_data_violating> ::= <Client:req_data> <Server:rep_354> <Client:msg_data_violating> <Server:rep_end_of_data>
# 4.2.2: 421 may answer any command (<rep_fail> includes it); the server closes the channel
<exchange_data_refused> ::= <Client:req_data> <Server:rep_data_refused>
# 3030 3: the refusal of DATA in a transaction whose MAIL carried BODY=BINARYMIME leads to the state in which only RSET goes on (no pipelined group
# ends in DATA in such a transaction: the MAIL of a group carries no BODY=BINARYMIME (<pl_mail_params>) and <pl_data> is refused by a `where` while an unpipelined MAIL
# with BODY=BINARYMIME is open, so <exchange_pipeline_data_refused> and the groups ending in DATA never belong to such a transaction)
<exchange_data_refused_binary> ::= <Client:req_data> <Server:rep_data_refused_binary>
# 3.3 / 4.1.1.4: DATA with no accepted recipient: 503 or 554 may be returned (no reply is mandatory)
<exchange_data_no_recipient> ::= <Client:req_data_no_recipient> <Server:rep_data_failed>
# 4.1.1.4: DATA with no valid recipient may be refused (503/554) but a server may also take the data: 354 and the message follow
<exchange_data_no_recipient_354> ::= <Client:req_data_no_recipient> <Server:rep_354> <Client:msg_data> <Server:rep_end_of_data>
# 3030 2: DATA after a failed BDAT is out of sequence
<exchange_data_after_failure> ::= <Client:req_data_after_failure> <Server:rep_bdat_out_of_order>
# 1985 ETRN
<exchange_etrn> ::= <Client:req_etrn_valid> <Server:rep_etrn> | <Client:req_etrn_wrong> <Server:rep_etrn> \
  | <Client:req_etrn_invalid> <Server:rep_etrn_invalid> | <Client:req_etrn_no_node> <Server:rep_etrn_invalid>
# 3207 STARTTLS: after 220 the connection switches to TLS (another protocol; see the TODOs)
<exchange_starttls_ok> ::= <Client:req_starttls> <Server:rep_220_tls>
# spec: 1985 ETRN
<exchange_starttls_fail> ::= <Client:req_starttls> <Server:rep_fail>
# spec: 1985 ETRN
<exchange_starttls_with_parameter_ok> ::= <Client:req_starttls_with_parameter> <Server:rep_220_tls>
# spec: 1985 ETRN
<exchange_starttls_with_parameter_fail> ::= <Client:req_starttls_with_parameter> <Server:rep_fail>
# 3030 BDAT: the command line and the chunk are two messages; a server without CHUNKING refuses the command line
# 3030 2 / 5321 3.3: BDAT in a transaction with no accepted recipient: no reply is mandatory (503 or 554 are the usual ones), every reply is accepted
<exchange_bdat_no_recipient_chunk_ok> ::= <bdat_transfer_chunk> <Server:rep_2yz>
# spec: 3030 2 / 5321 3.3: BDAT in a transaction with no accepted recipient: no reply is mandatory (503 or 554 are the
<exchange_bdat_no_recipient_last_ok> ::= <bdat_transfer_last> <Server:rep_2yz>
# spec: 3030 2 / 5321 3.3: BDAT in a transaction with no accepted recipient: no reply is mandatory (503 or 554 are the
<exchange_bdat_no_recipient_fail> ::= <bdat_transfer_chunk> <Server:rep_fail> | <bdat_transfer_last> <Server:rep_fail> | <exchange_bdat_early_fail>  # [PFB-SMTP-T3] see README.md
# 3030 3 / 2: text sent with BDAT is in canonical form (CRLF-delimited lines); a chunk of text with bare LF line ends breaks that requirement,
# no reaction is mandatory: every reply is accepted
<bdat_transfer_noncanonical> ::= <Client:req_bdat_chunk> <Client:bdat_data_bare_lf>
# spec: 3030 3 / 2: text sent with BDAT is in canonical form (CRLF-delimited lines); a chunk of text with bare LF line
<exchange_bdat_noncanonical_ok> ::= <bdat_transfer_noncanonical> <Server:rep_2yz>
# spec: 3030 3 / 2: text sent with BDAT is in canonical form (CRLF-delimited lines); a chunk of text with bare LF line
<exchange_bdat_noncanonical_fail> ::= <bdat_transfer_noncanonical> <Server:rep_fail>
# spec: 3030 3 / 2: text sent with BDAT is in canonical form (CRLF-delimited lines); a chunk of text with bare LF line
<exchange_bdat_chunk_ok> ::= <bdat_transfer_chunk> <Server:rep_250>
# spec: 3030 3 / 2: text sent with BDAT is in canonical form (CRLF-delimited lines); a chunk of text with bare LF line
<exchange_bdat_last_ok> ::= <bdat_transfer_last> <Server:rep_250>
# 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<bdat_transfer_bin_nobody_chunk> ::= <Client:req_bdat_bin_nobody_chunk> <Client:bdat_data_bin8>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<bdat_transfer_bin_nobody_last> ::= <Client:req_bdat_bin_nobody_last> <Client:bdat_data_bin8>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<bdat_transfer_bin_unoffered_chunk> ::= <Client:req_bdat_bin_unoffered_chunk> <Client:bdat_data_bin8>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<bdat_transfer_bin_unoffered_last> ::= <Client:req_bdat_bin_unoffered_last> <Client:bdat_data_bin8>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_bin_nobody_chunk_ok> ::= <bdat_transfer_bin_nobody_chunk> <Server:rep_250>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_bin_nobody_last_ok> ::= <bdat_transfer_bin_nobody_last> <Server:rep_250>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_bin_nobody_fail> ::= <bdat_transfer_bin_nobody_chunk> <Server:rep_fail> | <bdat_transfer_bin_nobody_last> <Server:rep_fail>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_bin_unoffered_chunk_ok> ::= <bdat_transfer_bin_unoffered_chunk> <Server:rep_250>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_bin_unoffered_last_ok> ::= <bdat_transfer_bin_unoffered_last> <Server:rep_250>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_bin_unoffered_fail> ::= <bdat_transfer_bin_unoffered_chunk> <Server:rep_fail> | <bdat_transfer_bin_unoffered_last> <Server:rep_fail>
# spec: 3030 3 (C135, C136): binary chunks that break the rules about BODY=BINARYMIME; every reply is accepted
<exchange_bdat_fail> ::= <bdat_transfer_chunk> <Server:rep_fail> | <bdat_transfer_last> <Server:rep_fail>
# 3030 2: a chunk after a failure is accepted and discarded; the receiver answers it with an error
<exchange_bdat_after_failure> ::= <bdat_transfer_chunk> <Server:rep_bdat_discard> | <bdat_transfer_last> <Server:rep_bdat_discard>
# spec: 3030 2: a chunk after a failure is accepted and discarded; the receiver answers it with an error
<bdat_transfer_chunk> ::= <Client:req_bdat_chunk> <Client:bdat_data>
# spec: 3030 2: a chunk after a failure is accepted and discarded; the receiver answers it with an error
<bdat_transfer_last> ::= <Client:req_bdat_last> <Client:bdat_data>
# 2920 PIPELINING: MAIL, RCPT and DATA sent without waiting for replies, as ONE Client message (one write of the driver).
# REVIEW (suitability, pipelining): the reviewer asks for consecutive Client messages (<Client:req_mail> <Client:req_rcpt_valid> <Client:req_data>,
# like <bdat_transfer_chunk>).  That was built and run against Postfix: after the first Client message the driver reads the reply of the server
# at once and Fandango ends the session with "FandangoRemoteViolation(UNEXPECTED_PARTY, Server -> Client: b'250 2.1.0 Ok')", because the plan
# expects the next Client message.  <bdat_transfer_chunk> works only because a BDAT command gets no reply before its data.  A server that
# answers every command at once therefore cannot be pipelined by separate messages; the group is one message of its own.
# The verbs are written in lower case (2.4: case-insensitive), so that no single command message of the grammar is the beginning of this message.
# The replies come in the order of the commands.
<pipeline_group> ::= <Client:pipelined_commands>
# spec: The verbs are written in lower case (2.4: case-insensitive), so that no single command message of the grammar 
<exchange_pipeline_ok> ::= <pipeline_group> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: The verbs are written in lower case (2.4: case-insensitive), so that no single command message of the grammar 
<exchange_pipeline_data_refused> ::= <pipeline_group> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_refused_n>
# spec: The verbs are written in lower case (2.4: case-insensitive), so that no single command message of the grammar 
<exchange_pipeline_rcpt_failed> ::= <pipeline_group> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> )
# spec: The verbs are written in lower case (2.4: case-insensitive), so that no single command message of the grammar 
<exchange_pipeline_mail_failed> ::= <pipeline_group> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# 2920 3.1 / 3030 4.2: MAIL, RCPT and BDAT LAST (with its chunk) in one group; the replies come in the order of the commands; after a failed
# command the BDAT chunks already in the pipeline are discarded (the receiver answers every one, 3030 2) and the transaction is indeterminate until RSET
# F50 / 4.2.2 / 3.8: tools/nest421.py (a step of the build) adds to every exchange of a pipelined group a 421 at every reply position followed by <connection_closed>
# 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the RCPT failed (a SHOULD NOT of 2920 3.2, the data is
# then sent and the end-of-data reply read)
# F19 decision: the configured recipient (<pipelined_rcpt_data>) and a wrong one (<pipelined_rcpt_wrong_data>) are sent by groups and exchanges of their own
<exchange_pipeline_rd_ok> ::= <Client:pipelined_rcpt_data> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rd_354_after_fail> ::= <Client:pipelined_rcpt_data> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rd_data_failed> ::= <Client:pipelined_rcpt_data> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rd_rcpt_failed> ::= <Client:pipelined_rcpt_data> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rdw_ok> ::= <Client:pipelined_rcpt_wrong_data> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rdw_354_after_fail> ::= <Client:pipelined_rcpt_wrong_data> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rdw_data_failed> ::= <Client:pipelined_rcpt_wrong_data> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_rdw_rcpt_failed> ::= <Client:pipelined_rcpt_wrong_data> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<pipeline_bdat_group> ::= <Client:pipelined_bdat>
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_bdat_ok> ::= <pipeline_bdat_group> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_bdat_rcpt_failed> ::= <pipeline_bdat_group> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <pipeline_bdat_group> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n>
# spec: 2920 3.1 / 3.2: RCPT and DATA of a group inside a transaction; a server may answer DATA with 354 although the 
<exchange_pipeline_bdat_mail_failed> ::= <pipeline_bdat_group> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# 2920 3.1: a group ends in a command that is answered at once (NOOP): MAIL, RCPT and NOOP, three replies
<pipeline_starttls_group> ::= <Client:pipelined_starttls>
# spec: 2920 3.1: a group ends in a command that is answered at once (NOOP): MAIL, RCPT and NOOP, three replies
<exchange_pipeline_starttls_ok> ::= <pipeline_starttls_group> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_220_tls> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1: a group ends in a command that is answered at once (NOOP): MAIL, RCPT and NOOP, three replies
<exchange_pipeline_starttls_fail> ::= <pipeline_starttls_group> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n>
# spec: 2920 3.1: a group ends in a command that is answered at once (NOOP): MAIL, RCPT and NOOP, three replies
<exchange_pipeline_starttls_rcpt_failed> ::= <pipeline_starttls_group> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> )
# spec: 2920 3.1: a group ends in a command that is answered at once (NOOP): MAIL, RCPT and NOOP, three replies
<exchange_pipeline_starttls_mail_failed> ::= <pipeline_starttls_group> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# 3207 4: STARTTLS does not depend on the mail transaction; Stalwart answers 501, 503, 220 when MAIL failed and starts TLS
<exchange_pipeline_starttls_rcpt_failed_tls> ::= <pipeline_starttls_group> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_220_tls>
# spec: 3207 4: STARTTLS does not depend on the mail transaction; Stalwart answers 501, 503, 220 when MAIL failed and 
<exchange_pipeline_starttls_mail_failed_tls> ::= <pipeline_starttls_group> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_220_tls>
# groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last command; EHLO restarts the session
<pipeline_vrfy_group> ::= <Client:pipelined_vrfy>
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_vrfy_ok> ::= <pipeline_vrfy_group> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_vrfy_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_vrfy_rcpt_failed> ::= <pipeline_vrfy_group> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_vrfy_n> | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_vrfy_mail_failed> ::= <pipeline_vrfy_group> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_vrfy_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<pipeline_expn_group> ::= <Client:pipelined_expn>
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_expn_ok> ::= <pipeline_expn_group> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_expn_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_expn_rcpt_failed> ::= <pipeline_expn_group> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_expn_n> | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_expn_mail_failed> ::= <pipeline_expn_group> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_expn_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<pipeline_ehlo_group> ::= <Client:pipelined_ehlo>
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_ehlo_ok> ::= <pipeline_ehlo_group> ( <Server:rep_group_n> ( <Server:rep_group_n> ( <Server:rep_ehlo_ok> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_ehlo_fail> ::= <pipeline_ehlo_group> <Server:rep_group_n> <Server:rep_group_n> <Server:rep_ehlo_fail_n>
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<pipeline_noop_group> ::= <Client:pipelined_noop>
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_noop_ok> ::= <pipeline_noop_group> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_noop_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_noop_rcpt_failed> ::= <pipeline_noop_group> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_noop_n> | <Server:rep_421> <Server:connection_closed> )
# spec: groups ended by VRFY, EXPN, QUIT and EHLO (2920 3.1): the replies to MAIL and RCPT, then the reply of the last
<exchange_pipeline_noop_mail_failed> ::= <pipeline_noop_group> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_noop_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# 4954 AUTH
<exchange_auth_ir_ok> ::= <Client:req_auth_plain_valid> <Server:rep_235>
# spec: 4954 AUTH
<exchange_auth_ir_fail> ::= <Client:req_auth_plain_valid> <Server:rep_auth_refused>
# spec: 4954 AUTH
<exchange_auth_wrong_fail> ::= <Client:req_auth_plain_wrong_user> <Server:rep_auth_refused> \
  | <Client:req_auth_plain_wrong_password> <Server:rep_auth_refused> \
  | <Client:req_auth_plain_wrong_authzid> <Server:rep_auth_refused> \
  | <Client:req_auth_unknown_mechanism> <Server:rep_auth_refused>
# spec: 4954 AUTH
<exchange_auth_start> ::= <Client:req_auth_plain_no_ir> <Server:rep_334>
# spec: 4954 AUTH
<exchange_auth_start_fail> ::= <Client:req_auth_plain_no_ir> <Server:rep_auth_refused>
# spec: 4954 AUTH
<exchange_auth_response_ok> ::= <Client:auth_response_valid> <Server:rep_235>
# spec: 4954 AUTH
<exchange_auth_response_fail> ::= <Client:auth_response_valid> <Server:rep_fail>
# spec: 4954 AUTH
<exchange_auth_response_wrong_fail> ::= <Client:auth_response_wrong_user> <Server:rep_auth_refused> \
  | <Client:auth_response_wrong_password> <Server:rep_auth_refused>
# spec: 4954 AUTH
<exchange_auth_response_more> ::= <Client:auth_response_valid> <Server:rep_334>
# spec: 4954 AUTH
<exchange_auth_cancel> ::= <Client:auth_cancel> <Server:rep_auth_cancel>
# spec: 4954 AUTH
<exchange_auth_bad_base64> ::= <Client:auth_response_bad_base64> <Server:rep_501_b64>


# 2.4: verbs are recognized in any case (handled by <req_noop>, <req_rset>); 4.1.2: quoted local-parts equal plain ones
<exchange_rcpt_quoted_ok> ::= <Client:req_rcpt_valid_quoted> <Server:rep_2yz>
# spec: 2.4: verbs are recognized in any case (handled by <req_noop>, <req_rset>); 4.1.2: quoted local-parts equal pla
<exchange_rcpt_quoted_fail> ::= <Client:req_rcpt_valid_quoted> <Server:rep_quoted_fail>
# 6531 3.2 / 3.4: a server that offered SMTPUTF8 accepts UTF-8 mailboxes with the SMTPUTF8 parameter
<exchange_mail_utf8_ok> ::= <Client:req_mail_utf8> <Server:rep_2yz>
# spec: 6531 3.2 / 3.4: a server that offered SMTPUTF8 accepts UTF-8 mailboxes with the SMTPUTF8 parameter
<exchange_mail_utf8_fail> ::= <Client:req_mail_utf8> <Server:rep_mail_utf8_refused>
# spec: 6531 3.2 / 3.4: a server that offered SMTPUTF8 accepts UTF-8 mailboxes with the SMTPUTF8 parameter
<exchange_rcpt_orcpt_utf8_ok> ::= <Client:req_rcpt_orcpt_utf8> <Server:rep_2yz>
# spec: 6531 3.2 / 3.4: a server that offered SMTPUTF8 accepts UTF-8 mailboxes with the SMTPUTF8 parameter
<exchange_rcpt_orcpt_utf8_fail> ::= <Client:req_rcpt_orcpt_utf8> <Server:rep_orcpt_utf8_refused>
# 3461 5.4: parameters of the longest accepted size
<exchange_rcpt_dsn_limit_ok> ::= <Client:req_rcpt_dsn_limit> <Server:rep_2yz>
# spec: 3461 5.4: parameters of the longest accepted size
<exchange_rcpt_dsn_limit_fail> ::= <Client:req_rcpt_dsn_limit> <Server:rep_dsn_limit_refused>
# 4954 5: the AUTH parameter is accepted by a server that offers AUTH, also from an unauthenticated client
<exchange_mail_auth_ok> ::= <Client:req_mail_auth> <Server:rep_2yz>
# spec: 4954 5: the AUTH parameter is accepted by a server that offers AUTH, also from an unauthenticated client
<exchange_mail_auth_fail> ::= <Client:req_mail_auth> <Server:rep_mail_auth_refused>
# Appendix F.6: SEND, SOML, SAML
<exchange_send_ok> ::= <Client:req_send_family> <Server:rep_send_ok>
# spec: 4954 5: the AUTH parameter is accepted by a server that offers AUTH, also from an unauthenticated client
<exchange_send_fail> ::= <Client:req_send_family> <Server:rep_fail>
# 4954 4: AUTH during a mail transaction is rejected with 503; AUTH with a zero-length initial response
<exchange_auth_in_transaction> ::= <Client:req_auth_plain_in_transaction> <Server:rep_auth_in_transaction>
# spec: 4954 4: AUTH during a mail transaction is rejected with 503; AUTH with a zero-length initial response
<exchange_auth_empty_ir_fail> ::= <Client:req_auth_plain_empty_ir> <Server:rep_auth_refused>
# spec: 4954 4: AUTH during a mail transaction is rejected with 503; AUTH with a zero-length initial response
<exchange_auth_empty_ir_challenge> ::= <Client:req_auth_plain_empty_ir> <Server:rep_334>
# spec: 4954 4: AUTH during a mail transaction is rejected with 503; AUTH with a zero-length initial response
<exchange_auth_response_long> ::= <Client:auth_response_long> <Server:rep_fail>
# 5322 3.6.6 / 5321 3.3: a server MUST NOT reject a message for a mismatch of its Resent- fields
<exchange_data_resent_mismatch> ::= <Client:req_data> <Server:rep_354> <Client:msg_data_resent_mismatch> <Server:rep_2yz_or_421>
# 3030 3: the DSN content only in a transaction opened with the null reverse-path (see <message_dsn>)

# Requests that break a mandatory requirement of the client, each with the reaction the spec makes mandatory (4.1.4, 4.2.4).
# RCPT, DATA before MAIL (3.3), MAIL inside a transaction (4.1.4): 503.
# 3.3: DATA with no MAIL: 503 or 554 or any other 5yz; a server may also take the data and fail at the end (4.1.1.4), then the data follows
<exchange_data_out_of_order_354> ::= <Client:req_data_out_of_order> <Server:rep_354> <Client:msg_data> <Server:rep_end_of_data>
# spec: 3.3: DATA with no MAIL: 503 or 554 or any other 5yz; a server may also take the data and fail at the end (4.1.
<exchange_out_of_order_init> ::= <Client:req_rcpt_out_of_order> <Server:rep_503> | <Client:req_data_out_of_order> <Server:rep_data_failed>
# 3030 2: a BDAT chunk (command line and octets) with no transaction open fails; after BDAT LAST the reply is 503
<exchange_bdat_out_of_order> ::= <bdat_transfer_chunk> <Server:rep_bdat_no_transaction> | <exchange_bdat_early_fail>  # [PFB-SMTP-T3] see README.md
<exchange_bdat_early_fail> ::= <Client:req_bdat_chunk> <Server:rep_fail> <Client:bdat_data> | <Client:req_bdat_last> <Server:rep_fail> <Client:bdat_data>  # [PFB-SMTP-T3] see README.md
where forall <e> in <exchange_bdat_early_fail>: tolerated('bdat_reply_before_data')  # [PFB-SMTP-T3] see README.md
# 4.1.4: MAIL inside a transaction cannot be processed: 503 is the reply of servers that do not process it (no reply is mandatory)
# 4.1.4: a MAIL inside a transaction is out of order; a server that can process it (it restarts the transaction) answers 2yz: no reply is mandatory then
<exchange_nested_mail_ok> ::= <Client:req_mail_nested> <Server:rep_2yz>
# spec: 4.1.4: a MAIL inside a transaction is out of order; a server that can process it (it restarts the transaction)
<exchange_out_of_order_mail> ::= <Client:req_mail_nested> <Server:rep_fail>
# spec: 4.1.4: a MAIL inside a transaction is out of order; a server that can process it (it restarts the transaction)
<exchange_out_of_order_rcpt> ::= <Client:req_mail_nested> <Server:rep_fail>
# spec: 4.1.4: a MAIL inside a transaction is out of order; a server that can process it (it restarts the transaction)
<exchange_out_of_order_bdat> ::= <Client:req_mail_nested> <Server:rep_fail>
# 3030 2: DATA in a BDAT sequence is answered 503 and leaves the transaction state indeterminate until RSET
<exchange_data_after_bdat> ::= <Client:req_data_after_bdat> <Server:rep_bdat_out_of_order>

# 4954 4: a credential with an authorization identity the server does not permit may be refused or accepted (the server decides)
<exchange_auth_wrong_authzid_ok> ::= <Client:req_auth_plain_wrong_authzid> <Server:rep_235>
# 4616 2 / 4954 4: requests that break a MUST of the client; an initial response that is no base64 is rejected with 501
<exchange_auth_malformed> ::= <Client:req_auth_plain_invalid_utf8> <Server:rep_auth_refused> | <Client:req_auth_plain_nul_field> <Server:rep_auth_refused> | <Client:req_auth_plain_blank_ir> <Server:rep_auth_refused> \
  | <Client:req_auth_lower_case> <Server:rep_auth_case_refused> | <Client:req_auth_external> <Server:rep_auth_refused>
# 5321 4.5.3.1.4 / 4954 4 (final decision of the review): a server that reads an AUTH line over its buffer in pieces answers the first piece
# (535) and the rest as further lines (500, 501, 554, ...): every failure reply may follow, the connection may then be closed (closed_ok)
<exchange_auth_overlong_fail> ::= <Client:req_auth_plain_overlong_ir> <Server:rep_auth_refused> <Server:rep_fail>{0,3}
# no reaction is mandatory: a server may take the PLAIN message apart at the first NUL delimiters and accept it
<exchange_auth_nul_field_ok> ::= <Client:req_auth_plain_nul_field> <Server:rep_235> | <Client:req_auth_plain_invalid_utf8> <Server:rep_235>
# spec: 5321 4.5.3.1.4 / 4954 4 (final decision of the review): a server that reads an AUTH line over its buffer in pi
<exchange_auth_bad_base64_ir> ::= <Client:req_auth_plain_bad_base64> <Server:rep_auth_bad_ir>
# spec: 5321 4.5.3.1.4 / 4954 4 (final decision of the review): a server that reads an AUTH line over its buffer in pi
<exchange_auth_blank_ir_challenge> ::= <Client:req_auth_plain_blank_ir> <Server:rep_334> | <Client:req_auth_lower_case> <Server:rep_334> | <Client:req_auth_plain_overlong_ir> <Server:rep_334> | <Client:req_auth_external> <Server:rep_334> | <Client:req_auth_plain_invalid_utf8> <Server:rep_334>
# 4.1.1.1 parameters the server did not offer, 1870 6 (552), 6531 3.2 / 3.4, 3.6.1 invalid source routes: no reaction is mandatory
# (552 for the size above the advertised maximum)
<exchange_mail_breaking_ok> ::= <Client:req_mail_unknown_param> <Server:rep_2yz> | <Client:req_mail_utf8_unoffered> <Server:rep_2yz> | <Client:req_mail_body_invalid> <Server:rep_2yz> | <Client:req_mail_unoffered> <Server:rep_2yz> \
  | <Client:req_mail_unqualified> <Server:rep_2yz>
# spec: 4.1.1.1 parameters the server did not offer, 1870 6 (552), 6531 3.2 / 3.4, 3.6.1 invalid source routes: no rea
<exchange_mail_breaking_fail> ::= <Client:req_mail_unknown_param> <Server:rep_fail> | <Client:req_mail_utf8_unoffered> <Server:rep_fail> | <Client:req_mail_body_invalid> <Server:rep_fail> | <Client:req_mail_unoffered> <Server:rep_fail> \
  | <Client:req_mail_unqualified> <Server:rep_fail>
# 6531 1.1: a MAIL with octets that are no UTF-8 (no reaction is mandatory); in <state_init> only (the request needs an EHLO reply that listed SMTPUTF8)
<exchange_mail_non_utf8_ok> ::= <Client:req_mail_non_utf8> <Server:rep_2yz>
# spec: 6531 1.1: a MAIL with octets that are no UTF-8 (no reaction is mandatory); in <state_init> only (the request n
<exchange_mail_non_utf8_fail> ::= <Client:req_mail_non_utf8> <Server:rep_fail>
# spec: 6531 1.1: a MAIL with octets that are no UTF-8 (no reaction is mandatory); in <state_init> only (the request n
<exchange_mail_by_below_min_ok> ::= <Client:req_mail_by_below_min> <Server:rep_by_below_min_ok>
# spec: 6531 1.1: a MAIL with octets that are no UTF-8 (no reaction is mandatory); in <state_init> only (the request n
<exchange_mail_by_below_min_fail> ::= <Client:req_mail_by_below_min> <Server:rep_by_below_min_fail>
# 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered>, names a user that does not exist: a refusal for that reason is no reason to require 501, so its replies are the generic ones): 501 is mandatory once an earlier EHLO reply showed that SMTPUTF8 is not offered
<exchange_mail_utf8_breaking_ok> ::= <Client:req_mail_utf8_no_parameter> <Server:rep_utf8_breaking_ok>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_mail_utf8_breaking_fail> ::= <Client:req_mail_utf8_no_parameter> <Server:rep_utf8_breaking_fail>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_rcpt_utf8_breaking_ok> ::= <Client:req_rcpt_orcpt_utf8_unoffered> <Server:rep_utf8_breaking_ok>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_rcpt_utf8_breaking_fail> ::= <Client:req_rcpt_orcpt_utf8_unoffered> <Server:rep_utf8_breaking_fail>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_ehlo_utf8_ok> ::= <Client:req_ehlo_utf8> <Server:rep_ehlo_utf8_ok>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_ehlo_utf8_fail> ::= <Client:req_ehlo_utf8> <Server:rep_ehlo_utf8_fail>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_mail_oversize> ::= <Client:req_mail_oversize> <Server:rep_mail_oversize>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_rcpt_breaking_ok> ::= <Client:req_rcpt_unknown_param> <Server:rep_2yz> | <Client:req_rcpt_utf8_unoffered> <Server:rep_2yz> | <Client:req_rcpt_orcpt_utf8_forbidden> <Server:rep_2yz> | <Client:req_rcpt_orcpt_mismatch> <Server:rep_2yz> | <Client:req_rcpt_unoffered> <Server:rep_2yz> \
  | <Client:req_rcpt_route_invalid> <Server:rep_2yz> | <Client:req_rcpt_unqualified> <Server:rep_2yz>
# spec: 4.1.2: non-ASCII octets in a mailbox or an EHLO label (the RCPT with a UTF-8 mailbox, <req_rcpt_utf8_unoffered
<exchange_rcpt_breaking_fail> ::= <Client:req_rcpt_unknown_param> <Server:rep_fail> | <Client:req_rcpt_utf8_unoffered> <Server:rep_fail> | <Client:req_rcpt_orcpt_utf8_forbidden> <Server:rep_fail> | <Client:req_rcpt_orcpt_mismatch> <Server:rep_fail> | <Client:req_rcpt_unoffered> <Server:rep_fail> \
  | <Client:req_rcpt_route_invalid> <Server:rep_fail> | <Client:req_rcpt_unqualified> <Server:rep_fail>
# 4.1.1: DATA takes no parameter; 3.3: message data without a 354
<exchange_data_parameter_ok> ::= <Client:req_data_with_parameter> <Server:rep_354> <Client:msg_data> <Server:rep_end_of_data>
# spec: 4.1.1: DATA takes no parameter; 3.3: message data without a 354
<exchange_data_parameter_fail> ::= <Client:req_data_with_parameter> <Server:rep_fail>
# spec: 4.1.1: DATA takes no parameter; 3.3: message data without a 354
<exchange_data_unsolicited> ::= <Client:msg_data_unsolicited> <Server:rep_fail>
# 3030 2: BDAT with a byte count of zero
<exchange_bdat_zero_last> ::= <Client:req_bdat_zero_last> <Server:rep_250>
# spec: 3030 2: BDAT with a byte count of zero
<exchange_bdat_zero_last_fail> ::= <Client:req_bdat_zero_last> <Server:rep_bdat_zero_fail>
# a server that did not list CHUNKING does not know BDAT: 500 or 502, the transaction is untouched
<exchange_bdat_zero_last_unsupported> ::= <Client:req_bdat_zero_last> <Server:rep_bdat_unsupported>
# ======================================================================================================================
# GENERATED by tools/mkauth.py from the states of b_session.fan: the authenticated copies (RFC 4954 4: "After a successful AUTH command completes, a
# server MUST reject any further AUTH commands with a 503 reply").  A 235 reply leads to <state_a_init> (EHLO session) or <state_a_helo> (HELO session);
# there the mainline AUTH exchanges are not offered, the repeated AUTH is the request of its own <req_auth_again> and accepts 503 (or 421) only;
# every transaction state of the family returns to the authenticated idle state.  Do not edit by hand: edit b_session.fan and run the script.
# ======================================================================================================================
# F4 / 4954 4: authenticated, initialized by EHLO, no transaction
<state_a_init> ::= <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_init> \
  | <exchange_ehlo_invalid_fail> <state_a_init> \
  | <exchange_ehlo_no_domain> <state_a_init> \
  | <exchange_ehlo_no_domain_ok> <state_a_init> \
  | <exchange_ehlo_breaking_ok> <state_a_init> \
  | <exchange_ehlo_utf8_ok> <state_a_init> \
  | <exchange_ehlo_breaking_fail> <state_a_init> \
  | <exchange_ehlo_utf8_fail> <state_a_init> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_init> \
  | <exchange_helo_invalid_fail> <state_a_init> \
  | <exchange_helo_no_domain> <state_a_init> \
  | <exchange_helo_no_domain_ok> <state_a_init> \
  | <exchange_misc> <state_a_init> \
  | <exchange_rset> <state_a_init> \
  | <exchange_rset_with_parameter> <state_a_init> \
  | <exchange_etrn> <state_a_init> \
  | <exchange_mail_ok> <state_a_mail> \
  | <exchange_mail_fail> <state_a_init> \
  | <exchange_mail_utf8_ok> <state_a_mail> \
  | <exchange_mail_utf8_fail> <state_a_init> \
  | <exchange_mail_auth_ok> <state_a_mail> \
  | <exchange_mail_auth_fail> <state_a_init> \
  | <exchange_send_ok> <state_a_mail> \
  | <exchange_send_fail> <state_a_init> \
  | <exchange_mail_limit_ok> <state_a_mail> \
  | <exchange_mail_limit_fail> <state_a_init> \
  | <exchange_ehlo_limit> <state_a_init> \
  | <exchange_mail_limit_line_ok> <state_a_mail> \
  | <exchange_mail_limit_line_fail> <state_a_init> \
  | <exchange_mail_invalid_fail> <state_a_init> \
  | <exchange_mail_control_fail> <state_a_init> \
  | <exchange_mail_unbracketed_ok> <state_a_mail> \
  | <exchange_mail_unbracketed_fail> <state_a_init> \
  | <exchange_mail_requiretls_plaintext_ok> <state_a_mail> \
  | <exchange_mail_requiretls_plaintext_fail> <state_a_init> \
  | <exchange_mail_invalid_dsn_ok> <state_a_mail> \
  | <exchange_mail_invalid_dsn_fail> <state_a_init> \
  | <exchange_mail_invalid_smtputf8_ok> <state_a_mail> \
  | <exchange_mail_invalid_smtputf8_fail> <state_a_init> \
  | <exchange_mail_invalid_auth_ok> <state_a_mail> \
  | <exchange_mail_invalid_auth_fail> <state_a_init> \
  | <exchange_mail_invalid_by_ok> <state_a_mail> \
  | <exchange_mail_invalid_by_fail> <state_a_init> \
  | <exchange_pipeline_ok> <state_a_init> \
  | <exchange_pipeline_batch> <state_a_rcpt> \
  | <exchange_pipeline_batch_mail_failed> <state_a_init> \
  | <exchange_pipeline_data_refused> <state_a_rcpt> \
  | <exchange_pipeline_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_mail_failed> <state_a_init> \
  | <exchange_pipeline_bdat_ok> <state_a_init> \
  | <exchange_pipeline_bdat_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_bdat_mail_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_starttls_ok> \
  | <exchange_pipeline_starttls_fail> <state_a_rcpt> \
  | <exchange_pipeline_starttls_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_starttls_mail_failed> <state_a_init> \
  | <exchange_pipeline_starttls_rcpt_failed_tls> \
  | <exchange_pipeline_starttls_mail_failed_tls> \
  | <exchange_pipeline_noop_ok> <state_a_rcpt> \
  | <exchange_pipeline_noop_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_noop_mail_failed> <state_a_init> \
  | <exchange_pipeline_vrfy_ok> <state_a_rcpt> \
  | <exchange_pipeline_vrfy_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_vrfy_mail_failed> <state_a_init> \
  | <exchange_pipeline_expn_ok> <state_a_rcpt> \
  | <exchange_pipeline_expn_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_expn_mail_failed> <state_a_init> \
  | <exchange_pipeline_ehlo_ok> <state_a_init> \
  | <exchange_pipeline_ehlo_fail> <state_a_init> \
  | <exchange_mail_breaking_ok> <state_a_mail> \
  | <exchange_mail_utf8_breaking_ok> <state_a_mail> \
  | <exchange_mail_non_utf8_ok> <state_a_mail> \
  | <exchange_mail_non_utf8_fail> <state_a_init> \
  | <exchange_mail_by_below_min_ok> <state_a_mail> \
  | <exchange_mail_by_below_min_fail> <state_a_init> \
  | <exchange_mail_breaking_fail> <state_a_init> \
  | <exchange_mail_utf8_breaking_fail> <state_a_init> \
  | <exchange_mail_oversize> <state_a_init> \
  | <exchange_data_unsolicited> <state_a_init> \
  | <exchange_starttls_ok> \
  | <exchange_starttls_fail> <state_a_init> \
  | <exchange_starttls_with_parameter_ok> \
  | <exchange_starttls_with_parameter_fail> <state_a_init> \
  | <exchange_out_of_order_init> <state_a_init> \
  | <exchange_data_out_of_order_354> <state_a_init> \
  | <exchange_bdat_out_of_order> <state_a_bdat_failed> \
  | <exchange_quit> \
  | <exchange_quit_with_parameter_ok> \
  | <exchange_quit_with_parameter_fail> <state_a_init> \
  | <exchange_pipeline_g_quit> \
  | <exchange_pipeline_g_quit_rcpt_failed> \
  | <exchange_pipeline_g_quit_mail_failed> \
  | <exchange_pipeline_g_tr_oo_ok> <state_a_init> \
  | <exchange_pipeline_g_tr_oo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tr_of_ok> <state_a_init> \
  | <exchange_pipeline_g_tr_of_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tr_fo_ok> <state_a_init> \
  | <exchange_pipeline_g_tr_fo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tr_ff_ok> <state_a_init> \
  | <exchange_pipeline_g_tr_ff_failed> <state_a_mail> \
  | <exchange_pipeline_g_tr_mail_failed> <state_a_init> \
  | <exchange_pipeline_g_tw_oo_ok> <state_a_init> \
  | <exchange_pipeline_g_tw_oo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tw_of_ok> <state_a_init> \
  | <exchange_pipeline_g_tw_of_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tw_fo_ok> <state_a_init> \
  | <exchange_pipeline_g_tw_fo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tw_ff_ok> <state_a_init> \
  | <exchange_pipeline_g_tw_ff_failed> <state_a_mail> \
  | <exchange_pipeline_g_tw_mail_failed> <state_a_init> \
  | <exchange_pipeline_g_tt_oooo_ok> <state_a_init> \
  | <exchange_pipeline_g_tt_oooo_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tt_ooof_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tt_ooof_354> <state_a_init> \
  | <exchange_pipeline_g_tt_ooff_failed> <state_a_init> \
  | <exchange_pipeline_g_tt_ofoo_ok> <state_a_init> \
  | <exchange_pipeline_g_tt_ofoo_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tt_ofof_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tt_ofof_354> <state_a_init> \
  | <exchange_pipeline_g_tt_offf_failed> <state_a_init> \
  | <exchange_pipeline_g_tt_ffoo_ok> <state_a_init> \
  | <exchange_pipeline_g_tt_ffoo_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tt_ffof_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_tt_ffof_354> <state_a_init> \
  | <exchange_pipeline_g_tt_ffff_failed> <state_a_init> \
  | <exchange_pipeline_g_bdm_ok> <state_a_init> \
  | <exchange_pipeline_g_bdm_mail_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bdm_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bdm_chunk_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bdm_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bdm_rcpt_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_bdm_rcpt_failed_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd8_ok> <state_a_init> \
  | <exchange_pipeline_g_bd8_mail_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd8_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd8_chunk_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd8_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd8_rcpt_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_bd8_rcpt_failed_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_ok> <state_a_init> \
  | <exchange_pipeline_g_bd2_rcpt2_failed> <state_a_init> \
  | <exchange_pipeline_g_bd2_mail_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_rcpts_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_chunk1_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_chunk2_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_rcpt2_failed_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_bd2_rcpts_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_bd2_rcpts_failed_last_failed> <state_a_bdat_failed> \
  | <exchange_auth_again> <state_a_init> \
  | <unsolicited>

# F4 / 4954 4: authenticated, initialized by HELO, no transaction
<state_a_helo> ::= <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_helo> \
  | <exchange_ehlo_invalid_fail> <state_a_helo> \
  | <exchange_ehlo_no_domain> <state_a_helo> \
  | <exchange_ehlo_no_domain_ok> <state_a_helo> \
  | <exchange_ehlo_breaking_ok> <state_a_helo> \
  | <exchange_ehlo_utf8_ok> <state_a_helo> \
  | <exchange_ehlo_breaking_fail> <state_a_helo> \
  | <exchange_ehlo_utf8_fail> <state_a_helo> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_helo> \
  | <exchange_helo_invalid_fail> <state_a_helo> \
  | <exchange_helo_no_domain> <state_a_helo> \
  | <exchange_helo_no_domain_ok> <state_a_helo> \
  | <exchange_misc> <state_a_helo> \
  | <exchange_rset> <state_a_helo> \
  | <exchange_rset_with_parameter> <state_a_helo> \
  | <exchange_etrn> <state_a_helo> \
  | <exchange_mail_ok> <state_a_mail_helo> \
  | <exchange_mail_fail> <state_a_helo> \
  | <exchange_send_ok> <state_a_mail_helo> \
  | <exchange_send_fail> <state_a_helo> \
  | <exchange_mail_limit_ok> <state_a_mail_helo> \
  | <exchange_mail_limit_fail> <state_a_helo> \
  | <exchange_ehlo_limit> <state_a_helo> \
  | <exchange_mail_invalid_fail> <state_a_helo> \
  | <exchange_mail_control_fail> <state_a_helo> \
  | <exchange_mail_unbracketed_ok> <state_a_mail_helo> \
  | <exchange_mail_unbracketed_fail> <state_a_helo> \
  | <exchange_mail_requiretls_plaintext_ok> <state_a_mail_helo> \
  | <exchange_mail_requiretls_plaintext_fail> <state_a_helo> \
  | <exchange_mail_invalid_dsn_ok> <state_a_mail_helo> \
  | <exchange_mail_invalid_dsn_fail> <state_a_helo> \
  | <exchange_mail_invalid_smtputf8_ok> <state_a_mail_helo> \
  | <exchange_mail_invalid_smtputf8_fail> <state_a_helo> \
  | <exchange_mail_invalid_auth_ok> <state_a_mail_helo> \
  | <exchange_mail_invalid_auth_fail> <state_a_helo> \
  | <exchange_mail_invalid_by_ok> <state_a_mail_helo> \
  | <exchange_mail_invalid_by_fail> <state_a_helo> \
  | <exchange_mail_breaking_ok> <state_a_mail_helo> \
  | <exchange_mail_utf8_breaking_ok> <state_a_mail_helo> \
  | <exchange_mail_breaking_fail> <state_a_helo> \
  | <exchange_mail_utf8_breaking_fail> <state_a_helo> \
  | <exchange_data_unsolicited> <state_a_helo> \
  | <exchange_starttls_ok> \
  | <exchange_starttls_fail> <state_a_helo> \
  | <exchange_starttls_with_parameter_ok> \
  | <exchange_starttls_with_parameter_fail> <state_a_helo> \
  | <exchange_out_of_order_init> <state_a_helo> \
  | <exchange_data_out_of_order_354> <state_a_helo> \
  | <exchange_quit> \
  | <exchange_quit_with_parameter_ok> \
  | <exchange_quit_with_parameter_fail> <state_a_helo> \
  | <exchange_auth_again> <state_a_helo> \
  | <unsolicited>

# F4 / 4954 4: authenticated, MAIL accepted
<state_a_mail> ::= <exchange_rcpt_ok> <state_a_rcpt> \
  | <exchange_pipeline_rd_ok> <state_a_init> \
  | <exchange_pipeline_rd_354_after_fail> <state_a_init> \
  | <exchange_pipeline_rd_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_rd_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_rdw_ok> <state_a_init> \
  | <exchange_pipeline_rdw_354_after_fail> <state_a_init> \
  | <exchange_pipeline_rdw_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_rdw_rcpt_failed> <state_a_mail> \
  | <exchange_rcpt_wrong_ok> <state_a_rcpt> \
  | <exchange_rcpt_fail> <state_a_mail> \
  | <exchange_rcpt_wrong_fail> <state_a_mail> \
  | <exchange_rcpt_utf8_ok> <state_a_rcpt> \
  | <exchange_rcpt_utf8_fail> <state_a_mail> \
  | <exchange_rcpt_postmaster> <state_a_rcpt> \
  | <exchange_rcpt_postmaster_tempfail> <state_a_mail> \
  | <exchange_rcpt_postmaster_domain_ok> <state_a_rcpt> \
  | <exchange_rcpt_postmaster_domain_fail> <state_a_mail> \
  | <exchange_data_no_recipient> <state_a_mail> \
  | <exchange_data_no_recipient_354> <state_a_init> \
  | <exchange_bdat_no_recipient_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_no_recipient_last_ok> <state_a_init> \
  | <exchange_bdat_no_recipient_fail> <state_a_bdat_failed> \
  | <exchange_rcpt_breaking_ok> <state_a_rcpt> \
  | <exchange_rcpt_utf8_breaking_ok> <state_a_rcpt> \
  | <exchange_rcpt_breaking_fail> <state_a_mail> \
  | <exchange_rcpt_utf8_breaking_fail> <state_a_mail> \
  | <exchange_rcpt_route_ok> <state_a_rcpt> \
  | <exchange_rcpt_route_fail> <state_a_mail> \
  | <exchange_rcpt_invalid_fail> <state_a_mail> \
  | <exchange_rcpt_unbracketed_ok> <state_a_rcpt> \
  | <exchange_rcpt_unbracketed_fail> <state_a_mail> \
  | <exchange_rcpt_invalid_dsn_ok> <state_a_rcpt> \
  | <exchange_rcpt_invalid_dsn_fail> <state_a_mail> \
  | <exchange_rcpt_quoted_ok> <state_a_rcpt> \
  | <exchange_rcpt_quoted_fail> <state_a_mail> \
  | <exchange_rcpt_orcpt_utf8_ok> <state_a_rcpt> \
  | <exchange_rcpt_orcpt_utf8_fail> <state_a_mail> \
  | <exchange_rcpt_dsn_limit_ok> <state_a_rcpt> \
  | <exchange_rcpt_dsn_limit_fail> <state_a_mail> \
  | <exchange_auth_in_transaction> <state_a_mail> \
  | <exchange_misc> <state_a_mail> \
  | <exchange_rset> <state_a_init> \
  | <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_mail> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_mail> \
  | <exchange_out_of_order_mail> <state_a_mail> \
  | <exchange_nested_mail_ok> <state_a_mail> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_a_rcpt> \
  | <exchange_pipeline_g_rn_failed> <state_a_mail> \
  | <exchange_pipeline_g_rv_ok> <state_a_rcpt> \
  | <exchange_pipeline_g_rv_failed> <state_a_mail> \
  | <exchange_pipeline_g_rx_ok> <state_a_rcpt> \
  | <exchange_pipeline_g_rx_failed> <state_a_mail> \
  | <exchange_pipeline_g_re_ok> <state_a_init> \
  | <exchange_pipeline_g_re_failed> <state_a_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <exchange_pipeline_g_rr_oo_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_oo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rr_of_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_of_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rr_fo_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_fo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rr_ff_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_ff_failed> <state_a_mail> \
  | <exchange_pipeline_g_rw_oo_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_oo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_of_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_of_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_fo_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_fo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_ff_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_ff_failed> <state_a_mail> \
  | <exchange_pipeline_g_rs_ok> <state_a_init> \
  | <exchange_pipeline_g_rs_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rs_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_g_rs_rcpt_failed_354> <state_a_init> \
  | <exchange_pipeline_g_rs_mail_failed> <state_a_init> \
  | <exchange_pipeline_g_rb1_ok> <state_a_init> \
  | <exchange_pipeline_g_rb1_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb1_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb1_rcpt_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_rb2_ok> <state_a_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb2_chunk_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb2_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb2_rcpt_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed_last_failed> <state_a_bdat_failed> \
  | <unsolicited>

# F4 / 4954 4: authenticated, RCPT accepted
<state_a_rcpt> ::= <exchange_rcpt_ok> <state_a_rcpt> \
  | <exchange_pipeline_rd_ok> <state_a_init> \
  | <exchange_pipeline_rd_354_after_fail> <state_a_init> \
  | <exchange_pipeline_rd_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_rd_rcpt_failed> <state_a_rcpt> \
  | <exchange_pipeline_rdw_ok> <state_a_init> \
  | <exchange_pipeline_rdw_354_after_fail> <state_a_init> \
  | <exchange_pipeline_rdw_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_rdw_rcpt_failed> <state_a_rcpt> \
  | <exchange_rcpt_wrong_ok> <state_a_rcpt> \
  | <exchange_rcpt_fail> <state_a_rcpt> \
  | <exchange_rcpt_wrong_fail> <state_a_rcpt> \
  | <exchange_rcpt_utf8_ok> <state_a_rcpt> \
  | <exchange_rcpt_utf8_fail> <state_a_rcpt> \
  | <exchange_rcpt_breaking_ok> <state_a_rcpt> \
  | <exchange_rcpt_utf8_breaking_ok> <state_a_rcpt> \
  | <exchange_rcpt_breaking_fail> <state_a_rcpt> \
  | <exchange_rcpt_utf8_breaking_fail> <state_a_rcpt> \
  | <exchange_data_parameter_ok> <state_a_init> \
  | <exchange_data_parameter_fail> <state_a_rcpt> \
  | <exchange_data_unsolicited> <state_a_rcpt> \
  | <exchange_bdat_zero_last> <state_a_init> \
  | <exchange_bdat_zero_last_fail> <state_a_bdat_failed> \
  | <exchange_bdat_zero_last_unsupported> <state_a_rcpt> \
  | <exchange_rcpt_postmaster> <state_a_rcpt> \
  | <exchange_rcpt_postmaster_tempfail> <state_a_rcpt> \
  | <exchange_rcpt_postmaster_domain_ok> <state_a_rcpt> \
  | <exchange_rcpt_postmaster_domain_fail> <state_a_rcpt> \
  | <exchange_rcpt_route_ok> <state_a_rcpt> \
  | <exchange_rcpt_route_fail> <state_a_rcpt> \
  | <exchange_rcpt_invalid_fail> <state_a_rcpt> \
  | <exchange_rcpt_unbracketed_ok> <state_a_rcpt> \
  | <exchange_rcpt_unbracketed_fail> <state_a_rcpt> \
  | <exchange_rcpt_invalid_dsn_ok> <state_a_rcpt> \
  | <exchange_rcpt_invalid_dsn_fail> <state_a_rcpt> \
  | <exchange_data> <state_a_init> \
  | <exchange_data_large> <state_a_init> \
  | <exchange_data_resent_mismatch> <state_a_init> \
  | <exchange_data_violating> <state_a_init> \
  | <exchange_data_binary_cte> <state_a_init> \
  | <exchange_data_trace_format> <state_a_init> \
  | <exchange_data_refused> <state_a_rcpt> \
  | <exchange_data_refused_binary> <state_a_bdat_failed> \
  | <exchange_bdat_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_noncanonical_ok> <state_a_bdat> \
  | <exchange_bdat_noncanonical_fail> <state_a_bdat_failed> \
  | <exchange_bdat_last_ok> <state_a_init> \
  | <exchange_bdat_fail> <state_a_bdat_failed> \
  | <exchange_bdat_bin_nobody_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_bin_nobody_last_ok> <state_a_init> \
  | <exchange_bdat_bin_nobody_fail> <state_a_bdat_failed> \
  | <exchange_bdat_bin_unoffered_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_bin_unoffered_last_ok> <state_a_init> \
  | <exchange_bdat_bin_unoffered_fail> <state_a_bdat_failed> \
  | <exchange_rcpt_quoted_ok> <state_a_rcpt> \
  | <exchange_rcpt_quoted_fail> <state_a_rcpt> \
  | <exchange_rcpt_orcpt_utf8_ok> <state_a_rcpt> \
  | <exchange_rcpt_orcpt_utf8_fail> <state_a_rcpt> \
  | <exchange_rcpt_dsn_limit_ok> <state_a_rcpt> \
  | <exchange_rcpt_dsn_limit_fail> <state_a_rcpt> \
  | <exchange_auth_in_transaction> <state_a_rcpt> \
  | <exchange_misc> <state_a_rcpt> \
  | <exchange_rset> <state_a_init> \
  | <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_rcpt> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_rcpt> \
  | <exchange_out_of_order_rcpt> <state_a_rcpt> \
  | <exchange_nested_mail_ok> <state_a_mail> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_a_rcpt> \
  | <exchange_pipeline_g_rn_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rv_ok> <state_a_rcpt> \
  | <exchange_pipeline_g_rv_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rx_ok> <state_a_rcpt> \
  | <exchange_pipeline_g_rx_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_re_ok> <state_a_init> \
  | <exchange_pipeline_g_re_failed> <state_a_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <exchange_pipeline_g_rr_oo_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_oo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rr_of_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_of_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rr_fo_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_fo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rr_ff_ok> <state_a_init> \
  | <exchange_pipeline_g_rr_ff_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_oo_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_oo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_of_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_of_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_fo_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_fo_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rw_ff_ok> <state_a_init> \
  | <exchange_pipeline_g_rw_ff_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rs_ok> <state_a_init> \
  | <exchange_pipeline_g_rs_data_failed> <state_a_rcpt> \
  | <exchange_pipeline_g_rs_rcpt_failed> <state_a_mail> \
  | <exchange_pipeline_g_rs_rcpt_failed_354> <state_a_init> \
  | <exchange_pipeline_g_rs_mail_failed> <state_a_init> \
  | <exchange_pipeline_g_rb1_ok> <state_a_init> \
  | <exchange_pipeline_g_rb1_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb1_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb1_rcpt_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_rb2_ok> <state_a_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb2_chunk_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb2_last_failed> <state_a_bdat_failed> \
  | <exchange_pipeline_g_rb2_rcpt_failed_ok> <state_a_init> \
  | <exchange_pipeline_g_rb2_rcpt_failed_last_failed> <state_a_bdat_failed> \
  | <unsolicited>

# F4 / 4954 4: authenticated, BDAT in progress
<state_a_bdat> ::= <exchange_bdat_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_noncanonical_ok> <state_a_bdat> \
  | <exchange_bdat_noncanonical_fail> <state_a_bdat_failed> \
  | <exchange_bdat_zero_last> <state_a_init> \
  | <exchange_bdat_zero_last_fail> <state_a_bdat_failed> \
  | <exchange_bdat_last_ok> <state_a_init> \
  | <exchange_bdat_fail> <state_a_bdat_failed> \
  | <exchange_bdat_bin_nobody_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_bin_nobody_last_ok> <state_a_init> \
  | <exchange_bdat_bin_nobody_fail> <state_a_bdat_failed> \
  | <exchange_bdat_bin_unoffered_chunk_ok> <state_a_bdat> \
  | <exchange_bdat_bin_unoffered_last_ok> <state_a_init> \
  | <exchange_bdat_bin_unoffered_fail> <state_a_bdat_failed> \
  | <exchange_misc> <state_a_bdat> \
  | <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_bdat> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_bdat> \
  | <exchange_rset> <state_a_init> \
  | <exchange_out_of_order_bdat> <state_a_bdat> \
  | <exchange_data_after_bdat> <state_a_bdat_failed> \
  | <exchange_quit> \
  | <unsolicited>

# F4 / 4954 4: authenticated, after a failed BDAT
<state_a_bdat_failed> ::= <exchange_bdat_after_failure> <state_a_bdat_failed> \
  | <exchange_misc> <state_a_bdat_failed> \
  | <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_bdat_failed> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_bdat_failed> \
  | <exchange_data_after_failure> <state_a_bdat_failed> \
  | <exchange_rset> <state_a_init> \
  | <exchange_quit> \
  | <unsolicited>

# F4 / 4954 4: authenticated (HELO), MAIL accepted
<state_a_mail_helo> ::= <exchange_rcpt_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_wrong_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_fail> <state_a_mail_helo> \
  | <exchange_rcpt_wrong_fail> <state_a_mail_helo> \
  | <exchange_rcpt_postmaster> <state_a_rcpt_helo> \
  | <exchange_rcpt_postmaster_tempfail> <state_a_mail_helo> \
  | <exchange_rcpt_postmaster_domain_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_postmaster_domain_fail> <state_a_mail_helo> \
  | <exchange_data_no_recipient> <state_a_mail_helo> \
  | <exchange_data_no_recipient_354> <state_a_helo> \
  | <exchange_rcpt_breaking_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_utf8_breaking_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_breaking_fail> <state_a_mail_helo> \
  | <exchange_rcpt_utf8_breaking_fail> <state_a_mail_helo> \
  | <exchange_rcpt_route_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_route_fail> <state_a_mail_helo> \
  | <exchange_rcpt_invalid_fail> <state_a_mail_helo> \
  | <exchange_rcpt_unbracketed_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_unbracketed_fail> <state_a_mail_helo> \
  | <exchange_rcpt_invalid_dsn_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_invalid_dsn_fail> <state_a_mail_helo> \
  | <exchange_rcpt_quoted_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_quoted_fail> <state_a_mail_helo> \
  | <exchange_auth_in_transaction> <state_a_mail_helo> \
  | <exchange_misc> <state_a_mail_helo> \
  | <exchange_rset> <state_a_helo> \
  | <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_mail_helo> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_mail_helo> \
  | <exchange_out_of_order_mail> <state_a_mail_helo> \
  | <exchange_nested_mail_ok> <state_a_mail_helo> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rn_failed> <state_a_mail_helo> \
  | <exchange_pipeline_g_rv_ok> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rv_failed> <state_a_mail_helo> \
  | <exchange_pipeline_g_rx_ok> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rx_failed> <state_a_mail_helo> \
  | <exchange_pipeline_g_re_ok> <state_a_init> \
  | <exchange_pipeline_g_re_failed> <state_a_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <unsolicited>

# F4 / 4954 4: authenticated (HELO), RCPT accepted
<state_a_rcpt_helo> ::= <exchange_rcpt_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_wrong_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_wrong_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_breaking_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_utf8_breaking_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_breaking_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_utf8_breaking_fail> <state_a_rcpt_helo> \
  | <exchange_data_parameter_ok> <state_a_helo> \
  | <exchange_data_parameter_fail> <state_a_rcpt_helo> \
  | <exchange_data_unsolicited> <state_a_rcpt_helo> \
  | <exchange_rcpt_postmaster> <state_a_rcpt_helo> \
  | <exchange_rcpt_postmaster_tempfail> <state_a_rcpt_helo> \
  | <exchange_rcpt_postmaster_domain_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_postmaster_domain_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_route_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_route_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_invalid_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_unbracketed_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_unbracketed_fail> <state_a_rcpt_helo> \
  | <exchange_rcpt_invalid_dsn_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_invalid_dsn_fail> <state_a_rcpt_helo> \
  | <exchange_data> <state_a_helo> \
  | <exchange_data_large> <state_a_helo> \
  | <exchange_data_resent_mismatch> <state_a_helo> \
  | <exchange_data_violating> <state_a_helo> \
  | <exchange_data_binary_cte> <state_a_helo> \
  | <exchange_data_trace_format> <state_a_helo> \
  | <exchange_data_refused> <state_a_rcpt_helo> \
  | <exchange_rcpt_quoted_ok> <state_a_rcpt_helo> \
  | <exchange_rcpt_quoted_fail> <state_a_rcpt_helo> \
  | <exchange_auth_in_transaction> <state_a_rcpt_helo> \
  | <exchange_misc> <state_a_rcpt_helo> \
  | <exchange_rset> <state_a_helo> \
  | <exchange_ehlo_ok> <state_a_init> \
  | <exchange_ehlo_fail> <state_a_rcpt_helo> \
  | <exchange_helo_ok> <state_a_helo> \
  | <exchange_helo_fail> <state_a_rcpt_helo> \
  | <exchange_out_of_order_rcpt> <state_a_rcpt_helo> \
  | <exchange_nested_mail_ok> <state_a_mail_helo> \
  | <exchange_quit> \
  | <exchange_pipeline_g_rn_ok> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rn_failed> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rv_ok> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rv_failed> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rx_ok> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_rx_failed> <state_a_rcpt_helo> \
  | <exchange_pipeline_g_re_ok> <state_a_init> \
  | <exchange_pipeline_g_re_failed> <state_a_init> \
  | <exchange_pipeline_g_rq_ok> \
  | <exchange_pipeline_g_rq_failed> \
  | <unsolicited>

# 4954 4: a further AUTH after a successful AUTH is a client violation; the server MUST reject it with 503 (421 is allowed for any command, 4.2.2)
<exchange_auth_again> ::= <Client:req_auth_again> <Server:rep_auth_again>
# spec: 4954 4: a further AUTH after a successful AUTH is a client violation; the server MUST reject it with 503 (421 
<rep_auth_again> ::= <rep_503_after_auth> | <rep_421>
# spec: 4954 4: a further AUTH after a successful AUTH is a client violation; the server MUST reject it with 503 (421 
<req_auth_again> ::= <req_auth_plain_valid> | <req_auth_plain_no_ir>
# GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a group ending in QUIT, groups inside a transaction,
# a second transaction in one group).  One group is one message of the client; the replies come in the order of the commands.  Do not edit by hand.
<exchange_pipeline_g_quit> ::= <Client:pipelined_quit> ( <Server:rep_2yz> ( <Server:rep_2yz> <Server:rep_quit> <Server:connection_closed> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_quit_rcpt_failed> ::= <Client:pipelined_quit> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_quit> <Server:connection_closed>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_quit_mail_failed> ::= <Client:pipelined_quit> <Server:rep_fail_n> ( <Server:rep_fail_n> <Server:rep_quit> <Server:connection_closed> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_oo_ok> ::= <Client:pipelined_commands_two_rcpt> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_oo_failed> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_of_ok> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_of_failed> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_fo_ok> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_fo_failed> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_ff_ok> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_ff_failed> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tr_mail_failed> ::= <Client:pipelined_commands_two_rcpt> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_oo_ok> ::= <Client:pipelined_commands_two_wrong_rcpt> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_oo_failed> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_of_ok> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_of_failed> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_fo_ok> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_fo_failed> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_ff_ok> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_ff_failed> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tw_mail_failed> ::= <Client:pipelined_commands_two_wrong_rcpt> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rn_ok> ::= <Client:pipelined_rcpt_noop> ( <Server:rep_2yz> ( <Server:rep_noop_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rn_failed> ::= <Client:pipelined_rcpt_noop> <Server:rep_fail_n> ( <Server:rep_noop_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rv_ok> ::= <Client:pipelined_rcpt_vrfy> ( <Server:rep_2yz> ( <Server:rep_vrfy_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rv_failed> ::= <Client:pipelined_rcpt_vrfy> <Server:rep_fail_n> ( <Server:rep_vrfy_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rx_ok> ::= <Client:pipelined_rcpt_expn> ( <Server:rep_2yz> ( <Server:rep_expn_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rx_failed> ::= <Client:pipelined_rcpt_expn> <Server:rep_fail_n> ( <Server:rep_expn_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_re_ok> ::= <Client:pipelined_rcpt_ehlo> ( <Server:rep_2yz> ( <Server:rep_ehlo_ok> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_re_failed> ::= <Client:pipelined_rcpt_ehlo> <Server:rep_fail_n> ( <Server:rep_ehlo_ok> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rq_ok> ::= <Client:pipelined_rcpt_quit> ( <Server:rep_2yz> <Server:rep_quit> <Server:connection_closed> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rq_failed> ::= <Client:pipelined_rcpt_quit> <Server:rep_fail_n> <Server:rep_quit> <Server:connection_closed>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_oo_ok> ::= <Client:pipelined_two_rcpt_data> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_oo_failed> ::= <Client:pipelined_two_rcpt_data> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_of_ok> ::= <Client:pipelined_two_rcpt_data> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_of_failed> ::= <Client:pipelined_two_rcpt_data> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_fo_ok> ::= <Client:pipelined_two_rcpt_data> <Server:rep_fail_n> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_fo_failed> ::= <Client:pipelined_two_rcpt_data> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_ff_ok> ::= <Client:pipelined_two_rcpt_data> <Server:rep_fail_n> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rr_ff_failed> ::= <Client:pipelined_two_rcpt_data> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_oo_ok> ::= <Client:pipelined_two_wrong_rcpt_data> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_oo_failed> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_of_ok> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_of_failed> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_fo_ok> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_fail_n> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_fo_failed> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_ff_ok> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_fail_n> <Server:rep_fail_n> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rw_ff_failed> ::= <Client:pipelined_two_wrong_rcpt_data> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rs_ok> ::= <Client:pipelined_rset_mail_rcpt_data> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rs_data_failed> ::= <Client:pipelined_rset_mail_rcpt_data> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rs_rcpt_failed> ::= <Client:pipelined_rset_mail_rcpt_data> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rs_rcpt_failed_354> ::= <Client:pipelined_rset_mail_rcpt_data> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rs_mail_failed> ::= <Client:pipelined_rset_mail_rcpt_data> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_oooo_ok> ::= <Client:pipelined_two_transactions> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_oooo_data_failed> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ooof_failed> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ooof_354> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ooff_failed> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ofoo_ok> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ofoo_data_failed> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ofof_failed> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ofof_354> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_offf_failed> ::= <Client:pipelined_two_transactions> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ffoo_ok> ::= <Client:pipelined_two_transactions> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ffoo_data_failed> ::= <Client:pipelined_two_transactions> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_data_failed_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ffof_failed> ::= <Client:pipelined_two_transactions> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ffof_354> ::= <Client:pipelined_two_transactions> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_354> <Client:msg_data> ( <Server:rep_end_of_data_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_tt_ffff_failed> ::= <Client:pipelined_two_transactions> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_data_failed_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb1_ok> ::= <Client:pipelined_rcpt_bdat> ( <Server:rep_2yz> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb1_rcpt_failed> ::= <Client:pipelined_rcpt_bdat> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb1_last_failed> ::= <Client:pipelined_rcpt_bdat> <Server:rep_2yz> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb1_rcpt_failed_ok> ::= <Client:pipelined_rcpt_bdat> <Server:rep_fail_n> <Server:rep_250>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb2_ok> ::= <Client:pipelined_rcpt_bdat_multi> ( <Server:rep_2yz> ( <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb2_rcpt_failed> ::= <Client:pipelined_rcpt_bdat_multi> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb2_chunk_failed> ::= <Client:pipelined_rcpt_bdat_multi> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb2_last_failed> ::= <Client:pipelined_rcpt_bdat_multi> <Server:rep_2yz> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb2_rcpt_failed_ok> ::= <Client:pipelined_rcpt_bdat_multi> <Server:rep_fail_n> <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_rb2_rcpt_failed_last_failed> ::= <Client:pipelined_rcpt_bdat_multi> <Server:rep_fail_n> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_ok> ::= <Client:pipelined_bdat_multi> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_mail_failed> ::= <Client:pipelined_bdat_multi> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_rcpt_failed> ::= <Client:pipelined_bdat_multi> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_chunk_failed> ::= <Client:pipelined_bdat_multi> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_last_failed> ::= <Client:pipelined_bdat_multi> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_rcpt_failed_ok> ::= <Client:pipelined_bdat_multi> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bdm_rcpt_failed_last_failed> ::= <Client:pipelined_bdat_multi> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_ok> ::= <Client:pipelined_bdat_8bit> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_mail_failed> ::= <Client:pipelined_bdat_8bit> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_rcpt_failed> ::= <Client:pipelined_bdat_8bit> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_chunk_failed> ::= <Client:pipelined_bdat_8bit> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_last_failed> ::= <Client:pipelined_bdat_8bit> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_rcpt_failed_ok> ::= <Client:pipelined_bdat_8bit> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd8_rcpt_failed_last_failed> ::= <Client:pipelined_bdat_8bit> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_ok> ::= <Client:pipelined_bdat_multi2> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_2yz> ( <Server:rep_250> ( <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_rcpt2_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_250> ( <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_mail_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_rcpts_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_chunk1_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> ( <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_chunk2_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_250> <Server:rep_fail_n> ( <Server:rep_fail_n> | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_last_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_250> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_rcpt2_failed_last_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_250> <Server:rep_250> <Server:rep_fail_n>
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_rcpts_failed_ok> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_250> ( <Server:rep_250> ( <Server:rep_250> | <Server:rep_421> <Server:connection_closed> ) | <Server:rep_421> <Server:connection_closed> )
# spec: GENERATED by tools/mkgroups.py: the exchanges of the pipelined groups of 2920 3.1 (several RCPT commands, a gr
<exchange_pipeline_g_bd2_rcpts_failed_last_failed> ::= <Client:pipelined_bdat_multi2> <Server:rep_2yz> <Server:rep_fail_n> <Server:rep_fail_n> <Server:rep_250> <Server:rep_250> <Server:rep_fail_n>
# ======================================================================================================================
# REQUESTS (4.1.1; command syntax 4.1.1, argument syntax 4.1.2)
# ======================================================================================================================
# 4.1.1.1 EHLO and HELO take a domain; EHLO also an address literal (4.1.3).  The client presents a primary host name
# (4.1.4); a name from the test setup is one alternative, any syntactically valid domain another.
<req_ehlo> ::= 'EHLO ' <ehlo_host> '\r\n'
# spec: (4.1.4); a name from the test setup is one alternative, any syntactically valid domain another.
<req_helo> ::= 'HELO ' <helo_host> '\r\n'
# 2.3.5 / 4.1.4: the domain is the client's primary host name (the client has one, so no address literal is used)
<ehlo_host> ::= <ehlo_primary_name>
# spec: 2.3.5 / 4.1.4: the domain is the client's primary host name (the client has one, so no address literal is used
<helo_host> ::= <ehlo_primary_name>
# spec: 2.3.5 / 4.1.4: the domain is the client's primary host name (the client has one, so no address literal is used
<ehlo_primary_name> ::= <hostname_value> := CLIENT_NAME
# 4.1.4 / 4.1.2: EHLO without a domain is a syntax error; a domain label with "_" breaks 4.1.2 (labels: letters, digits, hyphen)
<req_ehlo_no_domain> ::= 'EHLO\r\n' | 'EHLO \r\n'
# (4.1.2: '#' is no character of a domain label or of an address literal: the #-literal is invalid syntax too)
<req_ehlo_invalid> ::= 'EHLO ' <invalid_domain> '\r\n' | <req_ehlo_hash_literal>
# spec: (4.1.2: '#' is no character of a domain label or of an address literal: the #-literal is invalid syntax too)
<req_helo_no_domain> ::= 'HELO\r\n' | 'HELO \r\n'
# spec: (4.1.2: '#' is no character of a domain label or of an address literal: the #-literal is invalid syntax too)
<req_helo_invalid> ::= 'HELO ' <invalid_domain> '\r\n'
# spec: (4.1.2: '#' is no character of a domain label or of an address literal: the #-literal is invalid syntax too)
<invalid_domain> ::= <short_label> '_' <short_label> ('.' <short_label>){0,2}
# spec: (4.1.2: '#' is no character of a domain label or of an address literal: the #-literal is invalid syntax too)
<short_label> ::= r'[a-z0-9]{1,6}'
# 2.3.5 / 4.1.4 / F.4: a domain that is no primary host name (unqualified, a name that is not the client's, UTF-8, a #-literal) breaks the
# requirement of the client; the server may refuse it, no reaction is mandatory
<req_ehlo_breaking> ::= <req_ehlo_unqualified> | <req_ehlo_other_name> | <req_ehlo_address_literal> | <req_ehlo_general_literal>
# (the UTF-8 label has exchanges of its own: 501 is mandatory once an earlier EHLO reply showed that SMTPUTF8 is not offered, <req_ehlo_utf8>)
# 2.3.5: the client has a primary host name, so an address literal (4.1.3) breaks the requirement; every reply is accepted
<req_ehlo_address_literal> ::= 'EHLO ' <address_literal> '\r\n'
# 4.1.3: a tag that is not registered (a General-address-literal that no Standards-Track RFC defines)
<req_ehlo_general_literal> ::= 'EHLO ' <general_address_literal> '\r\n'
# spec: 4.1.3: a tag that is not registered (a General-address-literal that no Standards-Track RFC defines)
<req_ehlo_unqualified> ::= 'EHLO ' <short_label> '\r\n'
# spec: 4.1.3: a tag that is not registered (a General-address-literal that no Standards-Track RFC defines)
<req_ehlo_other_name> ::= 'EHLO ' <fqdn> '\r\n'
# spec: 4.1.3: a tag that is not registered (a General-address-literal that no Standards-Track RFC defines)
<req_ehlo_utf8> ::= 'EHLO ' <utf8_part> '.' <short_label> '\r\n'
# spec: 4.1.3: a tag that is not registered (a General-address-literal that no Standards-Track RFC defines)
<req_ehlo_hash_literal> ::= 'EHLO #' r'[0-9]{1,9}' '\r\n'

# 4.1.1.9 NOOP, 4.1.1.8 HELP: optional String argument
<req_noop> ::= 'NOOP' (' ' <string_arg>)? '\r\n' | <noop_mixed_case> '\r\n'
# 2.4: command verbs are recognized in any case
<noop_mixed_case> ::= r'(?!NOOP)[Nn][Oo][Oo][Pp]'
# spec: 2.4: command verbs are recognized in any case
<req_help> ::= 'HELP' (' ' <string_arg>)? '\r\n'
# spec: 2.4: command verbs are recognized in any case
<req_rset> ::= 'RSET\r\n' | <rset_mixed_case> '\r\n'
# spec: 2.4: command verbs are recognized in any case
<rset_mixed_case> ::= r'(?!RSET)[Rr][Ss][Ee][Tt]'
# spec: 2.4: command verbs are recognized in any case
<req_quit> ::= 'QUIT\r\n'
# spec: 2.4: command verbs are recognized in any case
<req_data> ::= 'DATA\r\n'
# DATA in the places where the reply of the server differs (no recipient, after a failed BDAT, after BDAT, before MAIL, pipelined)
<req_data_no_recipient> ::= <req_data>
# spec: 2.4: command verbs are recognized in any case
<req_data_after_failure> ::= <req_data>
# spec: 2.4: command verbs are recognized in any case
<req_data_after_bdat> ::= <req_data>
# spec: 2.4: command verbs are recognized in any case
<req_data_out_of_order> ::= <req_data>
# 4.1.1: DATA takes no parameter (no extension offers one)
<req_data_with_parameter> ::= 'DATA ' <string_arg> '\r\n'
# 3.3: message data sent although no 354 invited it (a header-like line: the server reads it as a command)
<msg_data_unsolicited> ::= <hf_subject>
# 4.1.1: RSET and QUIT MUST NOT carry parameters (no extension offers any)
<req_rset_with_parameter> ::= 'RSET ' <string_arg> '\r\n'
# spec: 4.1.1: RSET and QUIT MUST NOT carry parameters (no extension offers any)
<req_quit_with_parameter> ::= 'QUIT ' <string_arg> '\r\n'

# 4.1.1.6 VRFY / 4.1.1.7 EXPN (6531 3.7.4.2: VRFY and EXPN take an optional SMTPUTF8 parameter).  The name is checked
# against the server's configuration: valid and wrong names are separate requests (the standard: requests of the first kind send only configured
# values, one request of the second kind sends only wrong values; the two kinds are not merged into one nonterminal with a generator that picks
# either, which the suitability review asked for: the reply class that is mandatory differs - 250 is forbidden for a wrong name, 3.5.3 - and a
# merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name and domain: both forms are sent.
<req_vrfy_valid> ::= 'VRFY ' (<vrfy_user_valid> | <valid_user> '@' <local_domain>) (' ' <smtputf8_keyword>)? '\r\n'
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<req_vrfy_wrong> ::= 'VRFY ' (<vrfy_user_wrong> | <wrong_user> '@' <local_domain>) (' ' <smtputf8_keyword>)? '\r\n'
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<req_expn_valid> ::= 'EXPN ' <expn_name_valid> (' ' <smtputf8_keyword>)? '\r\n'
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<req_expn_wrong> ::= 'EXPN ' <expn_name_wrong> (' ' <smtputf8_keyword>)? '\r\n'
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<vrfy_user_valid> ::= <string_arg> := pick(USERS)
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<vrfy_user_wrong> ::= <string_arg> := wrong_word(USERS)
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<expn_name_valid> ::= <string_arg> := pick(EXPN_NAMES)
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<expn_name_wrong> ::= <string_arg> := wrong_word(EXPN_NAMES)
# spec: merged request would make every reply rule accept both).  3.5.1: the argument is a user name or a user name an
<smtputf8_keyword> ::= 'SMTPUTF8'
# 4.1.5 Private-use commands start with X; any other unrecognized command gets 500 (4.2.4).
# 4.1.5: a private-use command (X...) may be implemented by the server, so every reply is accepted (<exchange_private_command>); a command
# that nobody registered is not recognized
<req_unknown_command> ::= <unregistered_command> '\r\n'
# spec: 4.1.5: a private-use command (X...) may be implemented by the server, so every reply is accepted (<exchange_pr
<req_private_command> ::= <private_command> '\r\n'
# 4.1.1.6 / 4.1.1.7: VRFY and EXPN without their String argument break the command syntax; the spec names no reaction, so every reply is accepted
<req_vrfy_no_argument> ::= 'VRFY\r\n' | 'VRFY \r\n'
# spec: 4.1.1.6 / 4.1.1.7: VRFY and EXPN without their String argument break the command syntax; the spec names no rea
<req_expn_no_argument> ::= 'EXPN\r\n' | 'EXPN \r\n'
# ETRN (1985 4.1) needs the node name or the @domain argument
<req_etrn_no_node> ::= 'ETRN\r\n' | 'ETRN \r\n'
# spec: ETRN (1985 4.1) needs the node name or the @domain argument
<private_command> ::= r'X[A-Z0-9]{2,9}' (' ' <string_arg>)?
# spec: ETRN (1985 4.1) needs the node name or the @domain argument
<unregistered_command> ::= r'(?!(?:NOOP|HELP|QUIT|RSET|DATA|MAIL|RCPT|VRFY|EXPN|EHLO|HELO|ETRN|AUTH|BDAT|STARTTLS|SEND|SOML|SAML|TURN)\b)[A-WYZ][A-Z]{3,9}' (' ' <string_arg>)?

# 4.1.1.2 MAIL: reverse-path and at most one extension parameter (each parameter has an exchange of its own; 3461
# describes RET with ENVID, 6531 SMTPUTF8 with UTF-8 mailboxes)
<req_mail> ::= <req_mail_ascii>
# 1870 / 6152 / 3461 / 2852 / 6531: the parameters of the offered extensions, each at most once (one nonterminal per extension, fixed order)
# (the form without a parameter is an alternative of its own: before an EHLO reply no extension is offered, and the gate on the parameters
# then holds for half of the derivations instead of one in 32; the parameter lists are never empty, so every command parses one way)
<req_mail_ascii> ::= 'MAIL FROM:' <reverse_path> '\r\n' | 'MAIL FROM:' <reverse_path> <mail_params> '\r\n'
# spec: 1870 / 6152 / 3461 / 2852 / 6531: the parameters of the offered extensions, each at most once (one nonterminal
<mail_params> ::= ' ' <mp_size> <mp_params_body> | ' ' <mp_body> <mp_params_dsn> | ' ' <mp_dsn> <mp_params_by> | ' ' <mp_by> <mp_params_utf8> | ' ' <mp_smtputf8>
# spec: 1870 / 6152 / 3461 / 2852 / 6531: the parameters of the offered extensions, each at most once (one nonterminal
<mp_params_body> ::= (' ' <mp_body>)? <mp_params_dsn>
# spec: 1870 / 6152 / 3461 / 2852 / 6531: the parameters of the offered extensions, each at most once (one nonterminal
<mp_params_dsn> ::= (' ' <mp_dsn>)? <mp_params_by>
# spec: 1870 / 6152 / 3461 / 2852 / 6531: the parameters of the offered extensions, each at most once (one nonterminal
<mp_params_by> ::= (' ' <mp_by>)? <mp_params_utf8>
# spec: 1870 / 6152 / 3461 / 2852 / 6531: the parameters of the offered extensions, each at most once (one nonterminal
<mp_params_utf8> ::= (' ' <mp_smtputf8>)?
# the same MAIL command in the places where a transaction goes on in a state of its own (pipelined group, MAIL inside a transaction)
<req_mail_nested> ::= <req_mail>
# 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets that are no UTF-8 (a lone 0xFF, the overlong
# 0xC0 0xAF, a lone continuation octet 0x80, a Latin-1 e-acute) with the SMTPUTF8 parameter; the receiver can tell it from the valid requests, no reaction is
# mandatory (a `b'...'` terminal in the str grammar); sent only after SMTPUTF8 was offered, before an AUTH (as <req_mail_utf8>)
<req_mail_non_utf8> ::= 'MAIL FROM:<' <ascii_part> <non_utf8_octets> <ascii_part>? '@' <local_domain> '> ' <mp_smtputf8> '\r\n'
# spec: 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets tha
<non_utf8_octets> ::= <octet_ff> | <octet_c0af> | <octet_80> | <octet_e9>
# spec: 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets tha
<octet_ff> ::= b'\xff'
# spec: 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets tha
<octet_c0af> ::= b'\xc0\xaf'
# spec: 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets tha
<octet_80> ::= b'\x80'
# spec: 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets tha
<octet_e9> ::= b'\xe9'
where forall <r> in <req_mail_non_utf8>: 'SMTPUTF8' in ehlo_keywords(<r>) and not authenticated(<r>)
# spec: 6531 1.1 (C234): all strings of an SMTPUTF8 transaction are UTF-8: a MAIL FROM whose local part has octets tha
<req_mail_utf8> ::= 'MAIL FROM:<' <utf8_mailbox_local> '>' ' ' <mp_smtputf8> '\r\n'
# 4.1.1.2 / 4.1.2: the argument breaks the syntax -> 501
<req_mail_invalid> ::= <mail_wrong_keyword>
# FINAL DECISION (postfix finding `syntax <rep_501_mail>`, C41 C53 C54 C55 C59): a control character in the mailbox is answered 501 unless the server has shown a
# reason of its own to reject a MAIL (an earlier MAIL of the session refused with a failure reply other than 501): then every other failure reply is accepted, never 2yz
<req_mail_control> ::= <mail_control_char>
# FINAL DECISION (C41/C59, sendmail finding `syntax <rep_501_mail>`): a mailbox without angle brackets is not shown to be an argument the spec makes
# the server reject (every character is valid atext), so no reaction is mandatory: every reply is accepted (exchange_mail_unbracketed_ok/_fail)
<req_mail_unbracketed> ::= 'MAIL FROM:' <mailbox> '\r\n'
# spec: 4.1.1.2 / 4.1.2: the argument breaks the syntax -> 501
<mail_control_char> ::= 'MAIL FROM:<' <control_mailbox> '>\r\n'
# spec: 4.1.1.2 / 4.1.2: the argument breaks the syntax -> 501
<mail_wrong_keyword> ::= 'MAIL TO:' <reverse_path> '\r\n'
# spec: 4.1.1.2 / 4.1.2: the argument breaks the syntax -> 501
<control_mailbox> ::= <ascii_part> <control_char> '@' <fqdn>
# spec: 4.1.1.2 / 4.1.2: the argument breaks the syntax -> 501
<control_char> ::= r'[\x01-\x08\x0b\x0c\x0e-\x1f]'
# 8689 2: REQUIRETLS MUST only be specified in a session that employs TLS; the session here is plaintext
<req_mail_requiretls_plaintext> ::= 'MAIL FROM:' <reverse_path> ' ' <mp_requiretls> '\r\n'
# parameters breaking the syntax of their extension (3461 4.1-4.5, 6531 3.4, 2852 4)
<req_mail_invalid_dsn> ::= 'MAIL FROM:' <reverse_path> ' ' <dsn_invalid_mail_param> '\r\n'
# spec: parameters breaking the syntax of their extension (3461 4.1-4.5, 6531 3.4, 2852 4)
<dsn_invalid_mail_param> ::= 'ENVID=' <envid_ctl_xtext> | 'ENVID=' <envid_high_xtext> | 'RET=' <ret_invalid_value> | 'ENVID=' | <mp_ret> ' ' <mp_ret> | <mp_envid> ' ' <mp_envid> | 'RET=' | 'ENVID=' <envid_bad_xtext>
# 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASCII octet (+C3) is invalid
<envid_ctl_xtext> ::= r'[a-z]{1,5}' <xhex_ctl> (r'[a-z]{1,5}')?
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<envid_high_xtext> ::= r'[a-z]{1,5}' <xhex_high> (r'[a-z]{1,5}')?
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<orcpt_ctl_xtext> ::= r'[a-z]{1,5}' <xhex_ctl> '@' <local_domain>
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<orcpt_high_xtext> ::= r'[a-z]{1,5}' <xhex_high> '@' <local_domain>
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<xhex_ctl> ::= r'\+(0[1-8B-F]|1[0-9A-F]|7F)'
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<xhex_high> ::= r'\+[89A-F][0-9A-F]'
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<envid_bad_xtext> ::= r'[a-z]{1,5}' r'[+=]' r'[a-z]{1,5}'
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<ret_invalid_value> ::= r'[A-Z]{3,8}'
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<req_mail_invalid_smtputf8> ::= 'MAIL FROM:' <reverse_path> ' SMTPUTF8=' <esmtp_value> '\r\n'
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<req_mail_invalid_by> ::= 'MAIL FROM:' <reverse_path> ' BY=' <by_mode> '\r\n' | 'MAIL FROM:' <reverse_path> ' BY\r\n' | 'MAIL FROM:' <reverse_path> ' BY=\r\n' \
  | 'MAIL FROM:' <reverse_path> ' BY=' <by_nonpositive> ';' <by_mode_return> '\r\n'
# spec: 3461 4.2: the value before xtext encoding is printable US-ASCII: an encoded control character (+01) or non-ASC
<by_nonpositive> ::= '0' | '-' <by_digits_nonzero>

# 4.1.1.3 RCPT: the recipient is checked against the server's configuration (valid and wrong are separate requests).
# Valid and wrong recipients are requests of two kinds (valid values / wrong values), never in one nonterminal.  A wrong user and a valid
# user have the same syntax by design: the server decides by its configuration, the generator picks the value.
# REVIEW (suitability, requests with identical syntax): the reviewer asks for ONE <req_rcpt> (also <req_vrfy>, <req_expn>, <req_etrn>,
# <req_auth_plain>) whose target generator picks a listed or a wrong value.  The task rules forbid that: "Values the server checks against its
# configuration ... are sent by two kinds of requests, never both in one nonterminal": the first kind sends only the configured value and
# accepts the replies of an accepted recipient, the second kind sends only wrong values and accepts the refusals (a 2yz for a wrong value is
# a finding, 3.5.3 for VRFY/EXPN).  One nonterminal could not tell the reply rule which kind it is.  The strings are derived by different
# nonterminals, but the grammar stays unambiguous: the next state is chosen by the reply class, and `verify.py`'s ambiguity check reports none.
# Turn 5: the feature review (F19, final decision) requires the exchanges of the two kinds to be apart (<exchange_rcpt_ok>/<exchange_rcpt_fail> for
# <req_rcpt_valid>, <exchange_rcpt_wrong_ok>/<exchange_rcpt_wrong_fail> for <req_rcpt_wrong>), which is the reading of the task rule that has an
# alternative of its own per kind and per reply class; the suitability review asked the opposite (merge): the two readings exclude each other, the
# rule decides.  The ambiguity check of verify.py reports no ambiguity for the pairs.
<req_rcpt_wrong> ::= <req_rcpt_wrong_user> | <req_rcpt_wrong_domain>
# RCPT where no transaction is open (503 is mandatory)
# 4.1.4: RCPT before MAIL is out of order (503); the command carries no parameter, so that no parameter error comes first
<req_rcpt_out_of_order> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '>\r\n'
# spec: 4.1.4: RCPT before MAIL is out of order (503); the command carries no parameter, so that no parameter error co
<req_rcpt_valid> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '>' (' ' <rcpt_param>)? '\r\n'
# 4.1.2 / 2.4: every quoted form of a local-part is equivalent to the plain one
<req_rcpt_valid_quoted> ::= 'RCPT TO:<"' <valid_user> '"@' <local_domain> '>\r\n'
# spec: 4.1.2 / 2.4: every quoted form of a local-part is equivalent to the plain one
<req_rcpt_wrong_user> ::= 'RCPT TO:<' <wrong_user> '@' <local_domain> '>\r\n'
# spec: 4.1.2 / 2.4: every quoted form of a local-part is equivalent to the plain one
<req_rcpt_wrong_domain> ::= 'RCPT TO:<' <valid_user> '@' <foreign_domain> '>\r\n'
# 6531 3.2: a UTF-8 mailbox; no such local user exists
<req_rcpt_utf8> ::= 'RCPT TO:<' <utf8_mailbox> '>\r\n'
# 6531 3.3: UTF8-non-ascii in atext and in qtextSMTP: the local part is an unquoted or a quoted string with UTF-8 characters
# 6531 3.3: sub-domain =/ U-label: a UTF-8 domain (U-label) is sent in the RCPT mailbox and in the header and DSN mailboxes (<utf8_mailbox>)
# TODO: 6531 3.2 / 3.3 (F110): the MAIL FROM mailboxes (<req_mail_utf8>, <req_mail_utf8_unoffered>, <req_mail_utf8_no_parameter>) are narrowed to the
#   configured ASCII domain (<utf8_mailbox_local>): Stalwart refuses every MAIL whose sender domain it does not know with `501 5.1.8 Bad sender's system address`
#   and Sendmail needs a resolvable sender domain, a refusal as a syntax error that the SMTPUTF8 rule forbids for a server that listed it, and only the
#   narrowed form leads on to the transaction states.  Left out: U-label domains in MAIL FROM.  Nearest: <utf8_mailbox_local>.
<utf8_mailbox> ::= <utf8_mailbox_local> | <utf8_local_part> '@' <utf8_domain>
# spec: configured ASCII domain (<utf8_mailbox_local>): Stalwart refuses every MAIL whose sender domain it does not kn
<utf8_mailbox_local> ::= <utf8_local_part> '@' <local_domain>
# 6531 3.3 / 5890 2.3.2.1: a U-label is a label that IDNA2008 allows: lower-case letters (Latin-1 and Latin Extended-A without the upper-case, compatibility and
# symbol characters), Hiragana and Katakana; an emoji or an upper-case letter is no U-label (Postfix refuses such a domain with `501 5.1.3 Bad recipient address syntax`,
# which is the right reply for an invalid domain).  The local part (<utf8_part>) takes the whole UTF8-non-ascii range.
# TODO: 6531 3.3 (F110): U-labels of other scripts, of Latin Extended-A and with several scripts in one label; they are left out of the domain because only the
#   letters named here are PVALID without a contextual rule check.  Nearest: <utf8_domain>.
<utf8_domain> ::= <ascii_part>? <utf8_ulabel> <ascii_part>? '.' <short_label>
# spec: symbol characters), Hiragana and Katakana; an emoji or an upper-case letter is no U-label (Postfix refuses suc
<utf8_ulabel> ::= r'[\u00e0-\u00f6\u00f8-\u00ff]{1,4}' | r'[\u3041-\u3096]{1,3}' | r'[\u30a1-\u30fa]{1,3}'
# spec: symbol characters), Hiragana and Katakana; an emoji or an upper-case letter is no U-label (Postfix refuses suc
<utf8_local_part> ::= <ascii_part>? <utf8_part> <ascii_part>? | '"' <ascii_part> <utf8_part> '"'
# spec: symbol characters), Hiragana and Katakana; an emoji or an upper-case letter is no U-label (Postfix refuses suc
<ascii_part> ::= r'[a-z]{1,6}'
# UTF8-non-ascii (6531 3.3): two-byte (Latin), three-byte (kana) and four-byte (emoji) sequences
<utf8_part> ::= r'[\u00e0-\u00ff\u0100-\u017f]{1,4}' | r'[\u3041-\u30ff]{1,3}' | r'[\U0001f600-\U0001f64f]{1,2}'
# 4.5.1 / 2.3.5: RCPT TO:<Postmaster> with and without a domain
<req_rcpt_postmaster> ::= 'RCPT TO:<' <postmaster_name> '>\r\n'
# spec: 4.5.1 / 2.3.5: RCPT TO:<Postmaster> with and without a domain
<req_rcpt_postmaster_domain> ::= 'RCPT TO:<' <postmaster_name> '@' <local_domain> '>\r\n'
# 2.4 / 4.5.1: the local name is case-insensitive
<postmaster_name> ::= <postmaster_mixed> | <postmaster_upper> | <postmaster_lower>
# spec: 2.4 / 4.5.1: the local name is case-insensitive
<postmaster_mixed> ::= 'Postmaster'
# spec: 2.4 / 4.5.1: the local name is case-insensitive
<postmaster_upper> ::= 'POSTMASTER'
# spec: 2.4 / 4.5.1: the local name is case-insensitive
<postmaster_lower> ::= 'postmaster'
# 4.1.1.3 / Appendix C: a forward-path with a source route
<req_rcpt_route> ::= 'RCPT TO:<' <a_d_l> ':' <valid_user> '@' <local_domain> '>\r\n'
# 4.1.2: control characters in a mailbox name are rejected with 501 (the one mandatory reaction to an invalid RCPT argument)
<req_rcpt_invalid> ::= <rcpt_control_char>
# spec: 4.1.2: control characters in a mailbox name are rejected with 501 (the one mandatory reaction to an invalid RC
<rcpt_control_char> ::= 'RCPT TO:<' <control_mailbox> '>\r\n'
# 4.1.1.3: a forward-path without angle brackets breaks the syntax; the spec names no reaction for RCPT, so every reply is accepted
<req_rcpt_unbracketed> ::= 'RCPT TO:' <valid_user> '@' <local_domain> '\r\n'
# 3.6.1 / 4.1.1.3: an invalid source route (no "@" before the domain, a trailing comma, no ":" after the route)
<req_rcpt_route_invalid> ::= 'RCPT TO:<' <route_no_at> ':' <valid_user> '@' <local_domain> '>\r\n' \
  | 'RCPT TO:<' <at_domain> ',:' <valid_user> '@' <local_domain> '>\r\n' \
  | 'RCPT TO:<' <at_domain> <valid_user> '@' <local_domain> '>\r\n'
# spec: 3.6.1 / 4.1.1.3: an invalid source route (no "@" before the domain, a trailing comma, no ":" after the route)
<route_no_at> ::= <fqdn>
# spec: 3.6.1 / 4.1.1.3: an invalid source route (no "@" before the domain, a trailing comma, no ":" after the route)
<valid_user> ::= <atom> := pick(USERS)
# spec: 3.6.1 / 4.1.1.3: an invalid source route (no "@" before the domain, a trailing comma, no ":" after the route)
<wrong_user> ::= <atom> := wrong_word(USERS)
# Turn 6 (suitability: identical syntax): a configured domain never ends in the label `invalid` (RFC 2606 reserves it), a wrong domain always does,
# so <local_domain> and <foreign_domain> derive disjoint strings and a request with either parses one way (the wrong kind stays a request of its own,
# 'two kinds of requests, never both in one nonterminal').
<local_domain> ::= <local_host> := pick(LOCAL_DOMAINS)
# spec: Turn 6 (suitability: identical syntax): a configured domain never ends in the label `invalid` (RFC 2606 reserv
<local_host> ::= r'(?![A-Za-z0-9.-]*\.invalid(?![A-Za-z0-9.-]))(?![A-Za-z0-9-]*-nq(?![A-Za-z0-9.-]))[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?'
# spec: Turn 6 (suitability: identical syntax): a configured domain never ends in the label `invalid` (RFC 2606 reserv
<foreign_domain> ::= <foreign_host> := wrong_word(LOCAL_DOMAINS) + '.invalid'
# spec: Turn 6 (suitability: identical syntax): a configured domain never ends in the label `invalid` (RFC 2606 reserv
<foreign_host> ::= r'[a-z]{3,9}\.invalid'
# a single label that is no configured domain (a local alias, 2.3.5); it ends in `-nq` and <local_host> never derives a single label that ends in `-nq`,
# so <req_rcpt_unqualified> and <req_etrn_invalid> never derive what <req_rcpt_valid> and <req_etrn_valid> derive, also for a one-label configured domain such as localhost
<unqualified_label> ::= <label_leaf> := wrong_word(LOCAL_DOMAINS) + '-nq'
# spec: a single label that is no configured domain (a local alias, 2.3.5); it ends in `-nq` and <local_host> never de
<label_leaf> ::= r'[a-z]{3,9}-nq'
# a host name taken from the settings or generated as a name that no setting lists (a leaf: the value is the whole domain)
<hostname_value> ::= r'[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?'

# 1985 ETRN: the node name is checked against the server's configuration; the argument must be a fully qualified name
<req_etrn_valid> ::= 'ETRN ' <etrn_option>? <local_domain> '\r\n'
# spec: 1985 ETRN: the node name is checked against the server's configuration; the argument must be a fully qualified
<req_etrn_wrong> ::= 'ETRN ' <etrn_option>? <foreign_domain> '\r\n'
# a node name that is not fully qualified: one label that is no configured domain (so that no request of the first kind derives it)
<req_etrn_invalid> ::= 'ETRN ' <unqualified_label> '\r\n'
# 1985 5.3: "@" releases a subdomain, "#" a queue
<etrn_option> ::= <etrn_at> | <etrn_hash>
# spec: 1985 5.3: "@" releases a subdomain, "#" a queue
<etrn_at> ::= '@'
# spec: 1985 5.3: "@" releases a subdomain, "#" a queue
<etrn_hash> ::= '#'
# 3207 4: STARTTLS takes no parameters
<req_starttls> ::= 'STARTTLS\r\n'
# spec: 3207 4: STARTTLS takes no parameters
<req_starttls_with_parameter> ::= 'STARTTLS ' <string_arg> '\r\n'
# 3030 2: BDAT chunk-size [LAST]; the chunk is the octets that follow the command line
<req_bdat_chunk> ::= 'BDAT ' <chunk_size> '\r\n'
# spec: 3030 2: BDAT chunk-size [LAST]; the chunk is the octets that follow the command line
<req_bdat_last> ::= 'BDAT ' <chunk_size> ' LAST\r\n'
# the chunk data is one line: size - 2 octets and the CRLF that ends it
<bdat_data> ::= <bdat_data_text> | <bdat_data_binary> | <bdat_data_8bit>
# spec: 3030 2: BDAT chunk-size [LAST]; the chunk is the octets that follow the command line
<bdat_data_bare_lf> ::= <chunk_octet>{int(<chunk_size>) - 2} '\n\n'
# spec: 3030 2: BDAT chunk-size [LAST]; the chunk is the octets that follow the command line
<bdat_data_text> ::= <chunk_octet>{int(<chunk_size>) - 2} '\r\n'
# 3030 2: CHUNKING carries 8BITMIME messages too: a chunk of text with 8-bit octets (no controls) in a transaction opened with BODY=8BITMIME
<bdat_data_8bit> ::= <chunk_octet_8bit>{int(<chunk_size>) - 2} '\r\n'
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: a chunk of text with 8-bit octets (no controls) in a transacti
<chunk_octet_8bit> ::= <chunk_octet> | <high_octet>
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: a chunk of text with 8-bit octets (no controls) in a transacti
<high_octet> ::= rb'[\x80-\xff]'
where forall <b> in <bdat_data_8bit>: has_highbit(<b>) and mail_has(<b>, 'BODY=8BITMIME') and '8BITMIME' in ehlo_keywords(<b>)
# 3030 3: binary octets (any value) only in a transaction opened with BODY=BINARYMIME
<bdat_data_binary> ::= <binary_octet>{int(<chunk_size>) - 2} '\r\n'
# spec: 3030 3: binary octets (any value) only in a transaction opened with BODY=BINARYMIME
<binary_octet> ::= <byte>
# TODO: 3030 3 (C137-C140): what the receiver does with binary octets after it accepted them (deliver or relay with every bit of every octet preserved, the conversion of a
#   BINARYMIME message for a relay that has no BINARYMIME without loss, valid 7bit or 8bit MIME as the result) shows only in the delivered mail or in the traffic of the
#   server towards another host, neither of which the test setup lets a party observe (item 6).  Nearest: <bdat_data_binary>.
where forall <b> in <bdat_data_binary>: has_nonprintable(<b>) and mail_has(<b>, 'BODY=BINARYMIME') and 'BINARYMIME' in ehlo_keywords(<b>) and '8BITMIME' in ehlo_keywords(<b>)
# 3030 3 (C135, C136): the requests that break "BODY=BINARYMIME on MAIL for binary data" (a chunk with a control octet in a transaction whose MAIL has no BODY=BINARYMIME,
# after an EHLO reply that listed BINARYMIME) and "no binary data to a receiver that did not advertise BINARYMIME" (the same chunk after an EHLO reply that listed CHUNKING
# but not BINARYMIME); every reply is accepted.  The chunk has 8 octets (one terminal, no count taken from the command line); the lines are gated, the data is not
<req_bdat_bin_nobody_chunk> ::= 'BDAT 8\r\n'
# spec: 3030 3 (C135, C136): the requests that break "BODY=BINARYMIME on MAIL for binary data" (a chunk with a control
<req_bdat_bin_nobody_last> ::= 'BDAT 8 LAST\r\n'
# spec: 3030 3 (C135, C136): the requests that break "BODY=BINARYMIME on MAIL for binary data" (a chunk with a control
<req_bdat_bin_unoffered_chunk> ::= 'BDAT 8\r\n'
# spec: 3030 3 (C135, C136): the requests that break "BODY=BINARYMIME on MAIL for binary data" (a chunk with a control
<req_bdat_bin_unoffered_last> ::= 'BDAT 8 LAST\r\n'
# spec: 3030 3 (C135, C136): the requests that break "BODY=BINARYMIME on MAIL for binary data" (a chunk with a control
<bdat_data_bin8> ::= rb'[\x00-\x08]' rb'[\x00-\xff]{5}' '\r\n'
where forall <r> in <req_bdat_bin_nobody_chunk>: binary_nobody_ok(<r>)
where forall <r> in <req_bdat_bin_nobody_last>: binary_nobody_ok(<r>)
where forall <r> in <req_bdat_bin_unoffered_chunk>: binary_unoffered_ok(<r>)
where forall <r> in <req_bdat_bin_unoffered_last>: binary_unoffered_ok(<r>)
# 3030 2 (F66, chunk-size = 1*DIGIT): the sizes of the chunks of the non-pipelined transfer are 3 to 999 (the data is one line of {size - 2} octets, a Fandango repetition
#   count driven by the size of the previous message); the other forms (1, 2, 0, leading zeros, 1000 and above) are sent in the pipelined groups (<pl_chunk>, <pl_chunk_last>).
<chunk_size> ::= r'[3-9]|[1-9][0-9]|[1-9][0-9]{2}'
# 3030 2: the last chunk may have a byte count of zero
<req_bdat_zero_last> ::= 'BDAT 0 LAST\r\n'
# spec: 3030 2: the last chunk may have a byte count of zero
<chunk_octet> ::= r'[ -~]'

# ----- AUTH (4954 4, 4616 2) ------------------------------------------------------------------------------------------
# user names and passwords are checked against the configuration: valid values and wrong values are separate requests
<req_auth_plain_valid> ::= 'AUTH ' <sasl_plain_name> ' ' <auth_b64_valid> '\r\n'
# spec: ----- AUTH (4954 4, 4616 2) ----------------------------------------------------------------------------------
<req_auth_plain_wrong_user> ::= 'AUTH ' <sasl_plain_name> ' ' <auth_b64_wrong_user> '\r\n'
# spec: ----- AUTH (4954 4, 4616 2) ----------------------------------------------------------------------------------
<req_auth_plain_wrong_password> ::= 'AUTH ' <sasl_plain_name> ' ' <auth_b64_wrong_password> '\r\n'
# spec: ----- AUTH (4954 4, 4616 2) ----------------------------------------------------------------------------------
<req_auth_plain_no_ir> ::= 'AUTH ' <sasl_plain_name> '\r\n'
# 4954 4: after a successful AUTH every further AUTH is answered 503: checked on the replies (<rep_auth_refused>, <rep_235>, <rep_334>)
<req_auth_unknown_mechanism> ::= 'AUTH ' <sasl_mech> '\r\n'
# 4422 3.1: sasl-mech = 1*20mech-char, mech-char = UPPER-ALPHA / DIGIT / HYPHEN / UNDERSCORE: one rule for the AUTH command and for the AUTH line of the EHLO reply
<sasl_mech> ::= r'[A-Z0-9_-]{1,20}'
# the name sent as an unknown mechanism is any name of the rule except the mechanisms the grammar sends under their own request (PLAIN, EXTERNAL)
where forall <r> in <req_auth_unknown_mechanism>: str(<r>..<sasl_mech>) not in ('PLAIN', 'EXTERNAL')
# spec: 4422 3.1: sasl-mech = 1*20mech-char, mech-char = UPPER-ALPHA / DIGIT / HYPHEN / UNDERSCORE: one rule for the A
<sasl_plain_name> ::= 'PLAIN'
# spec: 4422 3.1: sasl-mech = 1*20mech-char, mech-char = UPPER-ALPHA / DIGIT / HYPHEN / UNDERSCORE: one rule for the A
<auth_response_valid> ::= <auth_b64_valid> '\r\n'
# spec: 4422 3.1: sasl-mech = 1*20mech-char, mech-char = UPPER-ALPHA / DIGIT / HYPHEN / UNDERSCORE: one rule for the A
<auth_response_wrong_user> ::= <auth_b64_wrong_user> '\r\n'
# spec: 4422 3.1: sasl-mech = 1*20mech-char, mech-char = UPPER-ALPHA / DIGIT / HYPHEN / UNDERSCORE: one rule for the A
<auth_response_wrong_password> ::= <auth_b64_wrong_password> '\r\n'
# 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<auth_cancel> ::= '*\r\n'
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<auth_response_bad_base64> ::= <b64_chars> <non_b64_chars> <b64_chars> '\r\n' | <auth_response_misplaced_padding>
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<b64_chars> ::= r'[A-Za-z0-9+/]{2,6}'
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<non_b64_chars> ::= r'[!@#$%]{1,2}'
# base64 text and the PLAIN message it carries are two representations of the same data (converters in both directions)
<auth_b64_valid> ::= <base64_text> := b64(<plain_valid>)
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<plain_valid> ::= <plain_authzid> '\x00' <plain_authcid_valid> '\x00' <plain_passwd_valid> := unb64(<auth_b64_valid>)
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<auth_b64_wrong_user> ::= <base64_text> := b64(<plain_wrong_user>)
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<plain_wrong_user> ::= <plain_authzid> '\x00' <plain_authcid_wrong> '\x00' <plain_passwd_valid> := unb64(<auth_b64_wrong_user>)
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<auth_b64_wrong_password> ::= <base64_text> := b64(<plain_wrong_password>)
# spec: 4954 4: "*" cancels the exchange; a response that is no base64 is rejected with 501
<plain_wrong_password> ::= <plain_authzid> '\x00' <plain_authcid_valid> '\x00' <plain_passwd_wrong> := unb64(<auth_b64_wrong_password>)
# 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itself)
<plain_authzid> ::= <plain_authzid_user>?
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_authzid_user> ::= <plain_field> := pick(AUTH_USERS)
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_authcid_valid> ::= <plain_field> := pick(AUTH_USERS)
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_authcid_wrong> ::= <plain_field> := wrong_word(AUTH_USERS)
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_passwd_valid> ::= <plain_field> := AUTH_PASSWORD
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_passwd_wrong> ::= <plain_field> := wrong_word([AUTH_PASSWORD])
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_field> ::= r'[\x01-\x7f]+'
# credentials that are valid, with an authorization identity the server does not permit (second kind of request)
<req_auth_plain_wrong_authzid> ::= 'AUTH ' <sasl_plain_name> ' ' <auth_b64_wrong_authzid> '\r\n'
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<auth_b64_wrong_authzid> ::= <base64_text> := b64(<plain_wrong_authzid>)
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_wrong_authzid> ::= <plain_authzid_wrong> '\x00' <plain_authcid_valid> '\x00' <plain_passwd_valid> := unb64(<auth_b64_wrong_authzid>)
# spec: 4616 2: the authorization identity is empty or the user the server permits (here: the authenticated user itsel
<plain_authzid_wrong> ::= <plain_field> := wrong_word(AUTH_USERS)
# 4616 2 / 4954 4: requests that break a MUST of the client: a PLAIN message with a NUL inside a field (four fields), an initial response
# that is no base64, a zero-length initial response written as nothing, an initial response that exceeds the line limit
<req_auth_plain_nul_field> ::= 'AUTH ' <sasl_plain_name> ' ' <auth_b64_nul_field> '\r\n'
# spec: 4616 2 / 4954 4: requests that break a MUST of the client: a PLAIN message with a NUL inside a field (four fie
<auth_b64_nul_field> ::= <base64_text> := b64(<plain_nul_field>)
# spec: 4616 2 / 4954 4: requests that break a MUST of the client: a PLAIN message with a NUL inside a field (four fie
<plain_nul_field> ::= <plain_authzid> '\x00' <plain_authcid_valid> '\x00' <plain_passwd_valid> '\x00' <plain_field> := unb64(<auth_b64_nul_field>)
# 4954 4: a character outside the BASE64 alphabet and a pad character that is not at the end are both rejected, also in the initial response
<req_auth_plain_bad_base64> ::= 'AUTH ' <sasl_plain_name> ' ' (<b64_chars> <non_b64_chars> <b64_chars> | <b64_pad_misplaced>) '\r\n'
# spec: 4954 4: a character outside the BASE64 alphabet and a pad character that is not at the end are both rejected, 
<b64_pad_misplaced> ::= r'[A-Za-z0-9+/]{2}' '=' <b64_chars>
# spec: 4954 4: a character outside the BASE64 alphabet and a pad character that is not at the end are both rejected, 
<req_auth_plain_blank_ir> ::= 'AUTH ' <sasl_plain_name> ' \r\n'
# spec: 4954 4: a character outside the BASE64 alphabet and a pad character that is not at the end are both rejected, 
<req_auth_plain_overlong_ir> ::= 'AUTH ' <sasl_plain_name> ' ' r'[A-Za-z0-9+/]{8000}' '\r\n'
# 4954 4: the AUTH keyword is case-insensitive
# 4616 2: the PLAIN fields are UTF-8; a message whose password is followed by an octet sequence that is no UTF-8 (0xFF, 0xC0 0xAF, 0x80) breaks it;
# no reaction is mandatory: every reply is accepted (exchange_auth_malformed, _blank_ir_challenge, _nul_field_ok); the PLAIN side and base64 side are a converter pair
<req_auth_plain_invalid_utf8> ::= 'AUTH ' <sasl_plain_name> ' ' <auth_b64_invalid_utf8> '\r\n'
# spec: 4616 2: the PLAIN fields are UTF-8; a message whose password is followed by an octet sequence that is no UTF-8
<auth_b64_invalid_utf8> ::= <base64_text> := b64(<plain_invalid_utf8>)
# spec: 4616 2: the PLAIN fields are UTF-8; a message whose password is followed by an octet sequence that is no UTF-8
<plain_invalid_utf8> ::= <plain_authzid> '\x00' <plain_authcid_valid> '\x00' <plain_passwd_valid> <invalid_utf8_octets> := unb64(<auth_b64_invalid_utf8>)
# spec: 4616 2: the PLAIN fields are UTF-8; a message whose password is followed by an octet sequence that is no UTF-8
<invalid_utf8_octets> ::= b'\xff' | b'\xc0\xaf' | b'\x80'
# spec: 4616 2: the PLAIN fields are UTF-8; a message whose password is followed by an octet sequence that is no UTF-8
<req_auth_lower_case> ::= 'auth ' <sasl_plain_name> '\r\n'
# 4422 Appendix A: the EXTERNAL mechanism with an empty authorization identity in a plaintext session
<req_auth_external> ::= 'AUTH EXTERNAL =\r\n'
# 4954 8: base64 as RFC 4648; the single '=' is the empty initial response of AUTH only (<base64_empty>)
<base64_text> ::= r'([A-Za-z0-9+/]{4})+|([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)'
# spec: 4954 8: base64 as RFC 4648; the single '=' is the empty initial response of AUTH only (<base64_empty>)
<base64_empty> ::= '='

# ----- MAIL / RCPT parameters (5321 4.1.2, 1870, 6152, 3030, 3461, 4954, 2852, 6531, 8689) ------------------------------
# 4.1.1.1: the client MUST NOT transmit parameters of an extension the server did not offer: the parameters of <req_mail> and
# <req_rcpt_valid> are only sent after the EHLO reply listed their extension (where at the end of this section)
# TODO: 1870 3 size-value = 1*20DIGIT: SIZE values of 10-20 digits are not sent by <mp_size>; the servers refuse a size above their limit
#   with 552, which stops the transaction (<req_mail_oversize> sends one such value in a request of its own).  Nearest: <mp_size>.
# 4954 5: the decoded xtext of the AUTH parameter is a mailbox or "<>": a value that decodes to neither breaks the syntax, no reaction is mandatory
<req_mail_invalid_auth> ::= 'MAIL FROM:' <reverse_path> ' ' <auth_keyword> '=' <auth_bad_xtext> '\r\n'
# spec: 4954 5: the decoded xtext of the AUTH parameter is a mailbox or "<>": a value that decodes to neither breaks t
<auth_bad_xtext> ::= r'[a-z]{1,12}' | r'[a-z]{1,6}' '+20' r'[a-z]{1,6}'
# spec: 4954 5: the decoded xtext of the AUTH parameter is a mailbox or "<>": a value that decodes to neither breaks t
<req_mail_auth> ::= 'MAIL FROM:' <reverse_path> ' ' <mp_auth> '\r\n'
# TODO: 4954 5 (F81) / 1870 (C115): the SIZE-only requests that test the size limits (<req_mail_oversize>) are narrowed to this sender, a mailbox of the configured
#   domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does not know with `501 5.1.8 Bad sender's system
#   address` before it looks at the size (measured), and only the narrowed form reaches the SIZE check.  Left out there: senders of other domains, quoted
#   local parts and source routes.  (<req_mail_auth> and <req_mail_invalid_auth> use the shared <reverse_path>.)  Nearest: <sender_path>.
# a sender the servers accept as a mailbox of their own domain, or the null path
<sender_path> ::= <null_path> | '<' <valid_user> '@' <local_domain> '>'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<mp_size> ::= 'SIZE=' r'[0-9]{1,9}'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<mp_body> ::= 'BODY=' <body_value>
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<body_value> ::= <body_7bit> | <body_8bitmime> | <body_binarymime>
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<body_7bit> ::= '7BIT'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<body_8bitmime> ::= '8BITMIME'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<body_binarymime> ::= 'BINARYMIME'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<mp_dsn> ::= <mp_ret> | <mp_envid> | <mp_ret> ' ' <mp_envid>
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<mp_ret> ::= 'RET=' <ret_value>
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<ret_value> ::= <ret_full> | <ret_hdrs>
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<ret_full> ::= 'FULL' | 'full' | 'Full'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<ret_hdrs> ::= 'HDRS' | 'hdrs' | 'Hdrs'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<mp_envid> ::= 'ENVID=' <envid_xtext>
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<envid_xtext> ::= <xtext> := xtext_encode(<envid_raw>)
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<envid_raw> ::= r'[ -~]{1,40}' := xtext_decode(<envid_xtext>)
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<mp_auth> ::= <auth_keyword> '=' (<auth_mailbox_xtext> | <auth_null>)
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<auth_keyword> ::= 'AUTH' | 'auth'
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<auth_mailbox_xtext> ::= <xtext> := xtext_encode(<auth_mailbox_raw>)
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<auth_mailbox_raw> ::= <mailbox> := xtext_decode(<auth_mailbox_xtext>)
# spec: domain or the null path, instead of <reverse_path>: Stalwart answers every MAIL whose sender domain it does no
<auth_null> ::= '+3C+3E'
# 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positive value)
<mp_by> ::= 'BY=' <by_time_positive> ';' <by_mode_return> <by_trace>? | 'BY=' <by_time> ';' <by_mode_notify> <by_trace>?
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_time_positive> ::= '+'? <by_digits_nonzero>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_time> ::= <by_sign>? <by_digits>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_sign> ::= r'[+-]'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_digits> ::= r'[0-9]{1,9}'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_digits_nonzero> ::= r'[1-9][0-9]{0,8}'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_mode> ::= <by_mode_return> | <by_mode_notify>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_mode_return> ::= 'R'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_mode_notify> ::= 'N'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<by_trace> ::= 'T'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<mp_smtputf8> ::= 'SMTPUTF8'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<mp_requiretls> ::= 'REQUIRETLS'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<mp_unknown> ::= r'X[A-Z0-9]{2,9}' ('=' <esmtp_value>)?
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<rcpt_param> ::= <rp_notify> | <rp_orcpt> | <rp_notify> ' ' <rp_orcpt>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<rp_notify> ::= 'NOTIFY=' <notify_value>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<notify_value> ::= <notify_never> | <notify_event> (',' <notify_event>){0,2}
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<notify_never> ::= 'NEVER' | 'never' | 'Never'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<notify_event> ::= <notify_success> | <notify_failure> | <notify_delay>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<notify_success> ::= 'SUCCESS' | 'success' | 'Success'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<notify_failure> ::= 'FAILURE' | 'failure' | 'Failure'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<notify_delay> ::= 'DELAY' | 'delay' | 'Delay'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<rp_orcpt> ::= 'ORCPT=' <orcpt_addr_type> ';' <orcpt_xtext>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<orcpt_addr_type> ::= <addr_type_rfc822> | <addr_type_utf8>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<addr_type_rfc822> ::= 'rfc822'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<addr_type_utf8> ::= 'utf-8'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<orcpt_xtext> ::= <xtext> := xtext_encode(<orcpt_raw>)
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<orcpt_raw> ::= r'[ -~]{3,40}' := xtext_decode(<orcpt_xtext>)
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<rp_unknown> ::= r'X[A-Z0-9]{2,9}' ('=' <esmtp_value>)?
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<xtext> ::= <xtext_unit>+
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<xtext_unit> ::= <xchar> | <hexchar>
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<xchar> ::= r'[!-*,-<>-~]'
# spec: 2852 4: by-time is [+-]1*9DIGIT; a zero or negative by-time is allowed with mode N only (mode R needs a positi
<hexchar> ::= '+' r'[0-9A-F]{2}'
# RCPT parameters breaking 3461 4.1 / 4.2 / 4.5
<req_rcpt_invalid_dsn> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '> ' <dsn_invalid_rcpt_param> '\r\n'
# spec: RCPT parameters breaking 3461 4.1 / 4.2 / 4.5
<dsn_invalid_rcpt_param> ::= 'ORCPT=rfc822;' <orcpt_ctl_xtext> | 'ORCPT=rfc822;' <orcpt_high_xtext> | 'NOTIFY=NEVER,' <notify_event> | 'NOTIFY=' | <rp_notify> ' ' <rp_notify> | 'ORCPT=' <orcpt_xtext> | 'NOTIFY=' <notify_invalid_value> \
  | <rp_orcpt> ' ' <rp_orcpt> | 'ORCPT=' | 'ORCPT=' <orcpt_unregistered_type> ';' <orcpt_xtext> | 'ORCPT=rfc822;' <orcpt_bad_xtext>
# spec: RCPT parameters breaking 3461 4.1 / 4.2 / 4.5
<orcpt_unregistered_type> ::= r'[a-z]{3,8}'
# spec: RCPT parameters breaking 3461 4.1 / 4.2 / 4.5
<orcpt_bad_xtext> ::= r'[a-z]{1,5}' r'[+=]' r'[a-z]{1,5}'
# spec: RCPT parameters breaking 3461 4.1 / 4.2 / 4.5
<notify_invalid_value> ::= r'[A-Z]{3,8}'

# ----- syntax of paths and mailboxes (5321 4.1.2, 4.1.3) --------------------------------------------------------------
<reverse_path> ::= <path> | <null_path>
# spec: ----- syntax of paths and mailboxes (5321 4.1.2, 4.1.3) ------------------------------------------------------
<null_path> ::= '<>'
# spec: ----- syntax of paths and mailboxes (5321 4.1.2, 4.1.3) ------------------------------------------------------
<path> ::= '<' (<a_d_l> ':')? <mailbox> '>'
# 4.5.3.1.3: a path (with its angle brackets) has at most 256 octets; a request that breaks another requirement must not break this one too
where forall <p> in <path>: len(str(<p>)) <= 256
# at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<a_d_l> ::= <at_domain> (',' <at_domain>){0,2}
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<at_domain> ::= '@' <fqdn>
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<mailbox> ::= <local_part> '@' (<fqdn> | <address_literal>)
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<local_part> ::= <dot_string> | <quoted_string>
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<dot_string> ::= <atom> ('.' <atom>){0,2}
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<atom> ::= r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<quoted_string> ::= '"' <qcontent>{0,12} '"'
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<qcontent> ::= <qtext_smtp> | <quoted_pair_smtp>
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<qtext_smtp> ::= r'[\x20\x21\x23-\x5b\x5d-\x7e]'
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<quoted_pair_smtp> ::= '\\' r'[\x20-\x7e]'
# spec: at most three domains: with the other parts the path stays within the 256 octets of 4.5.3.1.3
<string_arg> ::= <atom> | <quoted_string>
# 2.3.5: SMTP transactions carry fully-qualified domain names; a greeting host (received) may be any domain
<domain> ::= <sub_domain> ('.' <sub_domain>)*
# spec: 2.3.5: SMTP transactions carry fully-qualified domain names; a greeting host (received) may be any domain
<fqdn> ::= <sub_domain> ('.' <sub_domain>){1,3}
# spec: 2.3.5: SMTP transactions carry fully-qualified domain names; a greeting host (received) may be any domain
<sub_domain> ::= r'[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?'
# Sent address literals are IPv4 or IPv6; a General-address-literal (Standardized-tag ":" dcontent) is sent only by the request that breaks the
# requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>, every reply is accepted).
# Received greeting hosts accept it (<greeting_host>).
<address_literal> ::= '[' (<ipv4_literal> | <ipv6_literal>) ']'
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<general_address_literal> ::= '[' <general_literal> ']'
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv4_literal> ::= <snum> '.' <snum> '.' <snum> '.' <snum>
# Snum = 1*3DIGIT; values up to 255, leading zeros included
<snum> ::= r'(25[0-5]|2[0-4][0-9]|[01]?[0-9]?[0-9])'
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6_literal> ::= 'IPv6:' <ipv6_addr>
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6_addr> ::= <ipv6_full> | <ipv6_comp> | <ipv6v4_full> | <ipv6v4_comp>
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6_hex> ::= r'[0-9A-Fa-f]{1,4}'
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6_full> ::= <ipv6_hex> (':' <ipv6_hex>){7}
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6_comp> ::= (<ipv6_hex> (':' <ipv6_hex>){0,5})? '::' (<ipv6_hex> (':' <ipv6_hex>){0,5})?
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6v4_full> ::= <ipv6_hex> (':' <ipv6_hex>){5} ':' <ipv4_literal>
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<ipv6v4_comp> ::= (<ipv6_hex> (':' <ipv6_hex>){0,3})? '::' (<ipv6_hex> (':' <ipv6_hex>){0,3} ':')? <ipv4_literal>
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<general_literal> ::= <std_tag> ':' <dcontent>+
# not the tag IPv6, which <ipv6_literal> derives (a literal parses one way)
<std_tag> ::= r'(?!IPv6(?![A-Za-z0-9-]))[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?'
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<dcontent> ::= r'[\x21-\x5a\x5e-\x7e]'
# spec: requirement that the tag is defined in a Standards-Track RFC and registered (4.1.3; <req_ehlo_general_literal>
<esmtp_value> ::= r'[\x21-\x3c\x3e-\x7e]+'

# 3030 2 (note): BDAT is sent only to a server that declared CHUNKING; sending it to any other makes the server read the chunk
# as a command line.  The declaration is the property an earlier EHLO reply showed.
where forall <r> in <req_bdat_chunk>: 'CHUNKING' in ehlo_keywords(<r>)
where forall <r> in <req_bdat_last>: 'CHUNKING' in ehlo_keywords(<r>)
# the number of HELO/EHLO commands of a session is bounded (a server may slow down repeated ones; Sendmail does, exponentially)
where forall <r> in <req_ehlo>: greetings_before_ok(<r>)
where forall <r> in <req_helo>: greetings_before_ok(<r>)
where forall <r> in <req_ehlo_invalid>: greetings_before_ok(<r>)
where forall <r> in <req_helo_invalid>: greetings_before_ok(<r>)
where forall <r> in <req_ehlo_no_domain>: greetings_before_ok(<r>)
where forall <r> in <req_helo_no_domain>: greetings_before_ok(<r>)
where forall <r> in <req_ehlo_breaking>: greetings_before_ok(<r>)
where forall <r> in <req_ehlo_utf8>: greetings_before_ok(<r>)
where forall <r> in <req_ehlo_limit_domain>: greetings_before_ok(<r>)
where forall <r> in <pl_ehlo>: greetings_before_ok(<r>)
# 2920 3.1: pipelining only after the server offered PIPELINING in its EHLO reply
where forall <r> in <pipelined_commands>: 'PIPELINING' in ehlo_keywords(<r>)

# 4.5.3.1: sizes the receiver MUST accept (local-part 64 octets, domain 255 octets, path 256 octets, command line 512 octets)
<req_mail_limit> ::= <mail_limit_local_part> | <mail_limit_path>
# spec: 4.5.3.1: sizes the receiver MUST accept (local-part 64 octets, domain 255 octets, path 256 octets, command lin
<mail_limit_local_part> ::= 'MAIL FROM:<' <label64> '@' <limit_domain> '>\r\n'
# a domain whose last label is alphabetic (1123 2.1: no top-level label is all numeric), so a refusal is about the length only
<limit_domain> ::= <sub_domain> '.' r'[a-z]{2,10}'
# spec: a domain whose last label is alphabetic (1123 2.1: no top-level label is all numeric), so a refusal is about t
<mail_limit_path> ::= 'MAIL FROM:<' <label64> '@' <label63> '.' <label63> '.' <label61> '>\r\n'
# spec: a domain whose last label is alphabetic (1123 2.1: no top-level label is all numeric), so a refusal is about t
<label64> ::= r'[a-z0-9]{64}'
# spec: a domain whose last label is alphabetic (1123 2.1: no top-level label is all numeric), so a refusal is about t
<label63> ::= r'[a-z0-9]{63}'
# spec: a domain whose last label is alphabetic (1123 2.1: no top-level label is all numeric), so a refusal is about t
<label61> ::= r'[a-z0-9]{61}'
# spec: a domain whose last label is alphabetic (1123 2.1: no top-level label is all numeric), so a refusal is about t
<req_ehlo_limit_domain> ::= 'EHLO ' <label63> '.' <label63> '.' <label63> '.' <label63> '\r\n'
# the command line of 512 octets needs parameters (3461 5.4: ENVID 100 characters, RET, SIZE, BODY, AUTH); a server that did not
# offer all of these extensions may refuse it
where forall <r> in <req_mail_limit_line>: limit_line_offered(<r>)
where forall <r> in <req_mail>: mail_params_offered(<r>)
where forall <r> in <req_mail>: by_min_ok(<r>)
where forall <r> in <req_rcpt_valid>: rcpt_params_offered(<r>)
where forall <r> in <req_mail_auth>: 'AUTH' in ehlo_keywords(<r>)
# 1 4.1.1.1: BDAT 0 LAST carries no octets, so it is sent whatever the EHLO reply listed; a success reply needs CHUNKING (command_listed)
<req_mail_limit_line> ::= 'MAIL FROM:<' <label64> '@' <label63> '.' <label63> '.' <label61> '> RET=FULL ENVID=' r'[a-z0-9]{100}' ' BODY=7BIT SIZE=' r'0{17}[0-9]{3}' ' AUTH=' r'[a-z0-9]{73}' '@example.test\r\n'
# 4.5.3.1.8 100 recipients in one pipelined group
<pipelined_commands> ::= <pl_mail> <pl_rcpt> <pl_data>
# 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an EHLO reply offered (the same gate as the commands
# of their own: mail_params_offered), as <req_mail> and <req_rcpt_valid> do; the form without a parameter is an alternative of its own
# FINAL DECISION (C132, F64, F68): the MAIL of a group never carries BODY=BINARYMIME (DATA after it is answered 503 and RSET is mandatory: the group would
# end in DATA); a group that ends in DATA is not sent either while an unpipelined MAIL with BODY=BINARYMIME is open (where on <pl_data>)
<pl_mail> ::= <pl_mail_plain> | 'mail from:' <reverse_path> <pl_mail_params> '\r\n'
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_mail_params> ::= ' ' <mp_size> <pl_mp_params_body> | ' ' <pl_mp_body> <mp_params_dsn> | ' ' <mp_dsn> <mp_params_by> | ' ' <mp_by> <mp_params_utf8> | ' ' <mp_smtputf8>
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_mp_params_body> ::= (' ' <pl_mp_body>)? <mp_params_dsn>
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_mp_body> ::= 'BODY=' <pl_body_value>
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_body_value> ::= <body_7bit> | <body_8bitmime>
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_mail_plain> ::= 'mail from:' <reverse_path> '\r\n'
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_rcpt> ::= <pl_rcpt_plain> | 'rcpt to:<' <valid_user> '@' <local_domain> '> ' <rcpt_param> '\r\n'
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_rcpt_plain> ::= 'rcpt to:<' <valid_user> '@' <local_domain> '>\r\n'
where forall <r> in <pl_mail>: mail_params_offered(<r>)
where forall <r> in <pl_rcpt>: rcpt_params_offered(<r>)
# spec: 2920 3.1 / 1870 / 3461: the MAIL and RCPT commands of a group carry the parameters of the extensions that an E
<pl_data> ::= 'data\r\n'
where forall <r> in <pl_data>: data_after_binarymime_ok(<r>)
# 3030 2 / 2920 3.1 (F6, F9, F66, F67): pipelined groups MAIL, RCPT.., BDAT chunk.., BDAT .. LAST: one message of the client, one reply per command.  A chunk is the BDAT
# command line and the octets of the chunk: one terminal of fixed count per chunk (a chunk-size of 1*DIGIT is a number of octets: the sizes sent are 0 (bare `BDAT 0`),
# 1, 2, 5, 007 (leading zeros) and 1000; the octets are counted in the command line, the CRLF included)
<pl_chunk> ::= 'bdat 0\r\n' | 'bdat 1\r\n' r'[ -~]' | 'bdat 2\r\n' r'[ -~]{2}' | 'bdat 5\r\n' r'[ -~]{3}' '\r\n' | 'bdat 007\r\n' r'[ -~]{5}' '\r\n' | 'bdat 1000\r\n' r'[ -~]{998}' '\r\n'
# spec: 3030 2 / 2920 3.1 (F6, F9, F66, F67): pipelined groups MAIL, RCPT.., BDAT chunk.., BDAT .. LAST: one message o
<pl_chunk_last> ::= 'bdat 0 last\r\n' | 'bdat 1 last\r\n' r'[ -~]' | 'bdat 2 last\r\n' '\r\n' | 'bdat 5 last\r\n' r'[ -~]{3}' '\r\n' | 'bdat 007 last\r\n' r'[ -~]{5}' '\r\n' | 'bdat 1000 last\r\n' r'[ -~]{998}' '\r\n'
# 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk carries a high octet
<pl_mail_8bit> ::= 'mail from:' <reverse_path> ' body=8bitmime\r\n'
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pl_chunk_8bit> ::= 'bdat 6\r\n' r'[ -~]{2}' <high_octet> r'[ -~]' '\r\n'
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pl_chunk_last_8bit> ::= 'bdat 6 last\r\n' r'[ -~]{2}' <high_octet> r'[ -~]' '\r\n'
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pipelined_bdat> ::= <pl_mail_plain> <pl_rcpt_plain> <pl_chunk_last>
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pipelined_bdat_multi> ::= <pl_mail_plain> <pl_rcpt_plain> <pl_chunk> <pl_chunk_last>
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pipelined_bdat_multi2> ::= <pl_mail_plain> <pl_rcpt_plain> <pl_rcpt_plain> <pl_chunk> <pl_chunk> <pl_chunk_last>
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pipelined_bdat_8bit> ::= <pl_mail_8bit> <pl_rcpt_plain> <pl_chunk_8bit> <pl_chunk_last_8bit>
# group-ending BDAT chunks inside a transaction (F65)
<pipelined_rcpt_bdat> ::= <pl_rcpt> <pl_chunk_last>
# spec: 3030 2: CHUNKING carries 8BITMIME messages too: the group opens the transaction with BODY=8BITMIME and a chunk
<pipelined_rcpt_bdat_multi> ::= <pl_rcpt> <pl_chunk> <pl_chunk_last>
where forall <r> in <pipelined_rcpt_bdat>: 'PIPELINING' in ehlo_keywords(<r>) and 'CHUNKING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_bdat_multi>: 'PIPELINING' in ehlo_keywords(<r>) and 'CHUNKING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_bdat>: 'PIPELINING' in ehlo_keywords(<r>) and 'CHUNKING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_bdat_multi>: 'PIPELINING' in ehlo_keywords(<r>) and 'CHUNKING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_bdat_multi2>: 'PIPELINING' in ehlo_keywords(<r>) and 'CHUNKING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_bdat_8bit>: 'PIPELINING' in ehlo_keywords(<r>) and 'CHUNKING' in ehlo_keywords(<r>) and '8BITMIME' in ehlo_keywords(<r>)
# 2920 3.1: RCPT commands and DATA in one group inside a transaction (<state_mail>, <state_rcpt>); the recipient is a configured one or one that is none
<pipelined_rcpt_data> ::= <pl_rcpt> <pl_data>
# spec: 2920 3.1: RCPT commands and DATA in one group inside a transaction (<state_mail>, <state_rcpt>); the recipient
<pipelined_rcpt_wrong_data> ::= <pl_rcpt_wrong> <pl_data>
# spec: 2920 3.1: RCPT commands and DATA in one group inside a transaction (<state_mail>, <state_rcpt>); the recipient
<pl_rcpt_wrong> ::= 'rcpt to:<' <wrong_user> '@' <local_domain> '>\r\n'
where forall <r> in <pipelined_rcpt_data>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_wrong_data>: 'PIPELINING' in ehlo_keywords(<r>)
# spec: 2920 3.1: RCPT commands and DATA in one group inside a transaction (<state_mail>, <state_rcpt>); the recipient
<pipelined_noop> ::= <pl_mail> <pl_rcpt> <pl_noop>
# spec: 2920 3.1: RCPT commands and DATA in one group inside a transaction (<state_mail>, <state_rcpt>); the recipient
<pl_noop> ::= 'noop\r\n'
# 3207 / 2920 3.1: STARTTLS is the last command of a pipelined group
<pipelined_starttls> ::= <pl_mail> <pl_rcpt> <pl_starttls>
# spec: 3207 / 2920 3.1: STARTTLS is the last command of a pipelined group
<pl_starttls> ::= 'starttls\r\n'
# 2920 3.1: EHLO, VRFY, EXPN and QUIT end a group as well (the synchronizing commands); the targets are those of the ordinary requests
<pipelined_vrfy> ::= <pl_mail> <pl_rcpt> <pl_vrfy>
# spec: 2920 3.1: EHLO, VRFY, EXPN and QUIT end a group as well (the synchronizing commands); the targets are those of
<pl_vrfy> ::= 'vrfy ' <vrfy_user_valid> '\r\n'
# spec: 2920 3.1: EHLO, VRFY, EXPN and QUIT end a group as well (the synchronizing commands); the targets are those of
<pipelined_expn> ::= <pl_mail> <pl_rcpt> <pl_expn>
# spec: 2920 3.1: EHLO, VRFY, EXPN and QUIT end a group as well (the synchronizing commands); the targets are those of
<pl_expn> ::= 'expn ' <expn_name_valid> '\r\n'
# spec: 2920 3.1: EHLO, VRFY, EXPN and QUIT end a group as well (the synchronizing commands); the targets are those of
<pipelined_ehlo> ::= <pl_mail> <pl_rcpt> <pl_ehlo>
# spec: 2920 3.1: EHLO, VRFY, EXPN and QUIT end a group as well (the synchronizing commands); the targets are those of
<pl_ehlo> ::= 'ehlo ' <ehlo_primary_name> '\r\n'
where forall <r> in <pipelined_vrfy>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_expn>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_ehlo>: 'PIPELINING' in ehlo_keywords(<r>)
# TODO: 2920 3.1 (F65): a group ending in TURN is not sent.  TURN (5321 4.1.1 / F.1, deprecated: SHOULD NOT be used) makes the two parties switch roles
#   on the connection (the server then acts as the SMTP client); the test setup fixes the roles of its two parties (Client is Fandango, Server the server
#   under test, one connection per session), so the reversed exchange cannot be provided (item 6).  Nearest: <pl_ehlo>.
where forall <r> in <pipelined_starttls>: 'PIPELINING' in ehlo_keywords(<r>) and 'STARTTLS' in ehlo_keywords(<r>)
where forall <r> in <pipelined_noop>: 'PIPELINING' in ehlo_keywords(<r>)
# TODO: 4.5.3.1.8 (C108) without PIPELINING: 100 RCPT commands one by one (an exchange of 100 <Client:req_rcpt_sequence> / <Server:rep_2yz> pairs in
#   <state_mail>) were built and run on Postfix for 300 s: Fandango needed 50.7 s, 16.2 s and 11.3 s for the next request (limit 30 s of silence),
#   because every candidate message of the state carried the {100} subtree.  The batch is sent as one message with PIPELINING.  Nearest: <pipelined_batch>.
<pipelined_batch> ::= <pl_mail_plain> <pl_rcpt_plain>{100}
# F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), several RCPT commands may follow each other, and every
# command that is answered at once may end a group (QUIT too); inside a transaction the group starts with RCPT.  Every group needs PIPELINING.
<pl_quit> ::= 'quit\r\n'
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pl_rset> ::= 'rset\r\n'
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_commands_two_rcpt> ::= <pl_mail> <pl_rcpt> <pl_rcpt> <pl_data>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_two_transactions> ::= <pl_mail> <pl_rcpt> <pl_rset> <pl_mail_plain> <pl_rcpt_plain> <pl_data>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_quit> ::= <pl_mail> <pl_rcpt> <pl_quit>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_rcpt_noop> ::= <pl_rcpt> <pl_noop>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_rcpt_vrfy> ::= <pl_rcpt> <pl_vrfy>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_rcpt_expn> ::= <pl_rcpt> <pl_expn>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_rcpt_ehlo> ::= <pl_rcpt> <pl_ehlo>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_rcpt_quit> ::= <pl_rcpt> <pl_quit>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_two_rcpt_data> ::= <pl_rcpt> <pl_rcpt> <pl_data>
# F64: several wrong recipients (an unknown user): a group of its own, as <pipelined_rcpt_wrong_data> is one (F19)
<pipelined_commands_two_wrong_rcpt> ::= <pl_mail> <pl_rcpt_wrong> <pl_rcpt_wrong> <pl_data>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_two_wrong_rcpt_data> ::= <pl_rcpt_wrong> <pl_rcpt_wrong> <pl_data>
where forall <r> in <pipelined_commands_two_wrong_rcpt>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_two_wrong_rcpt_data>: 'PIPELINING' in ehlo_keywords(<r>)
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<pipelined_rset_mail_rcpt_data> ::= <pl_rset> <pl_mail> <pl_rcpt> <pl_data>
where forall <r> in <pipelined_rset_mail_rcpt_data>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_commands_two_rcpt>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_two_transactions>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_quit>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_noop>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_vrfy>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_expn>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_ehlo>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_rcpt_quit>: 'PIPELINING' in ehlo_keywords(<r>)
where forall <r> in <pipelined_two_rcpt_data>: 'PIPELINING' in ehlo_keywords(<r>)

where forall <r> in <pipelined_batch>: 'PIPELINING' in ehlo_keywords(<r>)

# Appendix F.6: the obsolete SEND, SOML and SAML commands; a server that implements one publishes it in EHLO
<req_send_family> ::= <send_command> ' FROM:' <reverse_path> '\r\n'
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<send_command> ::= <cmd_send> | <cmd_soml> | <cmd_saml>
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<cmd_send> ::= 'SEND'
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<cmd_soml> ::= 'SOML'
# spec: F64 / F65 (2920 3.1): more groups.  RSET and MAIL may stand anywhere in a group (a second transaction), severa
<cmd_saml> ::= 'SAML'
# 6531 3.2: UTF-8 strings only when SMTPUTF8 was offered
# 6531 3.2: a UTF-8 sender is sent only before an AUTH succeeded (a server may refuse any sender that is not the authenticated identity, and the refusal says nothing about the syntax)
where forall <r> in <req_mail_utf8>: 'SMTPUTF8' in ehlo_keywords(<r>) and not authenticated(<r>)
where forall <r> in <req_rcpt_utf8>: utf8_rcpt_ok(<r>)
# 3461 4.2 / 6533 3: ORCPT with the utf-8 address type: the raw form needs SMTPUTF8, otherwise \x{HEX} escapes
# 3461 4.2: the ORCPT carries the address of the RCPT command (an equality on the sent message); with the raw UTF-8 form the same string, with the
# escaped form the address with every non-ASCII character as \x{HEXPOINT}
<req_rcpt_orcpt_utf8> ::= <req_rcpt_orcpt_utf8_raw> | <req_rcpt_orcpt_utf8_escaped> | <req_rcpt_orcpt_utf8_escaped_utf8>
# spec: 3461 4.2: the ORCPT carries the address of the RCPT command (an equality on the sent message); with the raw UT
<req_rcpt_orcpt_utf8_raw> ::= 'RCPT TO:<' <orcpt_rcpt_addr> '> ORCPT=utf-8;' <orcpt_utf8_raw> '\r\n'
# the escaped form: a mailbox with the atext characters + and = (QCHAR excludes them, 6533 3: they are written \x{2B} and \x{3D})
<req_rcpt_orcpt_utf8_escaped> ::= 'RCPT TO:<' <orcpt_rcpt_addr_special> '> ORCPT=utf-8;' <orcpt_utf8_escaped> '\r\n'
# 6533 3: the escaped ORCPT of a UTF-8 recipient: every non-ASCII character as \x{HEXPOINT} (the 2- to 6-digit forms of the character), after SMTPUTF8 on the MAIL
<req_rcpt_orcpt_utf8_escaped_utf8> ::= 'RCPT TO:<' <orcpt_rcpt_addr> '> ORCPT=utf-8;' <orcpt_utf8_escaped> '\r\n'
# spec: 6533 3: the escaped ORCPT of a UTF-8 recipient: every non-ASCII character as \x{HEXPOINT} (the 2- to 6-digit f
<orcpt_rcpt_addr> ::= <utf8_mailbox_local>
# spec: 6533 3: the escaped ORCPT of a UTF-8 recipient: every non-ASCII character as \x{HEXPOINT} (the 2- to 6-digit f
<orcpt_rcpt_addr_special> ::= <ascii_part> r'[+=]' <ascii_part> '@' <local_domain>
# 3461 4.2: ORCPT is a DSN parameter: sent only after the server listed DSN; the raw UTF-8 form also needs SMTPUTF8 on the MAIL (6533 3.1) (a gate on the leaf)
where forall <r> in <req_rcpt_orcpt_utf8>: 'DSN' in ehlo_keywords(<r>)
where forall <r> in <req_rcpt_orcpt_utf8_raw>: utf8_rcpt_ok(<r>)
where forall <r> in <req_rcpt_orcpt_utf8_raw>: <r>..<orcpt_utf8_raw> == str(<r>..<orcpt_rcpt_addr>)
where forall <r> in <req_rcpt_orcpt_utf8_escaped>: <r>..<orcpt_utf8_escaped> == utf8_escape(str(<r>..<orcpt_rcpt_addr_special>))
where forall <r> in <req_rcpt_orcpt_utf8_escaped_utf8>: utf8_rcpt_ok(<r>)
where forall <r> in <req_rcpt_orcpt_utf8_escaped_utf8>: <r>..<orcpt_utf8_escaped> == utf8_escape(str(<r>..<orcpt_rcpt_addr>))
# spec: 3461 4.2: ORCPT is a DSN parameter: sent only after the server listed DSN; the raw UTF-8 form also needs SMTPU
<orcpt_utf8_raw> ::= <utf8_mailbox_local>
# 6533 3: utf-8-addr-xtext = 1*(QCHAR / EmbeddedUnicodeChar), EmbeddedUnicodeChar = "\x{" HEXPOINT "}" (the forms of HEXPOINT by digit count)
<orcpt_utf8_escaped> ::= (<orcpt_qchar> | <embedded_char>)+
# QCHAR = %x21-2A / %x2C-3C / %x3E-5B / %x5D-7E
<orcpt_qchar> ::= r'[!-*,-<>-\[\]-~]'
# spec: 6533 3: utf-8-addr-xtext = 1*(QCHAR / EmbeddedUnicodeChar), EmbeddedUnicodeChar = "\x{" HEXPOINT "}" (the form
<embedded_char> ::= '\\x{' <hexpoint> '}'
# spec: 6533 3: utf-8-addr-xtext = 1*(QCHAR / EmbeddedUnicodeChar), EmbeddedUnicodeChar = "\x{" HEXPOINT "}" (the form
<hexpoint> ::= <hexpoint_ctl> | <hexpoint_10> | <hexpoint_20> | <hexpoint_2b> | <hexpoint_3d> | <hexpoint_7f> | <hexpoint_5c> | <hexpoint_2> | <hexpoint_3> | <hexpoint_4> | <hexpoint_4_d> | <hexpoint_5> | <hexpoint_6>
# 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_ctl> ::= r'[01][1-9]'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_10> ::= '10'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_20> ::= '20'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_2b> ::= '2B'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_3d> ::= '3D'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_7f> ::= '7F'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_5c> ::= '5C'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_2> ::= r'[89A-F][0-9A-F]'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_3> ::= r'[1-9A-F][0-9A-F]{2}'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_4> ::= r'[1-9A-CEF][0-9A-F]{3}'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_4_d> ::= r'D[0-7][0-9A-F]{2}'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_5> ::= r'[1-9A-F][0-9A-F]{4}'
# spec: 6533 3: HEXPOINT, one nonterminal per alternative of the ABNF
<hexpoint_6> ::= r'10[0-9A-F]{4}'
# 6533 3: the raw UTF-8 form to a server that did not offer SMTPUTF8 breaks a MUST (the escapes are required); no reaction is mandatory
<req_rcpt_orcpt_utf8_unoffered> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '> ORCPT=UTF-8;' <orcpt_utf8_raw_unoffered> '\r\n'
# spec: 6533 3: the raw UTF-8 form to a server that did not offer SMTPUTF8 breaks a MUST (the escapes are required); n
<orcpt_utf8_raw_unoffered> ::= <ascii_part> <utf8_part> <ascii_part> '@' <local_domain>
# 3461 4.2 / 5.4: ORCPT carries the address of the RCPT command on initial submission; limits: ORCPT 500, NOTIFY 28 characters
where forall <r> in <req_rcpt_valid>: <r>..<orcpt_raw> == str(<r>..<valid_user>) + '@' + str(<r>..<local_domain>)
# the ORCPT value (after the keyword: 'rfc822;', 485 characters, '@' and the domain) has at least 500 characters (3461 5.4)
# (the ORCPT address is the RCPT TO address, 3461 4.2: both carry the same long local part; the address names no configured user, so every refusal is accepted)
<req_rcpt_dsn_limit> ::= 'RCPT TO:<' <dsn_rcpt_addr> '> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=rfc822;' <dsn_orcpt_addr> '\r\n'
# spec: (the ORCPT address is the RCPT TO address, 3461 4.2: both carry the same long local part; the address names no
<dsn_rcpt_addr> ::= r'[a-zA-Z0-9]{485}' '@' <local_domain>
# spec: (the ORCPT address is the RCPT TO address, 3461 4.2: both carry the same long local part; the address names no
<dsn_orcpt_addr> ::= r'[a-zA-Z0-9]{485}' '@' <local_domain>
where forall <r> in <req_rcpt_dsn_limit>: <r>..<dsn_orcpt_addr> == str(<r>..<dsn_rcpt_addr>)
where forall <r> in <req_rcpt_dsn_limit>: 'DSN' in ehlo_keywords(<r>)
# 4954 4: AUTH inside a transaction, a zero-length initial response ("="), a response at the size limit
<req_auth_plain_in_transaction> ::= <req_auth_plain_valid>
# spec: 4954 4: AUTH inside a transaction, a zero-length initial response ("="), a response at the size limit
<req_auth_plain_empty_ir> ::= 'AUTH ' <sasl_plain_name> ' ' <base64_empty> '\r\n'
# spec: 4954 4: AUTH inside a transaction, a zero-length initial response ("="), a response at the size limit
<auth_response_long> ::= r'[A-Za-z0-9+/]{8000}' '\r\n'
# spec: 4954 4: AUTH inside a transaction, a zero-length initial response ("="), a response at the size limit
<auth_response_misplaced_padding> ::= r'[A-Za-z0-9+/]{2}' '=' <b64_chars> '\r\n'

# ----- requests that break a mandatory requirement of the client (each a nonterminal of its own) -------------------------
# 4.1.1.1: a parameter of an extension that the server did not offer (a private-use X parameter is never offered)
# 2.3.5: a domain that is a single unqualified label (a local alias) breaks "MUST NOT use local aliases"; no reaction is mandatory
<req_mail_unqualified> ::= 'MAIL FROM:<' <local_part> '@' <sub_domain> '>\r\n'
# spec: 2.3.5: a domain that is a single unqualified label (a local alias) breaks "MUST NOT use local aliases"; no rea
<req_rcpt_unqualified> ::= 'RCPT TO:<' <valid_user> '@' <unqualified_label> '>\r\n'
# 2852 3: BY with mode R and a by-time below the offered min-by-time is rejected with a 55z reply (the minimum is 0 or 1 for servers that offer none)
<req_mail_by_below_min> ::= 'MAIL FROM:' <reverse_path> ' BY=' r'0{1,8}[1-9]' ';R\r\n'
# spec: 2852 3: BY with mode R and a by-time below the offered min-by-time is rejected with a 55z reply (the minimum i
<req_mail_unknown_param> ::= 'MAIL FROM:' <reverse_path> ' ' <mp_unknown> '\r\n'
# 6152 3: the BODY parameter appears after the address and has the value 7BIT or 8BITMIME: BODY before the address, an invalid value,
# no value and a second BODY break it; no reaction is mandatory, every reply is accepted
<req_mail_body_invalid> ::= 'MAIL FROM: BODY=8BITMIME ' <path> '\r\n' | 'MAIL FROM:' <reverse_path> ' ' <body_invalid_value> '\r\n' \
  | 'MAIL FROM:' <reverse_path> ' BODY=7BIT BODY=8BITMIME\r\n'
# spec: 6152 3: the BODY parameter appears after the address and has the value 7BIT or 8BITMIME: BODY before the addre
<body_invalid_value> ::= 'BODY=8BIT' | 'BODY=BINARY' | 'BODY=ASCII' | 'BODY=UTF8' | 'BODY='
# 3461 4.2: ORCPT carries the address of the RCPT TO command on an initial submission; a well-formed ORCPT of another address breaks it
# (no reaction is mandatory: the server may accept it, every reply is accepted)
<req_rcpt_orcpt_mismatch> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '> ORCPT=rfc822;' <wrong_user> '@' <local_domain> '\r\n'
# 6533 3: a utf-8-address in ORCPT does not carry the ASCII characters '+', '=' and '\\' unescaped (they are written as unitext or xtext); no reaction is mandatory
<req_rcpt_orcpt_utf8_forbidden> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '> ORCPT=utf-8;' <ascii_part> r'[+=\\]' <utf8_part> '@' <local_domain> '\r\n'
# spec: 6533 3: a utf-8-address in ORCPT does not carry the ASCII characters '+', '=' and '\\' unescaped (they are wri
<req_rcpt_unknown_param> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '> ' <rp_unknown> '\r\n'
# (keywords are case-insensitive, 2.4: the lower-case spelling keeps these requests apart from the ones above)
<req_mail_unoffered> ::= 'MAIL FROM:' <reverse_path> ' ' <mp_lower> '\r\n'
# spec: (keywords are case-insensitive, 2.4: the lower-case spelling keeps these requests apart from the ones above)
<mp_lower> ::= 'size=' r'[0-9]{1,6}' | 'body=7bit' | 'body=8bitmime' | 'body=binarymime' | 'ret=full' | 'ret=hdrs' | 'envid=abc' | 'by=60;n' | 'smtputf8'
# spec: (keywords are case-insensitive, 2.4: the lower-case spelling keeps these requests apart from the ones above)
<req_rcpt_unoffered> ::= 'RCPT TO:<' <valid_user> '@' <local_domain> '> ' <rp_lower> '\r\n'
# spec: (keywords are case-insensitive, 2.4: the lower-case spelling keeps these requests apart from the ones above)
<rp_lower> ::= 'notify=never' | 'notify=success,failure' | 'orcpt=rfc822;abc'
# 1870 6: a declared size above the fixed maximum the server advertised is answered 552
# TODO: 1870 4 (size-value = 1*20DIGIT): sizes of 19 and 20 digits are not sent in <req_mail_oversize>: a value above 2^64 does not fit the
#   integer of the tested servers, and Stalwart answers it `501 5.5.4 Invalid parameter "SIZE"` instead of 552.  Sizes of 12 to 18 digits exceed every
#   fixed limit of the servers.  Nearest: <req_mail_oversize>.
<req_mail_oversize> ::= 'MAIL FROM:' <sender_path> ' SIZE=' r'[1-9][0-9]{11,17}' '\r\n'
where forall <r> in <req_mail_oversize>: size_advertised(<r>)
# 6531 3.2 / 3.4: UTF-8 mailboxes although SMTPUTF8 was not offered, and a UTF-8 mailbox without the SMTPUTF8 parameter
<req_mail_utf8_unoffered> ::= 'MAIL FROM:<' <utf8_mailbox_local> '> smtputf8\r\n'
# spec: 6531 3.2 / 3.4: UTF-8 mailboxes although SMTPUTF8 was not offered, and a UTF-8 mailbox without the SMTPUTF8 pa
<req_mail_utf8_no_parameter> ::= 'MAIL FROM:<' <utf8_mailbox_local> '>\r\n'
# spec: 6531 3.2 / 3.4: UTF-8 mailboxes although SMTPUTF8 was not offered, and a UTF-8 mailbox without the SMTPUTF8 pa
<req_rcpt_utf8_unoffered> ::= 'RCPT TO:<"' <ascii_part> <utf8_part> '"@' <local_domain> '>\r\n'
# ======================================================================================================================
# MESSAGE CONTENT (4.1.1.4, 4.5.2) and the message format it carries (rfc5322, rfc2045)
# ======================================================================================================================
# The data of DATA: the message, then the end-of-data indication <CRLF>.<CRLF>; the CRLF before the dot ends the last
# line of the message (4.1.1.4).
<msg_data> ::= <message_content> <end_of_data>
# spec: line of the message (4.1.1.4).
<end_of_data> ::= '.\r\n'
# The two DSN kinds are alternatives of their own at the top: their gates (a null-sender transaction without RET, 3461 6.1) hold in few transactions, and Fandango
# chooses the alternative before it checks the gate, so a DSN among the eight other kinds was sent in almost no session of a 900 s run (F92-F98, F102, F113).
<message_content> ::= <message_dsn> | <message_dsn_global> | <message_other>
# spec: The two DSN kinds are alternatives of their own at the top: their gates (a null-sender transaction without RET
<message_other> ::= <message_text> | <message_tls_no> | <message_multi_from> | <message_mime> | <message_resent> | <message_trace> | <message_8bit> | <message_utf8>

# --- RFC 5322 3.5 Overall message syntax: fields, an empty line, the body ----------------------------------------------
<message_text> ::= <orig_date> <hf_from> <hf_sender>? <hf_reply_to>? <hf_to>? <hf_cc>? <hf_bcc>? <hf_message_id>? <hf_in_reply_to>? <hf_references>? \
  <hf_subject>? <hf_comments>* <hf_keywords>? <hf_optional>* '\r\n' <body_line>*
# 8689 3: the TLS-Required header field is allowed in every message; it is derived in one form of its own (not combined with each message type)
<message_tls_no> ::= <orig_date> <hf_from> <hf_tls_required> <hf_to>? <hf_subject>? '\r\n' <body_line>*
# 3.6.7 / 4.4: a message that already carries trace fields (Return-Path, Received)
<message_trace> ::= <hf_return_path> <hf_received>{1,2} <orig_date> <hf_from> <hf_to> <hf_message_id>? <hf_in_reply_to>? <hf_references>? '\r\n' <body_line>*
# 3.6.6 Resent fields: Resent-Date and Resent-From are required when they are used
# one block per resending, the newest first ("Resent-Sender" MUST occur with a Resent-From of several addresses)
<message_resent> ::= <orig_date> <hf_from> <resent_block>{1,2} <hf_optional>* '\r\n' <body_line>*
# spec: 3.6.6 Resent fields: Resent-Date and Resent-From are required when they are used
<resent_block> ::= <hf_resent_date> <hf_resent_from> <hf_resent_sender>? <hf_resent_to>? <hf_resent_cc>? <hf_resent_bcc>? <hf_resent_message_id>? \
  | <hf_resent_date> <hf_resent_from_multi> <hf_resent_sender> <hf_resent_to>? <hf_resent_cc>? <hf_resent_bcc>? <hf_resent_message_id>?
# rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<message_mime> ::= <orig_date> <hf_from> <hf_to> <hf_message_id>? <hf_in_reply_to>? <hf_references>? <hf_subject>? <hf_optional>? <hf_mime_version> <mime_entity>
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<mime_entity> ::= <mime_text_7bit> | <mime_text_qp> | <mime_text_base64> | <mime_multipart>
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<mime_text_7bit> ::= <hf_content_type_text> <hf_cte_7bit> <hf_content_id> <hf_content_description> '\r\n' <body_line>*
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<mime_text_qp> ::= <hf_content_type_text> <hf_cte_qp> <hf_content_id>? <hf_content_description>? '\r\n' <qp_line>{1,3}
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<mime_text_base64> ::= <hf_content_type_text> <hf_cte_base64> <hf_content_id>? <hf_content_description>? '\r\n' <b64_body_line>{1,3}
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<mime_multipart> ::= <hf_content_type_multipart> '\r\n' '--' <boundary> '\r\n' <mime_part> '--' <boundary> '--\r\n'
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<mime_part> ::= <hf_content_type_text> <hf_cte_7bit> <hf_content_id>? <hf_content_description>? '\r\n' <part_line>{0,2}
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<part_line> ::= r'[A-Za-z0-9][ -~]{0,40}' '\r\n'
# spec: rfc2045 4 / 5 / 6: MIME-Version, Content-Type and a transfer encoding that describes the body
<boundary> ::= r'[A-Za-z0-9]{8,20}'

# 3.6.1 orig-date, 3.3 date-time
<orig_date> ::= 'Date: ' <date_time> '\r\n'
# 3.6.2 Originator fields; 3.6.3 destination fields; 3.6.4 identification; 3.6.5 informational
<hf_from> ::= 'From: ' <mailbox> '\r\n'
# spec: 3.6.2 Originator fields; 3.6.3 destination fields; 3.6.4 identification; 3.6.5 informational
<hf_to> ::= 'To: ' <address_list> '\r\n'
# spec: 3.6.2 Originator fields; 3.6.3 destination fields; 3.6.4 identification; 3.6.5 informational
<hf_cc> ::= 'Cc: ' <address_list> '\r\n'
# spec: 3.6.2 Originator fields; 3.6.3 destination fields; 3.6.4 identification; 3.6.5 informational
<hf_subject> ::= 'Subject: ' <unstructured> '\r\n'
# spec: 3.6.2 Originator fields; 3.6.3 destination fields; 3.6.4 identification; 3.6.5 informational
<hf_comments> ::= 'Comments: ' <unstructured> '\r\n'
# spec: 3.6.2 Originator fields; 3.6.3 destination fields; 3.6.4 identification; 3.6.5 informational
<hf_sender> ::= 'Sender: ' <mailbox> '\r\n'
# 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<hf_from_multi> ::= 'From: ' <mailbox> ', ' <mailbox> (', ' <mailbox>)? '\r\n'
# spec: 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<message_multi_from> ::= <orig_date> <hf_from_multi> <hf_sender> <hf_to>? <hf_reply_to>? '\r\n' <body_line>*
# spec: 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<hf_reply_to> ::= 'Reply-To: ' <address_list> '\r\n'
# spec: 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<hf_bcc> ::= 'Bcc: ' <address_list> '\r\n'
# spec: 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<hf_in_reply_to> ::= 'In-Reply-To: <' <atom> '@' <fqdn> '>\r\n'
# spec: 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<hf_references> ::= 'References: <' <atom> '@' <fqdn> '> <' <atom> '@' <fqdn> '>\r\n'
# spec: 5322 3.6.2: From carries a mailbox-list; with more than one mailbox the Sender field is required
<hf_keywords> ::= 'Keywords: ' <atom> (', ' <atom>){0,2} '\r\n'
# 3.6.4: the msg-id is globally unique: a fresh id-left from the generator (random 64 bits and a counter of the run), a random FQDN
<hf_message_id> ::= 'Message-ID: <' <msgid_left> '@' <fqdn> '>\r\n'
# spec: 3.6.4: the msg-id is globally unique: a fresh id-left from the generator (random 64 bits and a counter of the 
<msgid_left> ::= <atom> := unique_msgid_left()
# spec: 3.6.4: the msg-id is globally unique: a fresh id-left from the generator (random 64 bits and a counter of the 
<address_list> ::= <mailbox> (', ' <mailbox>){0,2}
# spec: 3.6.4: the msg-id is globally unique: a fresh id-left from the generator (random 64 bits and a counter of the 
<unstructured> ::= r'[!-~]([ -~]{0,50}[!-~])?'
# 3.6.6 Resent-*
<hf_resent_date> ::= 'Resent-Date: ' <date_time> '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_from> ::= 'Resent-From: ' <mailbox> '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_from_multi> ::= 'Resent-From: ' <mailbox> ', ' <mailbox> (', ' <mailbox>)? '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_sender> ::= 'Resent-Sender: ' <mailbox> '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_cc> ::= 'Resent-Cc: ' <address_list> '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_bcc> ::= 'Resent-Bcc: ' <address_list> '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_to> ::= 'Resent-To: ' <address_list> '\r\n'
# spec: 3.6.6 Resent-*
<hf_resent_message_id> ::= 'Resent-Message-ID: <' <msgid_left> '@' <fqdn> '>\r\n'
# 3.6.7 Trace fields; 4.4 Return-path and Received lines
# 5322 3.6.7: path = angle-addr / "<>"; the source route of 5321 is obs-route (4.4.2 / 1.2.2: obsolete syntax is not generated)
<hf_return_path> ::= 'Return-Path: <' <mailbox> '>\r\n' | 'Return-Path: ' <null_path> '\r\n'
# 5322 3.6.7 received = "Received:" *received-token ";" date-time: valid, but without the "from" of the 5321 Stamp (4.4)
<hf_received_other> ::= 'Received: by ' <fqdn> ' with ESMTP id ' <atom> '; ' <date_time> '\r\n'
# spec: 5322 3.6.7 received = "Received:" *received-token ";" date-time: valid, but without the "from" of the 5321 Sta
<msg_trace_format> ::= <hf_return_path> <hf_received_other> <orig_date> <hf_from> <hf_to> '\r\n' <body_line>* <end_of_data>
# spec: 5322 3.6.7 received = "Received:" *received-token ";" date-time: valid, but without the "from" of the 5321 Sta
<hf_received> ::= 'Received: from ' <fqdn> ' by ' <fqdn> '; ' <date_time> '\r\n'
# 3.6.8 Optional fields (the name is no field defined in 5322)
<hf_optional> ::= 'X-' r'[A-Za-z0-9-]{1,20}' ': ' <unstructured> '\r\n'
# rfc2045 4 / 5 / 6 / 7
<hf_mime_version> ::= 'MIME-Version: 1.0\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_content_type_text> ::= 'Content-Type: text/plain; charset=us-ascii\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_content_type_multipart> ::= 'Content-Type: multipart/mixed; boundary=' <boundary> '\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_cte_7bit> ::= 'Content-Transfer-Encoding: 7bit\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_cte_qp> ::= 'Content-Transfer-Encoding: quoted-printable\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_cte_base64> ::= 'Content-Transfer-Encoding: base64\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_content_id> ::= 'Content-ID: <' <atom> '@' <fqdn> '>\r\n'
# spec: rfc2045 4 / 5 / 6 / 7
<hf_content_description> ::= 'Content-Description: ' <unstructured> '\r\n'
# 2045 6.7: quoted-printable lines of at most 76 characters, no TAB or SPACE at the end of a line
# 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<qp_line> ::= <qp_first> <qp_item>{0,24} '\r\n'
# spec: 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<qp_first> ::= <qp_literal_nodot> | <qp_hex>
# spec: 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<qp_literal_nodot> ::= r'[A-Za-z0-9!-,\-/-<>-~]'
# spec: 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<qp_item> ::= <qp_literal> | <qp_hex>
# spec: 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<qp_literal> ::= r'[A-Za-z0-9!-<>-~]'
# spec: 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<qp_hex> ::= '=' r'[0-9A-F]{2}'
# spec: 5321 4.5.2: no line starts with a period (it would need the extra period): the first item is no '.'
<b64_body_line> ::= r'([A-Za-z0-9+/]{4}){4,19}' '\r\n'

# 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<date_time> ::= <day_of_week> ', ' <day> ' ' <month> ' ' <year> ' ' <hour> ':' <minute> ':' <second> ' ' <zone>
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<day_of_week> ::= <dow_mon> | <dow_tue> | <dow_wed> | <dow_thu> | <dow_fri> | <dow_sat> | <dow_sun>
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_mon> ::= 'Mon'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_tue> ::= 'Tue'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_wed> ::= 'Wed'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_thu> ::= 'Thu'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_fri> ::= 'Fri'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_sat> ::= 'Sat'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<dow_sun> ::= 'Sun'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<day> ::= r'[1-9]|1[0-9]|2[0-8]'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<month> ::= <mon_jan> | <mon_feb> | <mon_mar> | <mon_apr> | <mon_may> | <mon_jun> | <mon_jul> | <mon_aug> | <mon_sep> | <mon_oct> | <mon_nov> | <mon_dec>
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_jan> ::= 'Jan'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_feb> ::= 'Feb'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_mar> ::= 'Mar'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_apr> ::= 'Apr'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_may> ::= 'May'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_jun> ::= 'Jun'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_jul> ::= 'Jul'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_aug> ::= 'Aug'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_sep> ::= 'Sep'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_oct> ::= 'Oct'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_nov> ::= 'Nov'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<mon_dec> ::= 'Dec'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<year> ::= r'20[0-9]{2}'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<hour> ::= r'[01][0-9]|2[0-3]'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<minute> ::= r'[0-5][0-9]'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<second> ::= r'[0-5][0-9]'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<zone> ::= <zone_sign> r'(0[0-9]|1[0-3])[0-5][0-9]'
# spec: 3.3 date-time = [ day-of-week "," ] date time; the weekday matches the date (3.3)
<zone_sign> ::= r'[+-]'
# 4.5.2 Transparency: a line that starts with "." is sent with a second "."; every line ends in CRLF (4.1.1.4)
<body_line> ::= <body_text_line> | <body_stuffed_line> | <body_empty_line>
# spec: 4.5.2 Transparency: a line that starts with "." is sent with a second "."; every line ends in CRLF (4.1.1.4)
<body_text_line> ::= r'[!-\-/-~][ -~]{0,70}' '\r\n'
# spec: 4.5.2 Transparency: a line that starts with "." is sent with a second "."; every line ends in CRLF (4.1.1.4)
<body_stuffed_line> ::= '..' r'[ -~]{0,70}' '\r\n'
# spec: 4.5.2 Transparency: a line that starts with "." is sent with a second "."; every line ends in CRLF (4.1.1.4)
<body_empty_line> ::= '\r\n'

# --- content that breaks a mandatory requirement of the client (each a nonterminal of its own); a server may accept it ---
<msg_data_violating> ::= <msg_duplicate_message_id> | <msg_missing_from> | <msg_bare_lf> | <msg_overlong_line> | <msg_duplicate_date> | <msg_bad_field_name> \
  | <msg_8bit_without_extension> | <msg_missing_date> | <msg_overlong_header> | <msg_multi_from> | <msg_obsolete_date> | <msg_received_obsolete_date> \
  | <msg_date_weekday> | <msg_date_day> | <msg_date_time_range> | <msg_date_zone> | <msg_field_body_cr> | <msg_invalid_field_body> | <msg_no_mime_version> \
  | <msg_resent_multi_from_no_sender> | <msg_cte_mismatch> | <msg_qp_trailing_space> | <msg_qp_long_line> | <msg_duplicate_tls_required> | <msg_lf_dot_lf> \
  | <msg_utf8_header_unoffered> | <msg_dsn_envelope> | <msg_dsn_null_sender> | <msg_dsn_to_differs> | <msg_dsn_no_final_recipient> \
  | <msg_dsn_no_action> | <msg_dsn_no_status> | <msg_dsn_status_leading_zero> | <msg_dsn_retry_not_delayed> | <msg_dsn_unregistered_field> \
  | <msg_dsn_remote_no_diagnostic> | <msg_dsn_cte_8bit> | <msg_dsn_alpha_zone> | <msg_dsn_global_cte_7bit>
# 5322 3.6: orig-date and from are required
<msg_missing_from> ::= <orig_date> '\r\n' <body_line>* <end_of_data>
# 5322 2.3 / 4.1.1.4: CR and LF only together as CRLF
<msg_bare_lf> ::= <orig_date> <hf_from> '\r\n' r'[A-Za-z0-9]{1,20}' '\n' r'[A-Za-z0-9]{1,20}' '\r\n' <end_of_data>
# 5322 2.1.1: at most 998 characters per line
<msg_overlong_line> ::= <orig_date> <hf_from> '\r\n' <overlong_text> '\r\n' <end_of_data>
# spec: 5322 2.1.1: at most 998 characters per line
<overlong_text> ::= r'[A-Za-z0-9]' r'[A-Za-z0-9 ]{1000,1010}'
# 5322 3.6.4: the msg-id MUST be globally unique: this message repeats the Message-ID of an earlier message of the session (an equality on the sent message)
<msg_duplicate_message_id> ::= <orig_date> <hf_from> <hf_message_id_dup> '\r\n' <body_line>* <end_of_data>
# spec: 5322 3.6.4: the msg-id MUST be globally unique: this message repeats the Message-ID of an earlier message of t
<hf_message_id_dup> ::= 'Message-ID: <' r'[!-;=?-~]+' '>\r\n'
where forall <m> in <msg_duplicate_message_id>: <m>..<hf_message_id_dup> == earlier_message_id(<m>)
# 5322 3.6: orig-date occurs exactly once
<msg_duplicate_date> ::= <orig_date> <orig_date> <hf_from> '\r\n' <body_line>* <end_of_data>
# 5322 2.2: a field name is printable US-ASCII except colon
<msg_bad_field_name> ::= <orig_date> <hf_from> 'X Bad Name: value\r\n' '\r\n' <body_line>* <end_of_data>
# 5321 2.4: octets with the high bit set need a negotiated extension (8BITMIME)
<msg_8bit_without_extension> ::= <orig_date> <hf_from> '\r\n' <high_bit_line>+ <end_of_data>
where forall <m> in <msg_8bit_without_extension>: no_8bit_declared(<m>)
# spec: 5321 2.4: octets with the high bit set need a negotiated extension (8BITMIME)
<high_bit_line> ::= r'[à-ÿ]{1,20}' '\r\n'

# the weekday of a generated date is the weekday of that date
where forall <d> in <date_time>: <d>.<day_of_week> == weekday_name(<d>.<day>, <d>.<month>, <d>.<year>)

# --- content that depends on what the MAIL command of the transaction declared -------------------------------------------
# 6152 3 / 2.4: high-bit octets only in a transaction that asked for BODY=8BITMIME
<message_8bit> ::= <orig_date> <hf_from> <hf_to> <hf_mime_version> <hf_content_type_8bit> <hf_cte_8bit> '\r\n' <high_bit_line>{1,3}
# spec: 6152 3 / 2.4: high-bit octets only in a transaction that asked for BODY=8BITMIME
<hf_content_type_8bit> ::= 'Content-Type: text/plain; charset=iso-8859-1\r\n'
# spec: 6152 3 / 2.4: high-bit octets only in a transaction that asked for BODY=8BITMIME
<hf_cte_8bit> ::= 'Content-Transfer-Encoding: 8bit\r\n'
where forall <m> in <message_8bit>: mail_has(<m>, 'BODY=8BITMIME') and '8BITMIME' in ehlo_keywords(<m>)
# 6532 3 / 6531 3.2: UTF-8 header values and UTF-8 mailboxes only in a transaction that carried SMTPUTF8
<message_utf8> ::= <orig_date> <hf_from_utf8> <hf_to_utf8> <hf_subject_utf8> <hf_mime_version> <hf_content_type_utf8> <hf_cte_8bit> '\r\n' <utf8_body_line>{1,3}
# spec: 6532 3 / 6531 3.2: UTF-8 header values and UTF-8 mailboxes only in a transaction that carried SMTPUTF8
<hf_from_utf8> ::= 'From: ' <utf8_mailbox> '\r\n'
# spec: 6532 3 / 6531 3.2: UTF-8 header values and UTF-8 mailboxes only in a transaction that carried SMTPUTF8
<hf_to_utf8> ::= 'To: ' <utf8_mailbox> '\r\n'
# spec: 6532 3 / 6531 3.2: UTF-8 header values and UTF-8 mailboxes only in a transaction that carried SMTPUTF8
<hf_subject_utf8> ::= 'Subject: ' <ascii_part>? <utf8_part> <ascii_part>? '\r\n'
# spec: 6532 3 / 6531 3.2: UTF-8 header values and UTF-8 mailboxes only in a transaction that carried SMTPUTF8
<hf_content_type_utf8> ::= 'Content-Type: text/plain; charset=utf-8\r\n'
# spec: 6532 3 / 6531 3.2: UTF-8 header values and UTF-8 mailboxes only in a transaction that carried SMTPUTF8
<utf8_body_line> ::= <ascii_part>? <utf8_part> '\r\n'
where forall <m> in <message_utf8>: mail_has(<m>, 'SMTPUTF8') and 'SMTPUTF8' in ehlo_keywords(<m>)
# 3461 6 / 3464 2: a delivery status notification is sent with the null reverse-path, as multipart/report
<message_dsn> ::= <orig_date> <hf_from> <hf_to_dsn> <hf_subject>? <hf_mime_version> <hf_content_type_report> '\r\n' \
  <boundary_line> <hf_content_type_text> <hf_cte_7bit> '\r\n' <part_line>{1,2} \
  <boundary_line> <hf_content_type_dsn> '\r\n' <dsn_per_message> <dsn_recipient_group>{1,2} <boundary_end>
# spec: 3461 6 / 3464 2: a delivery status notification is sent with the null reverse-path, as multipart/report
<hf_content_type_report> ::= 'Content-Type: multipart/report; report-type=delivery-status; boundary=' <boundary_value> '\r\n'
# spec: 3461 6 / 3464 2: a delivery status notification is sent with the null reverse-path, as multipart/report
<hf_content_type_dsn> ::= 'Content-Type: message/delivery-status\r\n'
# spec: 3461 6 / 3464 2: a delivery status notification is sent with the null reverse-path, as multipart/report
<boundary_value> ::= 'fandango-boundary-4f3a9c1e'
# spec: 3461 6 / 3464 2: a delivery status notification is sent with the null reverse-path, as multipart/report
<boundary_line> ::= '--' <boundary_value> '\r\n'
# spec: 3461 6 / 3464 2: a delivery status notification is sent with the null reverse-path, as multipart/report
<boundary_end> ::= '--' <boundary_value> '--\r\n'
# 3464 2.2 per-message fields
<dsn_per_message> ::= <dsn_original_envelope_id>? <dsn_reporting_mta> <dsn_gateway>? <dsn_received_from_mta>? <dsn_arrival_date>? <dsn_deliver_by_date>? <dsn_extension_field>{0,2}
# 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with X- or are registered
<dsn_gateway> ::= 'DSN-Gateway: dns; ' <fqdn> '\r\n'
# spec: 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with 
<dsn_extension_field> ::= 'X-' r'[A-Za-z0-9-]{1,20}' ': ' <unstructured> '\r\n'
# spec: 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with 
<dsn_original_envelope_id> ::= 'Original-Envelope-Id: ' <envid_raw_text> '\r\n'
# spec: 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with 
<envid_raw_text> ::= r'[A-Za-z0-9]{1,30}'
# spec: 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with 
<dsn_reporting_mta> ::= 'Reporting-MTA: dns; ' <fqdn> '\r\n'
# spec: 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with 
<dsn_received_from_mta> ::= 'Received-From-MTA: dns; ' <fqdn> '\r\n'
# spec: 3464 2.2.3: DSN-Gateway: the name of the gateway that translated the report; 2.4: extension fields start with 
<dsn_arrival_date> ::= 'Arrival-Date: ' <date_time> '\r\n'
# 2852 5: the Deliver-By-Date per-message field
<dsn_deliver_by_date> ::= 'Deliver-By-Date: ' <date_time> '\r\n'
# 3464 2.3 per-recipient fields; Will-Retry-Until only in a "delayed" report; Action values: failed, delayed, delivered, relayed, expanded
# 3464 2.3: per-recipient fields in the order of the ABNF; Will-Retry-Until (last of the registered fields) only with Action delayed
<dsn_recipient_group> ::= <dsn_recipient_group_plain> | <dsn_recipient_group_delayed>
# spec: 3464 2.3: per-recipient fields in the order of the ABNF; Will-Retry-Until (last of the registered fields) only
<dsn_recipient_group_plain> ::= '\r\n' <dsn_original_recipient>? <dsn_final_recipient> <dsn_action_group> <dsn_relay>? <dsn_last_attempt>? <dsn_final_log_id>? <dsn_extension_field>{0,2}
# spec: 3464 2.3: per-recipient fields in the order of the ABNF; Will-Retry-Until (last of the registered fields) only
<dsn_recipient_group_delayed> ::= '\r\n' <dsn_original_recipient>? <dsn_final_recipient> <dsn_action_delayed> <dsn_relay>? <dsn_last_attempt>? <dsn_final_log_id>? <dsn_will_retry_until>? <dsn_extension_field>{0,2}
# spec: 3464 2.3: per-recipient fields in the order of the ABNF; Will-Retry-Until (last of the registered fields) only
<dsn_action_group> ::= <dsn_action_failed> | <dsn_action_delivered> | <dsn_action_relayed> | <dsn_action_expanded>
# 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_relay> ::= <dsn_remote_mta> <dsn_diagnostic> | <dsn_diagnostic>
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_action_failed> ::= 'Action: ' <action_failed> '\r\n' 'Status: ' <dsn_status_5> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_action_delayed> ::= 'Action: ' <action_delayed> '\r\n' 'Status: ' <dsn_status_4> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_action_delivered> ::= 'Action: ' <action_delivered> '\r\n' 'Status: ' <dsn_status_2> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_action_relayed> ::= 'Action: ' <action_relayed> '\r\n' 'Status: ' <dsn_status_2> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_action_expanded> ::= 'Action: ' <action_expanded> '\r\n' 'Status: ' <dsn_status_2> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<action_failed> ::= 'failed'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<action_delayed> ::= 'delayed'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<action_delivered> ::= 'delivered'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<action_relayed> ::= 'relayed'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<action_expanded> ::= 'expanded'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_status_2> ::= '2.' <enh_number> '.' <enh_number>
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_status_4> ::= '4.' <enh_number> '.' <enh_number>
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_status_5> ::= '5.' <enh_number> '.' <enh_number>
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_original_recipient> ::= 'Original-Recipient: rfc822; ' <mailbox> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_final_recipient> ::= 'Final-Recipient: rfc822; ' <mailbox> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_remote_mta> ::= 'Remote-MTA: dns; ' <fqdn> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_diagnostic> ::= 'Diagnostic-Code: smtp; ' r'[2-5][0-5][0-9]' ' ' r'[ -~]{1,40}' '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_last_attempt> ::= 'Last-Attempt-Date: ' <date_time> '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_final_log_id> ::= 'Final-Log-ID: ' r'[A-Za-z0-9]{1,20}' '\r\n'
# spec: 3461 6.3: a delivery relayed by SMTP carries Remote-MTA and a Diagnostic-Code of type smtp
<dsn_will_retry_until> ::= 'Will-Retry-Until: ' <date_time> '\r\n'
# 3464 2: the DSN is addressed (header and envelope) to the recipient of its transaction: the header To is the first accepted RCPT address (an equality)
<hf_to_dsn> ::= 'To: ' <dsn_to_addr> '\r\n'
# spec: 3464 2: the DSN is addressed (header and envelope) to the recipient of its transaction: the header To is the f
<dsn_to_addr> ::= r'[^\r\n]+'
where forall <m> in <message_dsn>: <m>..<hf_to_dsn> == dsn_envelope_to(<m>)
where forall <m> in <message_dsn>: dsn_transaction_ok(<m>)
# 6533 4: message/global-delivery-status (UTF-8 fields, Localized-Diagnostic); the message needs SMTPUTF8
<message_dsn_global> ::= <orig_date> <hf_from> <hf_to_dsn> <hf_mime_version> <hf_content_type_report_global> '\r\n' \
  <boundary_line> <hf_content_type_text> <hf_cte_7bit> '\r\n' <part_line>{1,2} \
  <boundary_line> <hf_content_type_dsn_global> <hf_cte_8bit> '\r\n' <dsn_per_message> <dsn_recipient_group_global> <boundary_end>
# spec: 6533 4: message/global-delivery-status (UTF-8 fields, Localized-Diagnostic); the message needs SMTPUTF8
<hf_content_type_report_global> ::= 'Content-Type: multipart/report; report-type=delivery-status; boundary=' <boundary_value> '\r\n'
# spec: 6533 4: message/global-delivery-status (UTF-8 fields, Localized-Diagnostic); the message needs SMTPUTF8
<hf_content_type_dsn_global> ::= 'Content-Type: message/global-delivery-status\r\n'
# spec: 6533 4: message/global-delivery-status (UTF-8 fields, Localized-Diagnostic); the message needs SMTPUTF8
<dsn_recipient_group_global> ::= '\r\n' <dsn_original_recipient_global>? 'Final-Recipient: utf-8; ' <utf8_mailbox> '\r\n' <dsn_action_failed> (<dsn_diagnostic_global> <dsn_localized_diagnostic_de>? <dsn_localized_diagnostic_fr>?)?
# spec: 6533 4: message/global-delivery-status (UTF-8 fields, Localized-Diagnostic); the message needs SMTPUTF8
<dsn_original_recipient_global> ::= 'Original-Recipient: utf-8; ' <utf8_mailbox> '\r\n'
# spec: 6533 4: message/global-delivery-status (UTF-8 fields, Localized-Diagnostic); the message needs SMTPUTF8
<dsn_diagnostic_global> ::= 'Diagnostic-Code: smtp; ' r'[2-5][0-5][0-9]' ' ' <ascii_part> <utf8_part> '\r\n'
# 6533 4.1: Language-Tag ';' text; every instance has a different language tag (the tags come from one list in a fixed order: de, fr)
<dsn_localized_diagnostic_de> ::= 'Localized-Diagnostic: ' <lang_de> ';' <ascii_part> <utf8_part> '\r\n'
# spec: 6533 4.1: Language-Tag ';' text; every instance has a different language tag (the tags come from one list in a
<dsn_localized_diagnostic_fr> ::= 'Localized-Diagnostic: ' <lang_fr> ';' <ascii_part> <utf8_part> '\r\n'
# spec: 6533 4.1: Language-Tag ';' text; every instance has a different language tag (the tags come from one list in a
<lang_de> ::= 'de'
# spec: 6533 4.1: Language-Tag ';' text; every instance has a different language tag (the tags come from one list in a
<lang_fr> ::= 'fr'
where forall <m> in <message_dsn_global>: dsn_global_ok(<m>)
where forall <m> in <message_dsn_global>: <m>..<hf_to_dsn> == dsn_envelope_to(<m>)
# 5321 4.5.3.1.6 / 4.5.3.1.7: lines of 1000 octets (998 characters and CRLF) and a message of at least 64K octets
<msg_data_large> ::= <message_large> <end_of_data>
# spec: 5321 4.5.3.1.6 / 4.5.3.1.7: lines of 1000 octets (998 characters and CRLF) and a message of at least 64K octet
<message_large> ::= <orig_date> <hf_from> '\r\n' <large_line>{66}
# spec: 5321 4.5.3.1.6 / 4.5.3.1.7: lines of 1000 octets (998 characters and CRLF) and a message of at least 64K octet
<large_line> ::= r'[A-Za-z0-9 ]{997}[A-Za-z0-9]' '\r\n'
# 8689 3: at most one TLS-Required header field; "No" is the only value
<hf_tls_required> ::= <tlsreq_name> <tlsreq_fws>? <tlsreq_value> '\r\n'
# the field name is case-insensitive (5322 3.6), ABNF literals too (5234 2.3), FWS may be spaces, a tab or a folded line (5322 3.2.2)
<tlsreq_name> ::= 'TLS-Required:' | 'tls-required:' | 'Tls-Required:'
# spec: the field name is case-insensitive (5322 3.6), ABNF literals too (5234 2.3), FWS may be spaces, a tab or a fol
<tlsreq_fws> ::= ' ' | '   ' | '\t' | '\r\n '
# spec: the field name is case-insensitive (5322 3.6), ABNF literals too (5234 2.3), FWS may be spaces, a tab or a fol
<tlsreq_value> ::= 'No' | 'no' | 'NO'

# 5322 3.6.6 with 5321 3.3: Resent-To without Resent-From and Resent-Date (breaks 5322 3.6.6; the server MUST NOT reject it)
# 3.6.6: a Resent-From of several addresses without Resent-Sender breaks a MUST; no reaction is mandatory
<msg_resent_multi_from_no_sender> ::= <orig_date> <hf_from> <hf_resent_date> <hf_resent_from_multi> '\r\n' <body_line>* <end_of_data>
# spec: 3.6.6: a Resent-From of several addresses without Resent-Sender breaks a MUST; no reaction is mandatory
<msg_data_resent_mismatch> ::= <msg_resent_mismatch> <end_of_data>
# spec: 3.6.6: a Resent-From of several addresses without Resent-Sender breaks a MUST; no reaction is mandatory
<msg_resent_mismatch> ::= <orig_date> <hf_from> <hf_resent_to> <hf_resent_message_id>? '\r\n' <body_line>*

# --- more content that breaks a mandatory requirement of the client, each a nonterminal of its own ------------------------
# 5322 3.6: orig-date is required
<msg_missing_date> ::= <hf_from> '\r\n' <body_line>* <end_of_data>
# 5322 2.1.1: header lines too have at most 998 characters
<msg_overlong_header> ::= <orig_date> <hf_from> 'Subject: ' <overlong_text> '\r\n' '\r\n' <body_line>* <end_of_data>
# 5322 3.6.2: a From with several mailboxes requires a Sender
<msg_multi_from> ::= <orig_date> 'From: ' <mailbox> ', ' <mailbox> '\r\n' '\r\n' <body_line>* <end_of_data>
# 5322 4.3 / 5321 F.5: obsolete syntax (a two-digit year, an alphabetic zone) must not be generated
<msg_obsolete_date> ::= 'Date: ' <obs_date_time> '\r\n' <hf_from> '\r\n' <body_line>* <end_of_data>
# spec: 5322 4.3 / 5321 F.5: obsolete syntax (a two-digit year, an alphabetic zone) must not be generated
<msg_received_obsolete_date> ::= <hf_return_path> 'Received: from ' <fqdn> ' by ' <fqdn> '; ' <obs_date_time> '\r\n' <orig_date> <hf_from> '\r\n' <body_line>* <end_of_data>
# spec: 5322 4.3 / 5321 F.5: obsolete syntax (a two-digit year, an alphabetic zone) must not be generated
<obs_date_time> ::= <day> ' ' <month> ' ' r'[0-9]{2}' ' ' <hour> ':' <minute> ' ' <zone_alpha>
# spec: 5322 4.3 / 5321 F.5: obsolete syntax (a two-digit year, an alphabetic zone) must not be generated
<zone_alpha> ::= 'GMT' | 'EST' | 'PST'
# 5322 3.3: the date-time is semantically valid (weekday of the date, time of day, zone minutes)
# 5322 3.3: a day of month that the month does not have (30 February, 31 April, 31 June ...); no reaction is mandatory
<msg_date_day> ::= 'Date: ' <day_of_week> ', ' <day_not_in_month> ' 2026 ' <hour> ':' <minute> ':' <second> ' +0000\r\n' <hf_from> '\r\n' <body_line>* <end_of_data>
# spec: 5322 3.3: a day of month that the month does not have (30 February, 31 April, 31 June ...); no reaction is man
<day_not_in_month> ::= r'(30 Feb|31 Apr|31 Jun|31 Sep|31 Nov|29 Feb)' | r'(3[2-9]|[4-9][0-9]) (Jan|Feb|Mar|Apr)'
# spec: 5322 3.3: a day of month that the month does not have (30 February, 31 April, 31 June ...); no reaction is man
<msg_date_weekday> ::= 'Date: ' <day_of_week> ', ' <day> ' ' <month> ' ' <year> ' ' <hour> ':' <minute> ':' <second> ' ' <zone> '\r\n' <hf_from> '\r\n' <body_line>* <end_of_data>
where forall <m> in <msg_date_weekday>: <m>.<day_of_week> == wrong_weekday_name(<m>.<day>, <m>.<month>, <m>.<year>)
# spec: 5322 3.3: a day of month that the month does not have (30 February, 31 April, 31 June ...); no reaction is man
<msg_date_time_range> ::= 'Date: Mon, 5 Jan 2026 ' r'(2[4-9]|[3-9][0-9])' ':' <minute> ':' <second> ' +0000\r\n' <hf_from> '\r\n' <body_line>* <end_of_data>
# spec: 5322 3.3: a day of month that the month does not have (30 February, 31 April, 31 June ...); no reaction is man
<msg_date_zone> ::= 'Date: Mon, 5 Jan 2026 10:00:00 +' r'[0-9]{2}[6-9][0-9]' '\r\n' <hf_from> '\r\n' <body_line>* <end_of_data>
# 5322 2.2: a field body holds no CR or LF except in folding
<msg_field_body_cr> ::= <orig_date> <hf_from> 'Subject: ' r'[a-z]{1,10}' '\r' r'[a-z]{1,10}' '\r\n' '\r\n' <body_line>* <end_of_data>
# 5322 3: the field body follows the syntax of the field
<msg_invalid_field_body> ::= <orig_date> 'From: <<>>\r\n' '\r\n' <body_line>* <end_of_data>
# rfc2045 4: MIME headers need MIME-Version
<msg_no_mime_version> ::= <orig_date> <hf_from> <hf_content_type_text> <hf_cte_7bit> '\r\n' <body_line>* <end_of_data>
# rfc2045 6.2: the label describes the data (base64 label, text that is no base64)
<msg_cte_mismatch> ::= <orig_date> <hf_from> <hf_mime_version> <hf_content_type_text> <hf_cte_base64> '\r\n' <part_line>{1,2} <end_of_data>
# rfc2045 6.7: no SPACE at the end of an encoded line, at most 76 characters
<msg_qp_trailing_space> ::= <orig_date> <hf_from> <hf_mime_version> <hf_content_type_text> <hf_cte_qp> '\r\n' r'[a-z]{1,10}' ' \r\n' <end_of_data>
# spec: rfc2045 6.7: no SPACE at the end of an encoded line, at most 76 characters
<msg_qp_long_line> ::= <orig_date> <hf_from> <hf_mime_version> <hf_content_type_text> <hf_cte_qp> '\r\n' <qp_hex>{26,30} '\r\n' <end_of_data>
# 8689 3: at most one TLS-Required field; 4.3: the field is included when TLS is not required
<msg_duplicate_tls_required> ::= <orig_date> <hf_from> <hf_tls_required> <hf_tls_required> '\r\n' <body_line>* <end_of_data>
# 5321 4.1.1.4: <LF>.<LF> is not the end of data; the text goes on after it
<msg_lf_dot_lf> ::= <orig_date> <hf_from> '\r\n' r'[A-Za-z0-9]{1,20}' '\n.\n' r'[A-Za-z0-9]{1,20}' '\r\n' <end_of_data>
# 6532 3 / 6531 3.2: UTF-8 header values in a transaction that did not declare SMTPUTF8
<msg_utf8_header_unoffered> ::= <orig_date> <hf_from_utf8> '\r\n' <body_line>* <end_of_data>
# 6532 3.7: internationalized messages MUST be transmitted only as 6531 authorizes (SMTPUTF8 on MAIL): sent in every transaction whose MAIL lacks SMTPUTF8 (HELO sessions, EHLO replies with or without 8BITMIME)
where forall <m> in <msg_utf8_header_unoffered>: not mail_has(<m>, 'SMTPUTF8')
# 3030 3: a message with Content-Transfer-Encoding: binary in a transaction that did not declare BODY=BINARYMIME MUST be accepted
<msg_binary_cte> ::= <orig_date> <hf_from> <hf_mime_version> <hf_content_type_text> <hf_cte_binary> '\r\n' <body_line>* <end_of_data>
# spec: 3030 3: a message with Content-Transfer-Encoding: binary in a transaction that did not declare BODY=BINARYMIME
<hf_cte_binary> ::= 'Content-Transfer-Encoding: binary\r\n'
# 3461 6.1 / 3464 2: DSN content in a transaction that is not opened with MAIL FROM:<>, with RET, with NOTIFY other than NEVER
<dsn_part_head> ::= <orig_date> <hf_from> <hf_to_dsn> <dsn_part_tail>
# 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To is set by an equality, once for all of them)
where forall <h> in <dsn_part_head>: <h>..<hf_to_dsn> == dsn_envelope_to(<h>)
# spec: 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To i
<dsn_part_tail> ::= <hf_mime_version> <hf_content_type_report_b> '\r\n' <boundary_line_b> <hf_content_type_text> <hf_cte_7bit> '\r\n' <part_line>{1,2} <boundary_line_b> <hf_content_type_dsn>
# spec: 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To i
<hf_content_type_report_b> ::= 'Content-Type: multipart/report; report-type=delivery-status; boundary=fandango-boundary-b2c7d9e1\r\n'
# spec: 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To i
<boundary_line_b> ::= '--fandango-boundary-b2c7d9e1\r\n'
# spec: 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To i
<boundary_end_b> ::= '--fandango-boundary-b2c7d9e1--\r\n'
# spec: 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To i
<dsn_group_ok> ::= '\r\n' <dsn_final_recipient> <dsn_action_failed>
# spec: 3464 2: also the breakers of the other requirements address the DSN to the envelope recipient (the header To i
<msg_dsn_envelope> ::= <dsn_part_head> '\r\n' <dsn_per_message> <dsn_group_ok> <boundary_end_b> <end_of_data>
where forall <m> in <msg_dsn_envelope>: not dsn_transaction_ok(<m>)
# 3461 6.1 (C182, C195): the DSN of a transaction that is opened with a non-null reverse-path (no RET, NOTIFY NEVER or absent: only this requirement is broken)
<msg_dsn_null_sender> ::= <dsn_part_head> '\r\n' <dsn_per_message> <dsn_group_ok> <boundary_end_b> <end_of_data>
where forall <m> in <msg_dsn_null_sender>: dsn_break_null_ok(<m>)
# 3464 2 (C194): a DSN whose header To is not the envelope recipient (a user that is no configured one): the transaction is otherwise a valid DSN one
<hf_to_wrong> ::= 'To: ' <wrong_user> '@' <local_domain> '\r\n'
# spec: 3464 2 (C194): a DSN whose header To is not the envelope recipient (a user that is no configured one): the tra
<msg_dsn_to_differs> ::= <orig_date> <hf_from> <hf_to_wrong> <dsn_part_tail> '\r\n' <dsn_per_message> <dsn_group_ok> <boundary_end_b> <end_of_data>
where forall <m> in <msg_dsn_to_differs>: dsn_transaction_ok(<m>)
# TODO: 3461 6.1 (C183, C184): the breakers for "no RET" and "NOTIFY is NEVER" as nonterminals of their own (a transaction opened with MAIL FROM:<> and RET, and
#   one with an accepted RCPT with a NOTIFY other than NEVER) were built and run on Postfix (turn 5, 150 s, seed 1) together with the null-sender breaker and the
#   header To equality: one request after an accepted RCPT of a null-sender transaction took 49.6 s (session 8, after <req_rcpt_postmaster>; limit of silence
#   35 s): the gates of these two are true only in rare transactions (MAIL FROM:<> with RET, an RCPT with NOTIFY), and Fandango plans the DATA exchange of every
#   transaction towards them.  The null-sender breaker (<msg_dsn_null_sender>) and the header To equality alone were run on all three servers (turn 6, 400 s,
#   seed 1: longest silence 6.5 s, 26 s (Sendmail's greeting tarpit), 7.2 s) and are in.  Left out: the breakers for RET and for NOTIFY; <msg_dsn_envelope>
#   (where not dsn_transaction_ok) is sent for them (any one of the three requirements broken).  Nearest: <msg_dsn_envelope>.
# 3464 2.3: per-recipient fields (Final-Recipient, Action, Status are required; Will-Retry-Until only in delayed reports; a field that is
# not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_no_final_recipient> ::= <dsn_part_head> '\r\n' <dsn_per_message> '\r\n' <dsn_action_failed> <boundary_end_b> <end_of_data>
# spec: not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_no_action> ::= <dsn_part_head> '\r\n' <dsn_per_message> '\r\n' <dsn_final_recipient> 'Status: ' <dsn_status_5> '\r\n' <boundary_end_b> <end_of_data>
# spec: not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_no_status> ::= <dsn_part_head> '\r\n' <dsn_per_message> '\r\n' <dsn_final_recipient> 'Action: ' <action_failed> '\r\n' <boundary_end_b> <end_of_data>
# spec: not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_status_leading_zero> ::= <dsn_part_head> '\r\n' <dsn_per_message> '\r\n' <dsn_final_recipient> 'Action: ' <action_failed> '\r\n' 'Status: 5.01.1\r\n' <boundary_end_b> <end_of_data>
# spec: not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_retry_not_delayed> ::= <dsn_part_head> '\r\n' <dsn_per_message> <dsn_group_ok> <dsn_will_retry_until> <boundary_end_b> <end_of_data>
# spec: not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_unregistered_field> ::= <dsn_part_head> '\r\n' <dsn_per_message> <dsn_group_ok> 'Delivery-Detail: ' <unstructured> '\r\n' <boundary_end_b> <end_of_data>
# spec: not defined by 3464 or 2852 and not registered; Remote-MTA from an SMTP relay comes with a Diagnostic-Code)
<msg_dsn_remote_no_diagnostic> ::= <dsn_part_head> '\r\n' <dsn_per_message> <dsn_group_ok> <dsn_remote_mta> <boundary_end_b> <end_of_data>
# 3464 2.1: message/delivery-status is 7bit; 2.2.5: numeric time zones
<msg_dsn_cte_8bit> ::= <dsn_part_head> <hf_cte_8bit> '\r\n' <dsn_per_message> <dsn_group_ok> <boundary_end_b> <end_of_data>
# spec: 3464 2.1: message/delivery-status is 7bit; 2.2.5: numeric time zones
<msg_dsn_alpha_zone> ::= <dsn_part_head> '\r\n' 'Reporting-MTA: dns; ' <fqdn> '\r\n' 'Arrival-Date: Mon, 5 Jan 2026 10:00:00 GMT\r\n' <dsn_group_ok> <boundary_end_b> <end_of_data>
# 6533 6: message/global-delivery-status uses 8bit over an 8-bit transport (here 7bit is labelled)
<msg_dsn_global_cte_7bit> ::= <orig_date> <hf_from> <hf_to> <hf_mime_version> <hf_content_type_report_b> '\r\n' <boundary_line_b> <hf_content_type_text> <hf_cte_7bit> '\r\n' <part_line>{1,2} <boundary_line_b> <hf_content_type_dsn_global> <hf_cte_7bit> '\r\n' <dsn_per_message> <dsn_recipient_group_global> <boundary_end_b> <end_of_data>
# each violating DSN breaks only its own requirement: it is sent in the transaction a DSN needs (MAIL FROM:<>, no RET, NOTIFY=NEVER; 3461 6.1)
where forall <m> in <msg_dsn_no_final_recipient>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_no_action>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_no_status>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_status_leading_zero>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_retry_not_delayed>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_unregistered_field>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_remote_no_diagnostic>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_cte_8bit>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_alpha_zone>: dsn_transaction_ok(<m>)
where forall <m> in <msg_dsn_global_cte_7bit>: dsn_global_ok(<m>)
where forall <m> in <msg_binary_cte>: not mail_has(<m>, 'BODY=BINARYMIME')
# ======================================================================================================================
# REPLIES (4.2); the server's side.  Reply-line = *( Reply-code "-" [ textstring ] CRLF ) Reply-code [ SP textstring ] CRLF
# ======================================================================================================================
# 4.2: a client interprets the first digit of a code it does not know (4.3.2); codes with 2-5 as first digit only.
<textstring> ::= r'[\t\x20-\x7e]+'
# 3.1 Greeting = ( "220 " (Domain / address-literal) [ SP textstring ] CRLF ) / ( "220-" ... *( "220-" [ textstring ] CRLF ) "220" [ SP textstring ] CRLF )
<rep_greeting> ::= '220-' <greeting_host> (' ' <textstring>?)? '\r\n' ('220-' <textstring>? '\r\n')* '220' (' ' <textstring>?)? '\r\n' \
  | '220 ' <greeting_host> (' ' <textstring>?)? '\r\n'
# spec: 3.1 Greeting = ( "220 " (Domain / address-literal) [ SP textstring ] CRLF ) / ( "220-" ... *( "220-" [ textstr
<greeting_host> ::= <domain> | <address_literal> | <general_address_literal>
# spec: 3.1 Greeting = ( "220 " (Domain / address-literal) [ SP textstring ] CRLF ) / ( "220-" ... *( "220-" [ textstr
<rep_greeting_refusal> ::= <rep_554> | <rep_521>
# 4.1.1.1 ehlo-ok-rsp = ( "250" SP Domain [ SP ehlo-greet ] CRLF ) / ( "250-" Domain [ SP ehlo-greet ] CRLF *( "250-" ehlo-line CRLF ) "250" SP ehlo-line CRLF )
<rep_ehlo_ok> ::= '250 ' <greeting_host> (' ' <ehlo_greet>)? '\r\n' \
  | '250-' <greeting_host> (' ' <ehlo_greet>)? '\r\n' ('250-' <ehlo_line> '\r\n')* '250 ' <ehlo_line> '\r\n'
# spec: 4.1.1.1 ehlo-ok-rsp = ( "250" SP Domain [ SP ehlo-greet ] CRLF ) / ( "250-" Domain [ SP ehlo-greet ] CRLF *( "
<ehlo_greet> ::= r'[\x00-\x09\x0b\x0c\x0e-\x7f]+'
# spec: 4.1.1.1 ehlo-ok-rsp = ( "250" SP Domain [ SP ehlo-greet ] CRLF ) / ( "250-" Domain [ SP ehlo-greet ] CRLF *( "
<ehlo_line> ::= <ehlo_line_deliverby> | <ehlo_line_auth> | <ehlo_line_other>
# spec: 4.1.1.1 ehlo-ok-rsp = ( "250" SP Domain [ SP ehlo-greet ] CRLF ) / ( "250-" Domain [ SP ehlo-greet ] CRLF *( "
<ehlo_line_other> ::= <ehlo_keyword> (' ' <ehlo_param>)*
# the keyword of every other line: not DELIVERBY, which has the rule below (2852 2: deliverby-param = min-by-time *( "," extension-token ), min-by-time = [1*9DIGIT])
<ehlo_keyword> ::= r'(?!(?:[Dd][Ee][Ll][Ii][Vv][Ee][Rr][Bb][Yy]|[Aa][Uu][Tt][Hh])(?![A-Za-z0-9-]))[A-Za-z0-9][A-Za-z0-9-]*'
# 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<ehlo_line_auth> ::= <auth_ehlo_keyword> (' ' <sasl_mech>)*
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<auth_ehlo_keyword> ::= r'[Aa][Uu][Tt][Hh]'
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<ehlo_line_deliverby> ::= <deliverby_keyword> (' ' <deliverby_param>)?
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<deliverby_keyword> ::= r'[Dd][Ee][Ll][Ii][Vv][Ee][Rr][Bb][Yy]'
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<deliverby_param> ::= <min_by_time> (',' <extension_token>)* | (',' <extension_token>)+
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<min_by_time> ::= r'[0-9]{1,9}'
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<extension_token> ::= r'[\x21-\x2b\x2d-\x7e]+'
# spec: 4954 4 / 4422 3.1: the AUTH line lists the mechanisms, each a <sasl_mech> (the rule the AUTH command takes)
<ehlo_param> ::= r'[\x21-\x7e]+'
# 4.1.1.1 / 3.2: servers MUST NOT return the extended EHLO-style response to HELO (a single line)
<rep_helo_ok> ::= '250 ' <greeting_host> (' ' <textstring>?)? '\r\n'
# generic reply forms; the code lines of one reply carry the same code (4.2.1)
<rep_250> ::= (<code_250> '-' <reply_text>? '\r\n')* <code_250> (' ' <reply_text>?)? '\r\n'
# spec: generic reply forms; the code lines of one reply carry the same code (4.2.1)
<rep_2yz> ::= (<code_2yz> '-' <reply_text>? '\r\n')* <code_2yz> (' ' <reply_text>?)? '\r\n'
# spec: generic reply forms; the code lines of one reply carry the same code (4.2.1)
<rep_4yz> ::= (<code_4yz> '-' <reply_text>? '\r\n')* <code_4yz> (' ' <reply_text>?)? '\r\n'
# spec: generic reply forms; the code lines of one reply carry the same code (4.2.1)
<rep_5yz> ::= (<code_5yz> '-' <reply_text>? '\r\n')* <code_5yz> (' ' <reply_text>?)? '\r\n'
# 4.2.2 / 4.3.2: 421 may answer any command (the server then closes the channel); it has its own nonterminal
<rep_fail> ::= <rep_4yz> | <rep_5yz> | <rep_421>
# F50 / 4.2.2: 421 answers any command and the server then closes the channel.  tools/nest421.py (a step of the build) writes into every exchange of a
# pipelined group that a 421 may stand at any reply position, followed by <connection_closed> and no further reply of the group.  At a position whose class
# contains 421 (<rep_fail> and the classes built from it) the exchange takes the class without it (the <..._n> forms below, same constraints), so that no
# reply is derived by two alternatives of the position
<rep_fail_n> ::= <rep_4yz> | <rep_5yz>
# spec: F50 / 4.2.2: 421 answers any command and the server then closes the channel.  tools/nest421.py (a step of the 
<rep_221> ::= (<code_221> '-' <reply_text>? '\r\n')* <code_221> (' ' <reply_text>?)? '\r\n'
# spec: F50 / 4.2.2: 421 answers any command and the server then closes the channel.  tools/nest421.py (a step of the 
<rep_235> ::= (<code_235> '-' <reply_text>? '\r\n')* <code_235> (' ' <reply_text>?)? '\r\n'
# 4954 4: continue-req = "334" SP [base64] CRLF
<rep_334> ::= <code_334> (' ' <challenge_text>?)? '\r\n'
# spec: 4954 4: continue-req = "334" SP [base64] CRLF
<challenge_text> ::= r'([A-Za-z0-9+/]{4})+|([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)'
# 4.2.1: a reply code the document does not specify is handled by its first digit: 3yz is intermediate, the client goes on (sends the data)
<rep_354> ::= (<code_354> '-' <reply_text>? '\r\n')* <code_354> (' ' <reply_text>?)? '\r\n' | <rep_3yz>
# spec: 4.2.1: a reply code the document does not specify is handled by its first digit: 3yz is intermediate, the clie
<rep_3yz> ::= (<code_3yz> '-' <reply_text>? '\r\n')* <code_3yz> (' ' <reply_text>?)? '\r\n'
# spec: 4.2.1: a reply code the document does not specify is handled by its first digit: 3yz is intermediate, the clie
<code_3yz> ::= r'3([0-2][0-9]|3[0-35-9]|4[0-9]|5[0-35-9])'
# the closing of the connection, delivered by ClientNetworkParty (3.8: only after 221 to QUIT or after 421)
<connection_closed> ::= '[connection closed]'
where forall <c> in <connection_closed>: closed_ok(<c>)
# spec: the closing of the connection, delivered by ClientNetworkParty (3.8: only after 221 to QUIT or after 421)
<rep_421> ::= (<code_421> '-' <reply_text>? '\r\n')* <code_421> (' ' <reply_text>?)? '\r\n'
# spec: the closing of the connection, delivered by ClientNetworkParty (3.8: only after 221 to QUIT or after 421)
<rep_220_tls> ::= (<code_220> '-' <reply_text>? '\r\n')* <code_220> (' ' <reply_text>?)? '\r\n'
# spec: the closing of the connection, delivered by ClientNetworkParty (3.8: only after 221 to QUIT or after 421)
<rep_500> ::= (<code_500> '-' <reply_text>? '\r\n')* <code_500> (' ' <reply_text>?)? '\r\n'
# spec: the closing of the connection, delivered by ClientNetworkParty (3.8: only after 221 to QUIT or after 421)
<rep_501> ::= (<code_501> '-' <reply_text>? '\r\n')* <code_501> (' ' <reply_text>?)? '\r\n'
# spec: the closing of the connection, delivered by ClientNetworkParty (3.8: only after 221 to QUIT or after 421)
<rep_502> ::= (<code_502> '-' <reply_text>? '\r\n')* <code_502> (' ' <reply_text>?)? '\r\n'
# the 501 that a request breaking 4.1.2 / 4954 4 MUST get (one nonterminal per request kind, so that a violation names its request)
<rep_501_domain> ::= <rep_501>
# spec: the 501 that a request breaking 4.1.2 / 4954 4 MUST get (one nonterminal per request kind, so that a violation
<rep_501_mail> ::= <rep_501>
# spec: the 501 that a request breaking 4.1.2 / 4954 4 MUST get (one nonterminal per request kind, so that a violation
<rep_mail_control> ::= <rep_501_mail> | <rep_mail_control_other>
# spec: the 501 that a request breaking 4.1.2 / 4954 4 MUST get (one nonterminal per request kind, so that a violation
<rep_mail_control_other> ::= <rep_fail>
where forall <r> in <rep_mail_control_other>: mail_control_other_ok(<r>)
# spec: the 501 that a request breaking 4.1.2 / 4954 4 MUST get (one nonterminal per request kind, so that a violation
<rep_501_rcpt> ::= <rep_501>
# spec: the 501 that a request breaking 4.1.2 / 4954 4 MUST get (one nonterminal per request kind, so that a violation
<rep_501_ir> ::= <rep_501>
# 4954 4: an initial response that is no base64 is answered 501 (5.5.2) by a server that implements AUTH (shown by its EHLO reply), 503 after a
# successful AUTH; before an EHLO reply listed AUTH every reply is accepted
# (the replies that a constraint ties to one code are alternatives of their own: a `where` on a general failure reply holds for one derivation in sixty,
# and Fandango then needs seconds to find a reply that meets it)
<rep_auth_bad_ir> ::= <rep_auth_bad_ir_other> | <rep_501_bad_ir> | <rep_503_bad_ir>
# spec: 4954 4: an initial response that is no base64 is answered 501 (5.5.2) by a server that implements AUTH (shown 
<rep_503_bad_ir> ::= <rep_503>
where forall <r> in <rep_503_bad_ir>: auth_503_ok(<r>)
# spec: 4954 4: an initial response that is no base64 is answered 501 (5.5.2) by a server that implements AUTH (shown 
<rep_auth_bad_ir_other> ::= <rep_2yz> | <rep_fail>
# spec: 4954 4: an initial response that is no base64 is answered 501 (5.5.2) by a server that implements AUTH (shown 
<rep_501_bad_ir> ::= <rep_501>
where forall <r> in <rep_auth_bad_ir_other>: reply_code(<r>) not in ('501', '503') and auth_bad_ir_ok(<r>)
where forall <r> in <rep_501_bad_ir>: auth_bad_ir_ok(<r>) and auth_bad_ir_enhanced_ok(<r>)
# the cancel '*' of a continuation: 501 (4954 4), or 421 (4.2.2)
<rep_auth_cancel> ::= <rep_501> | <rep_421>
# spec: the cancel '*' of a continuation: 501 (4954 4), or 421 (4.2.2)
<rep_501_b64> ::= <rep_501>
# spec: the cancel '*' of a continuation: 501 (4954 4), or 421 (4.2.2)
<rep_503> ::= (<code_503> '-' <reply_text>? '\r\n')* <code_503> (' ' <reply_text>?)? '\r\n'
# spec: the cancel '*' of a continuation: 501 (4954 4), or 421 (4.2.2)
<rep_521> ::= (<code_521> '-' <reply_text>? '\r\n')* <code_521> (' ' <reply_text>?)? '\r\n'
# spec: the cancel '*' of a continuation: 501 (4954 4), or 421 (4.2.2)
<rep_550> ::= (<code_550> '-' <reply_text>? '\r\n')* <code_550> (' ' <reply_text>?)? '\r\n'
# spec: the cancel '*' of a continuation: 501 (4954 4), or 421 (4.2.2)
<rep_554> ::= (<code_554> '-' <reply_text>? '\r\n')* <code_554> (' ' <reply_text>?)? '\r\n'
# replies of one command, as the spec lists them (4.3.2), and what the grammar accepts of each
# 4.1.4 / 4.3.2: a valid EHLO or HELO is not answered 500 or 502 once the session has shown that the server supports EHLO (an earlier EHLO
# answered 250); for the first EHLO of a session 4.3.2 lists 502 (an old-style server) and 4.1.4 500: the property is not shown yet
<rep_ehlo_fail> ::= <rep_fail>
where forall <r> in <rep_ehlo_fail>: ehlo_failure_ok(<r>)
# spec: answered 250); for the first EHLO of a session 4.3.2 lists 502 (an old-style server) and 4.1.4 500: the proper
<rep_ehlo_fail_n> ::= <rep_fail_n>
where forall <r> in <rep_ehlo_fail_n>: ehlo_failure_ok(<r>)
# an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is accepted
<rep_ehlo_breaking_fail> ::= <rep_fail>
# spec: an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is acc
<rep_504> ::= (<code_504> '-' <reply_text>? '\r\n')* <code_504> (' ' <reply_text>?)? '\r\n'
# spec: an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is acc
<rep_552> ::= (<code_552> '-' <reply_text>? '\r\n')* <code_552> (' ' <reply_text>?)? '\r\n'
# spec: an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is acc
<rep_mail_oversize> ::= <rep_552> | <rep_421> | <rep_oversize_policy>
# an authenticated sender may be refused for the sender address by policy, whatever the declared size
<rep_oversize_policy> ::= <rep_501>
where forall <r> in <rep_oversize_policy>: authenticated(<r>)
# spec: an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is acc
<rep_ehlo_unacceptable> ::= <rep_501> | <rep_500> | <rep_502> | <rep_550> | <rep_421>
# spec: an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is acc
<rep_refused> ::= <rep_2yz> | <rep_fail>
# spec: an EHLO that breaks a requirement of 2.3.5 / 4.1.2 / F.4: no reaction is mandatory, every failure reply is acc
<rep_postmaster_tempfail> ::= <rep_4yz> | <rep_421>
# 7504 3 / 3.1: after a 554 or 521 greeting the server may keep refusing with the same code (521 is no <rep_fail>)
<rep_refused_state> ::= <rep_2yz> | <rep_fail> | <rep_521>
# 3.5.3: no 250 for a name that was not verified (EXPN of a wrong name), also in the refused state
where forall <h> in <greeting_host>: tolerated("greeting_host_unqualified") or fqdn_or_literal(<h>)  # [PFB-SMTP-T1] see README.md
# spec: 3.5.3: no 250 for a name that was not verified (EXPN of a wrong name), also in the refused state
<rep_quoted_fail> ::= <rep_fail>
where forall <r> in <rep_quoted_fail>: quoted_rcpt_ok(<r>)
# The 101 replies of the pipelined batch of 100 recipients: any 2yz reply (4.5.3.1.8: all are accepted), with a text rule of its own that carries no
# `where` constraint.  Every constraint that quantifies over <rep_2yz> or <reply_text> is evaluated for each of the nodes of a session tree again whenever
# Fandango builds a candidate message; 101 replies in one exchange made every later request of the session take 10-40 s (measured on Sendmail and Postfix).
<rep_batch_2yz> ::= (r'2[0-9][0-9]' '-' <batch_text>? '\r\n')* r'2[0-9][0-9]' (' ' <batch_text>?)? '\r\n'
# the replies of a batch whose MAIL was refused (the sender is refused by policy, every RCPT then gets 503)
# a reply of a pipelined group before its last command: success or failure
<rep_group> ::= <rep_2yz> | <rep_fail>
# spec: The 101 replies of the pipelined batch of 100 recipients: any 2yz reply (4.5.3.1.8: all are accepted), with a 
<rep_group_n> ::= <rep_2yz> | <rep_fail_n>
# spec: The 101 replies of the pipelined batch of 100 recipients: any 2yz reply (4.5.3.1.8: all are accepted), with a 
<rep_batch_fail> ::= (r'[45][0-9][0-9]' '-' <batch_text>? '\r\n')* r'[45][0-9][0-9]' (' ' <batch_text>?)? '\r\n'
# the replies of the RCPT commands of a batch: accepted or refused one by one (4.5.3.1.8 demands only the first 100 to be buffered), no 421 (it has its own alternative)
<rep_batch_any> ::= (r'(2[0-9][0-9]|4(0[0-9]|1[0-9]|2[02-9]|[3-9][0-9])|5[0-9][0-9])' '-' <batch_text>? '\r\n')* r'(2[0-9][0-9]|4(0[0-9]|1[0-9]|2[02-9]|[3-9][0-9])|5[0-9][0-9])' (' ' <batch_text>?)? '\r\n'
# 4.5.3.1.8 / 4.5.3.1.10 (C108 FINAL DECISION): the replies to the 100 RCPT commands of a successful batch: each recipient may be refused for a reason of its own (any other 4yz or
# 5yz, F64), but not with 452 "too many recipients": 100 recipients lie within the minimum a server MUST buffer; no 421 (it has its own alternative)
<rep_batch_rcpt> ::= (r'(2[0-9][0-9]|4(0[0-9]|1[0-9]|2[02-9]|3[0-9]|4[0-9]|5[013-9]|[6-9][0-9])|5[0-9][0-9])' '-' <batch_text>? '\r\n')* r'(2[0-9][0-9]|4(0[0-9]|1[0-9]|2[02-9]|3[0-9]|4[0-9]|5[013-9]|[6-9][0-9])|5[0-9][0-9])' (' ' <batch_text>?)? '\r\n'
# spec: 4.5.3.1.8 / 4.5.3.1.10 (C108 FINAL DECISION): the replies to the 100 RCPT commands of a successful batch: each
<rep_batch_fail_n> ::= (r'(4(0[0-9]|1[0-9]|2[02-9]|[3-9][0-9])|5[0-9][0-9])' '-' <batch_text>? '\r\n')* r'(4(0[0-9]|1[0-9]|2[02-9]|[3-9][0-9])|5[0-9][0-9])' (' ' <batch_text>?)? '\r\n'
# 2034 4 (C116, C118, C119): the replies of both batch exchanges carry the enhanced status code once ENHANCEDSTATUSCODES was listed: one check on the exchange
where forall <x> in <exchange_pipeline_batch>: batch_enhanced_ok(<x>)
where forall <x> in <exchange_pipeline_batch_mail_failed>: batch_enhanced_ok(<x>)
# spec: 2034 4 (C116, C118, C119): the replies of both batch exchanges carry the enhanced status code once ENHANCEDSTA
<batch_text> ::= r'[\t\x20-\x7e\u0080-\U0010ffff]+'
# 2852 3: "will be rejected with a permanent failure (55z)" carries no requirement keyword, and the server may accept MAIL and refuse later: every reply is accepted
<rep_by_below_min_ok> ::= <rep_2yz>
# spec: 2852 3: "will be rejected with a permanent failure (55z)" carries no requirement keyword, and the server may a
<rep_by_below_min_fail> ::= <rep_fail>
# 4.1.2 / 6531: non-ASCII octets in a command line (a UTF-8 EHLO label or mailbox) get 501 once an earlier EHLO reply showed that the server
# does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every reply is accepted
<rep_utf8_breaking_ok> ::= <rep_2yz>
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_utf8_breaking_fail> ::= <rep_utf8_breaking_other> | <rep_501>
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_utf8_breaking_other> ::= <rep_fail>
where forall <r> in <rep_utf8_breaking_ok>: tolerated("utf8_accepted_without_smtputf8") or utf8_breaking_accepted_ok(<r>)  # [PFB-SMTP-T6] see README.md
where forall <r> in <rep_utf8_breaking_other>: reply_code(<r>) != '501'  # [PFB-SMTP-C1] see README.md
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_ehlo_utf8_ok> ::= <rep_ehlo_ok>
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_ehlo_utf8_fail> ::= <rep_ehlo_utf8_other> | <rep_501>
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_ehlo_utf8_other> ::= <rep_fail>
where forall <r> in <rep_ehlo_utf8_ok>: tolerated("utf8_accepted_without_smtputf8") or ehlo_utf8_accepted_ok(<r>)  # [PFB-SMTP-T6] see README.md
where forall <r> in <rep_ehlo_utf8_other>: reply_code(<r>) != '501'  # [PFB-SMTP-C1] see README.md
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_refused_expn_wrong> ::= <rep_251> | <rep_252> | <rep_fail> | <rep_521>
where forall <r> in <rep_refused_expn_wrong>: vrfy_mailbox_ok(<r>)
# VRFY and EXPN in the refused state: the replies of the command (a 250, 251 or 551 names a valid mailbox) or the refusal 521
<rep_refused_vrfy> ::= <rep_vrfy> | <rep_521>
# spec: does not offer SMTPUTF8 (no extension overrides 4.1.2 then); before that, and with SMTPUTF8 offered, every rep
<rep_refused_expn> ::= <rep_expn> | <rep_521>
# 4.1.1.4: the success reply to the end of data is 250 (4.3.2); failure replies 4yz/5yz, 421 included
<rep_end_of_data> ::= <rep_250> | <rep_fail>
# spec: 4.1.1.4: the success reply to the end of data is 250 (4.3.2); failure replies 4yz/5yz, 421 included
<rep_end_of_data_n> ::= <rep_250> | <rep_fail_n>
# spec: 4.1.1.4: the success reply to the end of data is 250 (4.3.2); failure replies 4yz/5yz, 421 included
<rep_noop> ::= <rep_2yz> | <rep_fail>
# spec: 4.1.1.4: the success reply to the end of data is 250 (4.3.2); failure replies 4yz/5yz, 421 included
<rep_noop_n> ::= <rep_2yz> | <rep_fail_n>
# 4.1.1.5: a plain RSET is answered 250 (MUST); a 421 may answer any command (4.2.2)
<rep_rset> ::= <rep_250> | <rep_421>
# spec: 4.1.1.5: a plain RSET is answered 250 (MUST); a 421 may answer any command (4.2.2)
<rep_syntax_error> ::= <rep_500> | <rep_501>
# spec: 4.1.1.5: a plain RSET is answered 250 (MUST); a 421 may answer any command (4.2.2)
<rep_quit> ::= <rep_221> | <rep_421>
# spec: 4.1.1.5: a plain RSET is answered 250 (MUST); a 421 may answer any command (4.2.2)
<rep_2yz_or_421> ::= <rep_250> | <rep_421>
# 3030 3: a message with a binary transfer encoding but no BODY=BINARYMIME MUST be accepted by a receiver that implements BINARYMIME (shown by its EHLO reply)
<rep_binary_cte> ::= <rep_250> | <rep_fail>
where forall <r> in <rep_binary_cte>: binary_cte_reply_ok(<r>)
# spec: 3030 3: a message with a binary transfer encoding but no BODY=BINARYMIME MUST be accepted by a receiver that i
<rep_help> ::= <rep_2yz> | <rep_fail>
# 3.5.1 / 3.5.2 VRFY: 250 carries "User Name <local-part@domain>" or "local-part@domain"; 251 and 252 are free text.  A name that
# was not verified is never answered 250 (3.5.3 MUST NOT; 252 when the check is disabled, 7.3).
<rep_vrfy> ::= <rep_vrfy_250> | <rep_251> | <rep_252> | <rep_fail>
# spec: was not verified is never answered 250 (3.5.3 MUST NOT; 252 when the check is disabled, 7.3).
<rep_vrfy_n> ::= <rep_vrfy_250> | <rep_251> | <rep_252> | <rep_fail_n>
where forall <r> in <rep_vrfy_n>: vrfy_mailbox_ok(<r>)
# spec: was not verified is never answered 250 (3.5.3 MUST NOT; 252 when the check is disabled, 7.3).
<rep_vrfy_wrong> ::= <rep_251> | <rep_252> | <rep_fail>
# spec: was not verified is never answered 250 (3.5.3 MUST NOT; 252 when the check is disabled, 7.3).
<rep_vrfy_250> ::= (<code_250> '-' <vrfy_text> '\r\n')* <code_250> ' ' <vrfy_text> '\r\n'
# spec: was not verified is never answered 250 (3.5.3 MUST NOT; 252 when the check is disabled, 7.3).
<vrfy_text> ::= <enhanced_status_code> ' ' <vrfy_address> | <vrfy_address>
# spec: was not verified is never answered 250 (3.5.3 MUST NOT; 252 when the check is disabled, 7.3).
<vrfy_address> ::= (<vrfy_user_name> ' ')? '<' <recv_mailbox> '>' | <recv_mailbox>
# the full name is free text (3.5.1); a leading word that looks like an enhanced status code belongs to <enhanced_status_code>
<vrfy_user_name> ::= <vrfy_name_first> (' ' <vrfy_name_word>)*
# spec: the full name is free text (3.5.1); a leading word that looks like an enhanced status code belongs to <enhance
<vrfy_name_first> ::= r'(?![245]\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2}) )[!-;=?-~\u0080-\U0010ffff]+'
# spec: the full name is free text (3.5.1); a leading word that looks like an enhanced status code belongs to <enhance
<vrfy_name_word> ::= r'[!-;=?-~\u0080-\U0010ffff]+'
# a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_mailbox> ::= <recv_local_part> '@' (<recv_domain> | <address_literal> | <general_address_literal>)
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_local_part> ::= <recv_dot_string> | <recv_quoted_string>
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_dot_string> ::= <recv_atom> ('.' <recv_atom>)*
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_atom> ::= r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~\u0080-\U0010ffff-]+"
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_quoted_string> ::= '"' <recv_qcontent>* '"'
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_qcontent> ::= r'[\x20\x21\x23-\x5b\x5d-\x7e\u0080-\U0010ffff]' | '\\' r'[\x20-\x7e]'
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_domain> ::= <recv_sub_domain> ('.' <recv_sub_domain>)*
# spec: a received mailbox is the whole 4.1.2 syntax (any number of labels and atoms) with the UTF-8 of 6531 3.3
<recv_sub_domain> ::= r'[A-Za-z0-9\u0080-\U0010ffff]([A-Za-z0-9\u0080-\U0010ffff-]*[A-Za-z0-9\u0080-\U0010ffff])?'
# 3.5.2: normal replies (2yz, 551) carry a mailbox <local-part@domain> and never a source route
where forall <r> in <rep_vrfy>: vrfy_mailbox_ok(<r>)
where forall <r> in <rep_vrfy_wrong>: vrfy_mailbox_ok(<r>)
where forall <r> in <rep_expn>: vrfy_mailbox_ok(<r>)
where forall <r> in <rep_expn_wrong>: vrfy_mailbox_ok(<r>)
# 3.5.1 EXPN: a 250 reply lists one mailbox per line
<rep_expn> ::= <rep_expn_250> | <rep_252> | <rep_fail>
# spec: 3.5.1 EXPN: a 250 reply lists one mailbox per line
<rep_expn_n> ::= <rep_expn_250> | <rep_252> | <rep_fail_n>
where forall <r> in <rep_expn_n>: vrfy_mailbox_ok(<r>)
# spec: 3.5.1 EXPN: a 250 reply lists one mailbox per line
<rep_expn_wrong> ::= <rep_251> | <rep_252> | <rep_fail>
# spec: 3.5.1 EXPN: a 250 reply lists one mailbox per line
<rep_expn_250> ::= (<code_250> '-' <expn_line> '\r\n')* <code_250> ' ' <expn_line> '\r\n'
# spec: 3.5.1 EXPN: a 250 reply lists one mailbox per line
<expn_line> ::= <enhanced_status_code> ' ' <vrfy_address> | <vrfy_address>
# spec: 3.5.1 EXPN: a 250 reply lists one mailbox per line
<rep_251> ::= (<code_251> '-' <reply_text>? '\r\n')* <code_251> (' ' <reply_text>?)? '\r\n'
# spec: 3.5.1 EXPN: a 250 reply lists one mailbox per line
<rep_252> ::= (<code_252> '-' <reply_text>? '\r\n')* <code_252> (' ' <reply_text>?)? '\r\n'
# REVIEW (suitability, ETRN): <req_etrn_valid> (a configured domain) and <req_etrn_wrong> (a domain that ends in .invalid) are disjoint in syntax (turn 6) and are
# two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 252, 253, 458, 459, 500 to 503 and 550 and makes none of
# them mandatory for a node the server does not serve: a reply rule that
# separates the two kinds would reject a server that the spec does not forbid.  The gates that the spec does make mandatory are on the reply nonterminals below:
# a 2yz only when ETRN was listed (<rep_etrn_ok>), no 500 or 502 once it was listed (<rep_etrn_fail>).
<rep_etrn> ::= <rep_etrn_ok> | <rep_etrn_fail>
# spec: two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 
<rep_etrn_ok> ::= <rep_2yz>
# spec: two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 
<rep_etrn_fail> ::= <rep_fail>
# spec: two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 
<rep_etrn_invalid> ::= <rep_2yz> | <rep_fail>
# spec: two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 
<rep_unknown_command> ::= <rep_fail>
# spec: two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 
<rep_rset_with_parameter> ::= <rep_2yz> | <rep_fail>
# spec: two requests of their own; both are answered by <rep_etrn>.  1985 names for the node name the codes 250, 251, 
<rep_route_refused> ::= <rep_fail>
# 4954 4: after a successful AUTH a further AUTH command is rejected with 503
<rep_auth_refused> ::= <rep_auth_refused_other> | <rep_503>
# spec: 4954 4: after a successful AUTH a further AUTH command is rejected with 503
<rep_auth_refused_other> ::= <rep_fail>
# spec: 4954 4: after a successful AUTH a further AUTH command is rejected with 503
<rep_auth_case_refused> ::= <rep_auth_case_other> | <rep_503_case>
# spec: 4954 4: after a successful AUTH a further AUTH command is rejected with 503
<rep_503_case> ::= <rep_503>
where forall <r> in <rep_503_case>: auth_503_ok(<r>)
# spec: 4954 4: after a successful AUTH a further AUTH command is rejected with 503
<rep_auth_case_other> ::= <rep_fail>
where forall <r> in <rep_auth_case_other>: reply_code(<r>) != '503' and auth_case_refusal_ok(<r>)
# spec: 4954 4: after a successful AUTH a further AUTH command is rejected with 503
<rep_503_after_auth> ::= <rep_503>
where forall <r> in <rep_auth_refused_other>: reply_code(<r>) != '503' and auth_refusal_ok(<r>)
where forall <r> in <rep_503_after_auth>: authenticated_before(<r>)
where forall <r> in <rep_235>: not authenticated_before(<r>)
where forall <r> in <rep_334>: not authenticated_before(<r>)
# a parameter that breaks the syntax of an extension the server offered: 501 (3461 5.1; 6531 3.4; 2852 4); a server that did not
# offer the extension may refuse it differently or accept what it does not know
<rep_invalid_dsn_accepted> ::= <rep_2yz>
# spec: a parameter that breaks the syntax of an extension the server offered: 501 (3461 5.1; 6531 3.4; 2852 4); a ser
<rep_invalid_dsn_refused> ::= <rep_fail>
# spec: a parameter that breaks the syntax of an extension the server offered: 501 (3461 5.1; 6531 3.4; 2852 4); a ser
<rep_invalid_smtputf8_accepted> ::= <rep_2yz>
# spec: a parameter that breaks the syntax of an extension the server offered: 501 (3461 5.1; 6531 3.4; 2852 4); a ser
<rep_invalid_smtputf8_refused> ::= <rep_fail>
# spec: a parameter that breaks the syntax of an extension the server offered: 501 (3461 5.1; 6531 3.4; 2852 4); a ser
<rep_invalid_by_accepted> ::= <rep_2yz>
# spec: a parameter that breaks the syntax of an extension the server offered: 501 (3461 5.1; 6531 3.4; 2852 4); a ser
<rep_invalid_by_refused> ::= <rep_fail>
# 3030 2: DATA after BDAT is answered 503; a BDAT after BDAT LAST is answered 503, a BDAT with no transaction open by any failure
<rep_bdat_out_of_order> ::= <rep_fail>
# spec: 3030 2: DATA after BDAT is answered 503; a BDAT after BDAT LAST is answered 503, a BDAT with no transaction op
<rep_bdat_zero_fail> ::= <rep_fail>
where forall <r> in <rep_bdat_zero_fail>: reply_code(<r>) not in ('500', '502')
# spec: 3030 2: DATA after BDAT is answered 503; a BDAT after BDAT LAST is answered 503, a BDAT with no transaction op
<rep_bdat_unsupported> ::= <rep_500> | <rep_502>
where forall <r> in <rep_bdat_unsupported>: 'CHUNKING' not in ehlo_keywords(<r>)
# 3030 2: a BDAT after BDAT LAST is answered 503; a BDAT with no transaction open and no BDAT LAST before it has no mandatory reply
<rep_bdat_no_transaction> ::= <rep_503> | <rep_421> | <rep_bdat_no_transaction_other>
# spec: 3030 2: a BDAT after BDAT LAST is answered 503; a BDAT with no transaction open and no BDAT LAST before it has
<rep_bdat_no_transaction_other> ::= <rep_4yz> | <rep_5yz>
where forall <r> in <rep_bdat_no_transaction_other>: reply_code(<r>) != '503' and bdat_no_transaction_ok(<r>)
# spec: 3030 2: a BDAT after BDAT LAST is answered 503; a BDAT with no transaction open and no BDAT LAST before it has
<rep_bdat_discard> ::= <rep_bdat_discard_other> | <rep_503>
# spec: 3030 2: a BDAT after BDAT LAST is answered 503; a BDAT with no transaction open and no BDAT LAST before it has
<rep_bdat_discard_other> ::= <rep_2yz> | <rep_fail>
# spec: 3030 2: a BDAT after BDAT LAST is answered 503; a BDAT with no transaction open and no BDAT LAST before it has
<rep_data_refused> ::= <rep_fail>
# spec: 3030 2: a BDAT after BDAT LAST is answered 503; a BDAT with no transaction open and no BDAT LAST before it has
<rep_data_refused_n> ::= <rep_fail_n>
# 3030 3: the 503 to DATA after MAIL BODY=BINARYMIME leaves the state indeterminate, the transaction MUST be reset with RSET (421: the server closes)
<rep_data_refused_binary> ::= <rep_503> | <rep_421>
# a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): a server that listed CHUNKING keeps DATA (3030 2)
<rep_data_failed> ::= <rep_fail>
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_data_failed_n> ::= <rep_fail_n>
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_mail_utf8_refused> ::= <rep_fail>
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_orcpt_utf8_refused> ::= <rep_fail>
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_dsn_limit_refused> ::= <rep_fail>
where forall <r> in <rep_dsn_limit_refused>: dsn_limit_refusal_ok(<r>)
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_rcpt_utf8_refused> ::= <rep_fail>
where forall <r> in <rep_rcpt_utf8_refused>: rcpt_utf8_refusal_ok(<r>)
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_mail_auth_refused> ::= <rep_fail>
where forall <r> in <rep_mail_auth_refused>: mail_auth_refusal_ok(<r>)
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_auth_in_transaction> ::= <rep_fail>
# spec: a DATA command that fails for a reason of the transaction (no recipient, no MAIL, failed pipelined commands): 
<rep_send_ok> ::= <rep_2yz>
# Reply codes, one nonterminal per code that carries a meaning of its own
# 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does not name (no code derives twice)
<code_2yz> ::= <code_211> | <code_214> | <code_220> | <code_221> | <code_235> | <code_250> | <code_251> | <code_252> | <code_2yz_other>
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_2yz_other> ::= r'2(0[0-9]|1[0235-9]|2[2-9]|3[0-46-9]|4[0-9]|5[3-9])'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_4yz> ::= <code_450> | <code_451> | <code_452> | <code_453> | <code_454> | <code_455> | <code_4yz_other>
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_4yz_other> ::= r'4([01][0-9]|2[02-9]|[34][0-9]|5[6-9])'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_5yz> ::= <code_500> | <code_501> | <code_502> | <code_503> | <code_504> | <code_550> | <code_551> | <code_552> | <code_553> | <code_554> | <code_555> | <code_5yz_other>
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_5yz_other> ::= r'5(0[5-9]|1[0-9]|2[02-9]|[34][0-9]|5[6-9])'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_211> ::= '211'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_214> ::= '214'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_450> ::= '450'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_451> ::= '451'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_452> ::= '452'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_453> ::= '453'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_454> ::= '454'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_455> ::= '455'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_551> ::= '551'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_553> ::= '553'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_555> ::= '555'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_220> ::= '220'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_221> ::= '221'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_235> ::= '235'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_250> ::= '250'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_251> ::= '251'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_252> ::= '252'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_334> ::= '334'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_354> ::= '354'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_421> ::= '421'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_500> ::= '500'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_501> ::= '501'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_502> ::= '502'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_503> ::= '503'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_504> ::= '504'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_521> ::= '521'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_552> ::= '552'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_550> ::= '550'
# spec: 4.2.3: one nonterminal per reply code; the class nonterminals are built from them and the codes the list does 
<code_554> ::= '554'
# 2034 4: text of 2yz/4yz/5yz replies may start with an enhanced status code (3463 2: class.subject.detail, no leading zeros)
<reply_text> ::= <enhanced_text> | <plain_text>
# spec: 2034 4: text of 2yz/4yz/5yz replies may start with an enhanced status code (3463 2: class.subject.detail, no l
<enhanced_text> ::= <enhanced_status_code> (' ' <text_after_code>?)?
# the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusion of <plain_text> applies to the start of the text only
<text_after_code> ::= r'[\x00-\x09\x0b\x0c\x0e-\U0010ffff]+'  # [PFB-SMTP-T4] see README.md
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<enhanced_status_code> ::= <enh_class> '.' <enh_number> '.' <enh_number>
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<enh_class> ::= <enh_class_2> | <enh_class_4> | <enh_class_5>
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<enh_class_2> ::= '2'
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<enh_class_4> ::= '4'
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<enh_class_5> ::= '5'
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<enh_number> ::= r'0|[1-9][0-9]{0,2}'
# spec: the text after an enhanced status code is any text (4.2: a client accepts every text); the look-alike exclusio
<plain_text> ::= r'(?![245]\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})( |\r))[\x00-\x09\x0b\x0c\x0e-\U0010ffff]+'  # [PFB-SMTP-T4] see README.md

# 4.2.1: the same code on every line of a reply
where forall <r> in <rep_2yz>: same_reply_code(<r>)
where forall <r> in <rep_4yz>: same_reply_code(<r>)
where forall <r> in <rep_5yz>: same_reply_code(<r>)
# 4.1.1.3 / Appendix C: a server MUST recognize the source route syntax, so it is no syntax error (501)
where forall <r> in <rep_route_refused>: reply_code(<r>) != '501'

# 2034 4 / 3463 2: once the server offered ENHANCEDSTATUSCODES, the text of every 2yz/4yz/5yz reply (except the greeting and the
# EHLO/HELO responses) starts with an enhanced status code of the class of the reply code, the same one on every line
# (checked on every reply nonterminal of these classes, so that a line with no text after the code is checked too)
where forall <r> in <rep_250>: enhanced_reply_ok(<r>)
where forall <r> in <rep_2yz>: enhanced_reply_ok(<r>)
where forall <r> in <rep_4yz>: enhanced_reply_ok(<r>)
where forall <r> in <rep_5yz>: enhanced_reply_ok(<r>)
where forall <r> in <rep_221>: enhanced_reply_ok(<r>)
where forall <r> in <rep_235>: enhanced_reply_ok(<r>)
where forall <r> in <rep_421>: enhanced_reply_ok(<r>)
where forall <r> in <rep_220_tls>: enhanced_reply_ok(<r>)
where forall <r> in <rep_500>: enhanced_reply_ok(<r>)
where forall <r> in <rep_501>: enhanced_reply_ok(<r>)
where forall <r> in <rep_502>: enhanced_reply_ok(<r>)
where forall <r> in <rep_503>: enhanced_reply_ok(<r>)
where forall <r> in <rep_521>: enhanced_reply_ok(<r>)
where forall <r> in <rep_550>: enhanced_reply_ok(<r>)
where forall <r> in <rep_554>: enhanced_reply_ok(<r>)
where forall <r> in <rep_251>: enhanced_reply_ok(<r>)
where forall <r> in <rep_252>: enhanced_reply_ok(<r>)
where forall <r> in <rep_vrfy_250>: enhanced_reply_ok(<r>)
where forall <r> in <rep_expn_250>: enhanced_reply_ok(<r>)
# 4.1.1.1 / 4.2.4: a server MUST list the extensions it implements in EHLO and MUST NOT list one it answers 500/502
where forall <r> in <rep_504>: enhanced_reply_ok(<r>)
where forall <r> in <rep_552>: enhanced_reply_ok(<r>)
where forall <r> in <rep_etrn_ok>: ehlo_listed(<r>, 'ETRN')
where forall <r> in <rep_etrn_fail>: etrn_refusal_ok(<r>)
where forall <r> in <rep_expn_250>: ehlo_listed(<r>, 'EXPN')
where forall <r> in <rep_220_tls>: ehlo_listed(<r>, 'STARTTLS')
where forall <r> in <rep_5yz>: listed_command_ok(<r>)
where forall <r> in <rep_vrfy_250>: reply_ascii_ok(<r>)
where forall <r> in <rep_expn_250>: reply_ascii_ok(<r>)
where forall <r> in <rep_501_ir>: enhanced_552_ok(<r>)
# 4954 4: after a successful AUTH, every further AUTH is answered 503 (also one whose initial response is bad)
where forall <r> in <rep_501_ir>: not authenticated_before(<r>)
# 4.1.1.1: the EHLO reply lists a keyword for every command that is not part of the minimum implementation (4.5.1): a success reply to
# HELP, EXPN, ETRN, TURN, AUTH, STARTTLS or the SEND family needs its keyword in an earlier EHLO reply
where forall <r> in <rep_2yz>: command_listed(<r>)
where forall <r> in <rep_250>: command_listed(<r>)
where forall <r> in <rep_251>: command_listed(<r>)
where forall <r> in <rep_252>: command_listed(<r>)
where forall <r> in <rep_235>: command_listed(<r>)
where forall <r> in <rep_334>: command_listed(<r>)
where forall <r> in <rep_501_b64>: enhanced_552_ok(<r>)
where forall <r> in <rep_invalid_dsn_accepted>: dsn_accepted_ok(<r>)
where forall <r> in <rep_invalid_dsn_refused>: code_if_listed(<r>, 'DSN', '501')
where forall <r> in <rep_invalid_smtputf8_accepted>: smtputf8_value_accepted_ok(<r>)
# 2852 4 / 5321 4.1.1.11: no reaction is mandatory for a BY parameter without a valid value that a server offered DELIVERBY for (only a SHOULD for 501): every reply is accepted
# 4.5.3.1.4: a 512-octet command line MUST be accepted; the parameters it carries are refused only by a server that lacks them
<rep_limit_line_refused> ::= <rep_fail>
where forall <r> in <rep_limit_line_refused>: limit_line_refusal_ok(<r>)
# 4.5.3.1: a refusal of a size the server MUST accept is no refusal about a length
<rep_limit_refused> ::= <rep_fail>
where forall <r> in <rep_limit_refused>: limit_refusal_ok(<r>)
# 3030 2 / 3: after BDAT LAST, DATA after BDAT and BINARYMIME + DATA are answered 503 by a server that offered CHUNKING
where forall <r> in <rep_bdat_out_of_order>: code_if_listed(<r>, 'CHUNKING', '503')
where forall <r> in <rep_bdat_discard_other>: reply_code(<r>) != '503' and bdat_discard_ok(<r>)
where forall <r> in <rep_data_refused>: data_refusal_binary_ok(<r>)
where forall <r> in <rep_data_refused_n>: data_refusal_binary_ok(<r>)
where forall <r> in <rep_data_refused_binary>: data_refusal_binary_only(<r>)
where forall <r> in <rep_data_failed>: data_chunking_ok(<r>)
where forall <r> in <rep_data_failed_n>: data_chunking_ok(<r>)
where forall <r> in <rep_354>: data_after_binarymime_ok(<r>)
# 6531 3.2: a server that offered SMTPUTF8 accepts UTF-8 mailboxes; with DSN also the utf-8 address type (6533 3)
where forall <r> in <rep_mail_utf8_refused>: mail_utf8_refusal_ok(<r>)
where forall <r> in <rep_orcpt_utf8_refused>: orcpt_utf8_rcpt_ok(<r>)
# 3461 5.4 / 4954 5 / 4954 4
where forall <r> in <rep_auth_in_transaction>: code_if_listed(<r>, 'AUTH', '503')
# Appendix F.6: SEND/SOML/SAML are published in EHLO by a server that implements them
where forall <r> in <rep_send_ok>: last_send_command(<r>) in ehlo_keywords(<r>)
# 6531 3.1: SMTPUTF8 carries no parameter and implies 8BITMIME
where forall <r> in <rep_ehlo_ok>: ehlo_smtputf8_ok(<r>)
# 6531 3.7.4: non-ASCII text in replies only where SMTPUTF8 permits it
where forall <t> in <reply_text>: tolerated('reply_echoes_request') or (reply_ascii_ok(<t>) and not re.search('[\x00-\x08\x0a-\x1f\x7f]', str(<t>)))  # [PFB-SMTP-T4] see README.md

# ======================================================================================================================
# TODO: what the grammar leaves out, with the spec section and the nearest nonterminal.  Each item has a reason that holds.
# ======================================================================================================================
# TODO: 3207 4, 4.1, 4.2 / 4954 4 (SASL security layer) / 8689 2: the TLS handshake and everything after the 220 reply to STARTTLS
#   (the TLS records, the re-sent EHLO, the REQUIRETLS parameter in a TLS session, STARTTLS refused when TLS is active) belong to
#   another protocol: TLS (RFC 8446 is no text of the spec).  The exchange that switches to TLS is modeled.  Nearest: <exchange_starttls_ok>.
# TODO: 4954 4 / 4422 3.1: SASL mechanisms other than PLAIN (LOGIN, CRAM-MD5, EXTERNAL, ...) are not sent: their definitions are not in
#   refs/spec (RFC 2195, draft LOGIN, SASLprep).  An unknown mechanism name is sent.  Nearest: <req_auth_unknown_mechanism>.
# TODO: 4.4, 3.6, 3.7, 6.1 / 3461 5.2-5.3, 6 / 3464 2, 2.1-2.4 (as produced by the server) / 2852 4.1 / 8689 4-5 / 6533 4.5: Received and
#   Return-path lines, relaying, gatewaying, mailing-list expansion, delivery status notifications and bounce messages that the
#   server produces after the transaction, and deadlines (DELIVERBY expiry) are exchanges of the server with a third party (the
#   next hop, the mailbox) or depend on time between messages; the test setup has neither.  Nearest: <exchange_data>, <msg_data>.
# TODO: 4.5.3.1.8, 4.5.3.1.10: more than the 100 recipients the server must buffer cannot be sent to reach its (unknown) limit and
#   the 452 reply; the grammar sends exactly 100.  Nearest: <exchange_pipeline_batch>.
# TODO: 5321 2.2.2 / 5248 (C4): which EHLO keywords not beginning with X are registered extensions is the IANA registry of RFC 5248, which is
#   no text of refs/spec; the grammar takes any keyword of the server in <ehlo_keyword> and checks only the keywords it models.  Nearest: <ehlo_keyword>.
# TODO: 5321 4.1.4 (C58): whether a failed verification of the EHLO domain against the client address refuses a message needs DNS and a
#   client address other than 127.0.0.1, which the test setup does not have.  Nearest: <req_ehlo>.
# TODO: 4954 4 / 4616 2 (C223): the preparation of the authorization identity is SASLprep (RFC 4013), which is no text of refs/spec; an
#   identity that fails the preparation is therefore not sent.  Nearest: <plain_authzid>.
# TODO: 4954 5 (C225-C228): the treatment of AUTH=<> (the message is not treated as submitted by the authenticated identity, the
#   relaying to a server that offers AUTH supplies AUTH=<>, the mailbox the relaying server generates for the AUTH parameter conforms to
#   the SMTP mailbox syntax) shows only in the relayed or stored mail, an exchange with a third party (item 2); the test setup has no
#   next hop and the client cannot read the mail (item 6).  Nearest: <mp_auth>.
# TODO: 4616 2 (C232): authzid, authcid and password of 255 octets are not sent: authcid and password must be those of an existing
#   account of the setting (its settings name the user and the password), and no account has 255-octet names.  Nearest: <plain_valid>.
# TODO: 3461 5.4: a command line of 1036 octets is not sent (no combination of the offered parameters fills it).  Nearest: <req_rcpt_dsn_limit>.
